// Phase86 leg A: phase85 Go controller + dynamic targets
// (dynamic.go, label/annotation Pod discovery, no restart) +
// list-watch streams (watch.go, Pods + EndpointSlices, 410
// relist). Poll modes kept: TARGET_MODE/DISCOVERY_MODE=poll|watch.
// Phase85 leg A: Go stdlib-only FULL controller prototype.
// Extends phase84 go-ctrl (poll only) with EndpointSlice discovery
// parse + Endpoints fallback (file seam or API poll), summary poll
// client (nodes/proxy stats/summary, or feed seam), estimator
// fallback port (estimator.go), leader lease (leader.go, WARN
// fenced by Active(), standby polls warm), warning decision
// exact > estimator, once-only dedupe, persisted state file
// (STATE_FILE atomic, recovered on restart).
// Honest gaps vs p84.py: persist is state file not Pod
// annotations, no projection tier,
// no voluntary lease release, summary poll async (p84 blocks).
// Agent poll as phase84: parallel mTLS, 0.4s timeout clamp,
// bearer token, per-agent SNI pin, keep-alive, TLS reload,
// cert-expiry recycle. GET /totals -> {agent_last_event_t,
// node_id, token_fp, pods:{uid:{name,total,first_total,first_seen_t}}}
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const Mi = 1048576

var emitMu sync.Mutex

// emit is a var so tests can capture events (phase89).
var emit = func(kv map[string]any) {
	kv["t"] = float64(time.Now().UnixNano()) / 1e9
	b, _ := json.Marshal(kv)
	emitMu.Lock()
	fmt.Println(string(b))
	emitMu.Unlock()
}

// Phase87 final audit: config typos fail startup (exit 2), never
// silently fall back. POLL_S=abc used to mean 0.5, SHARED_WARNED=true
// used to mean OFF (dup risk), LEADER_ELECTION=yes meant no election
// (duplicate WARN from every replica), DYNAMIC_TARGETS=true meant no
// dynamic targets (missed WARN). All looked "running" in hb.
func parseEnvFloat(k, v string, def float64) (float64, error) {
	if v == "" {
		return def, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%s=%q: want a finite number", k, v)
	}
	return f, nil
}
func envf(k string, def float64) float64 {
	f, err := parseEnvFloat(k, os.Getenv(k), def)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return f
}
func parseEnvBool(k, v string, def bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s=%q: want 1/0/true/false", k, v)
}
func envBool(k string, def bool) bool {
	b, err := parseEnvBool(k, os.Getenv(k), def)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return b
}
func nowS() float64 { return float64(time.Now().UnixNano()) / 1e9 }

type Pod struct {
	Name       string  `json:"name"`
	Total      int64   `json:"total"`
	FirstTotal *int64  `json:"first_total"`
	FirstSeenT float64 `json:"first_seen_t"`
}
type Totals struct {
	AgentLastEventT float64        `json:"agent_last_event_t"`
	NodeID          string         `json:"node_id"`
	TokenFP         string         `json:"token_fp"`
	Pods            map[string]Pod `json:"pods"`
}
type Target struct {
	Name            string   `json:"name"`
	Namespace       string   `json:"namespace,omitempty"` // phase87B: identity ns/name/uid
	WarnGrowthMiB   float64  `json:"warn_growth_mib"`
	WarnAbsBytes    int64    `json:"warn_abs_bytes,omitempty"`
	PodStartT       *float64 `json:"pod_start_t,omitempty"`
	EmptydirVols    []string `json:"emptydir_vols,omitempty"`
	Dynamic         bool     `json:"-"` // phase86: discovered Pod, learned-baseline rules
	CreatedT        *float64 `json:"-"` // phase86: Pod creationTimestamp (discovery latency)
	Clamped         string   `json:"-"` // phase87: policy clamp note ("" = none)
	SharedWarnedAbs int64    `json:"-"` // phase87: rcdr.io/warned warn_abs, uid-checked
	SharedWarnedRaw string   `json:"-"` // phase87: stale/malformed rcdr.io/warned value
	EphLimitBytes   int64    `json:"-"` // phase87: pod ephemeral-storage limit (pct bound)
}

type fileKey struct {
	ino     uint64
	mtimeNs int64
	size    int64
	present bool
}

func keyOf(path string) fileKey {
	if path == "" {
		return fileKey{}
	}
	st, err := os.Stat(path)
	if err != nil {
		return fileKey{}
	}
	k := fileKey{mtimeNs: st.ModTime().UnixNano(), size: st.Size(), present: true}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		k.ino = sys.Ino
	}
	return k
}

type client struct {
	port                      int
	timeout                   time.Duration
	recycleBefore             time.Duration
	recycleEvery              time.Duration
	caFile, certFile, keyFile string
	mu                        sync.Mutex
	transports                map[string]*http.Transport
	names                     map[string]string
	ports                     map[string]int
	lastRecycle               map[string]time.Time
	materialKeys              string
	rootCAs                   *x509.CertPool
	certs                     []tls.Certificate
	expiryCAs, expiryLeaf     []*x509.Certificate // leg C expiry re-check
}

// materialFingerprint covers every file in the comma CA list plus
// client cert/key, so a prev-CA mount appearing/disappearing (dual-
// trust rotation window) triggers a reload like any rotation.
func (c *client) materialFingerprint() string {
	parts := []string{}
	for _, path := range strings.Split(c.caFile, ",") {
		parts = append(parts, fmt.Sprintf("%+v", keyOf(strings.TrimSpace(path))))
	}
	parts = append(parts, fmt.Sprintf("%+v", keyOf(c.certFile)),
		fmt.Sprintf("%+v", keyOf(c.keyFile)))
	return strings.Join(parts, "|")
}

func (c *client) loadMaterial() error {
	c.rootCAs, c.certs = nil, nil
	c.expiryCAs, c.expiryLeaf = nil, nil
	if c.caFile != "" {
		// Phase93: comma list / concatenated bundle = dual trust
		// (old OR new agent CA during rotation). Single CA unchanged.
		pool, caCerts, err := loadCABundle(c.caFile)
		if err != nil {
			return err
		}
		c.rootCAs = pool
		c.expiryCAs = caCerts
		emitCAExpiry("agent-trust-ca", caCerts)
	}
	if c.certFile != "" {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			return err
		}
		c.certs = []tls.Certificate{cert}
		if b, err := os.ReadFile(c.certFile); err == nil {
			if leaf, err := parseCertsPEM(b); err == nil {
				c.expiryLeaf = leaf[:1]
				emitCAExpiry("controller-client-cert", leaf[:1])
			}
		}
	}
	c.materialKeys = c.materialFingerprint()
	return nil
}

// prepare: TLS material rotation (inode/mtime/size) rebuilds
// transports, next poll re-handshakes, no restart (phase83).
func (c *client) prepare() {
	if c.caFile == "" && c.certFile == "" {
		return
	}
	if c.materialFingerprint() == c.materialKeys {
		// Leg C: expiry threshold crossing check per poll cycle;
		// dedupe emits only when warn state flips.
		emitCAExpiry("agent-trust-ca", c.expiryCAs)
		emitCAExpiry("controller-client-cert", c.expiryLeaf)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.loadMaterial(); err != nil {
		emit(map[string]any{"event": "tls-reload-error", "err": err.Error()})
		return
	}
	for _, tr := range c.transports {
		tr.CloseIdleConnections()
	}
	c.transports = map[string]*http.Transport{}
	emit(map[string]any{"event": "tls-material-reloaded"})
}

func (c *client) effectivePort(ref AgentRef) int {
	if ref.Port != 0 {
		return ref.Port
	}
	return c.port
}

func (c *client) transportFor(ref AgentRef) *http.Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	port := c.effectivePort(ref)
	if c.names[ref.IP] != ref.ServerName || c.ports[ref.IP] != port {
		if tr, ok := c.transports[ref.IP]; ok {
			tr.CloseIdleConnections()
			delete(c.transports, ref.IP)
		}
		c.names[ref.IP] = ref.ServerName
		c.ports[ref.IP] = port
	}
	if tr, ok := c.transports[ref.IP]; ok {
		return tr
	}
	tr := &http.Transport{
		Proxy:       nil,
		DialContext: (&net.Dialer{Timeout: c.timeout}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: c.rootCAs,
			Certificates: c.certs, ServerName: ref.ServerName,
		},
		TLSHandshakeTimeout: c.timeout, ResponseHeaderTimeout: c.timeout,
		MaxIdleConnsPerHost: 1, IdleConnTimeout: 90 * time.Second,
	}
	c.transports[ref.IP] = tr
	return tr
}

func (c *client) prune(refs []AgentRef) {
	keep := map[string]bool{}
	for _, r := range refs {
		keep[r.IP] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for ip, tr := range c.transports {
		if !keep[ip] {
			tr.CloseIdleConnections()
			delete(c.transports, ip)
			delete(c.names, ip)
			delete(c.ports, ip)
		}
	}
}

// poll one agent; timeout bounds whole request, never retried
// this cycle (phase83). IPv6 bracketed via JoinHostPort.
func (c *client) poll(ctx context.Context, ref AgentRef, token string) (*Totals, time.Duration, error) {
	tr := c.transportFor(ref)
	hc := &http.Client{Transport: tr, Timeout: c.timeout}
	url := "https://" + net.JoinHostPort(ref.IP, strconv.Itoa(c.effectivePort(ref))) + "/totals"
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return nil, time.Since(t0), err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	lat := time.Since(t0)
	if err != nil {
		return nil, lat, err
	}
	if resp.StatusCode != 200 {
		return nil, lat, fmt.Errorf("http %d", resp.StatusCode)
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		remaining := time.Until(resp.TLS.PeerCertificates[0].NotAfter)
		c.mu.Lock()
		due := remaining <= 0 || (remaining <= c.recycleBefore &&
			time.Since(c.lastRecycle[ref.IP]) >= c.recycleEvery)
		if due {
			c.lastRecycle[ref.IP] = time.Now()
		}
		c.mu.Unlock()
		if due {
			tr.CloseIdleConnections()
			emit(map[string]any{"event": "cert-connection-recycle", "ip": ref.IP,
				"server_name": ref.ServerName,
				"remaining_s": math.Round(remaining.Seconds()*10) / 10})
		}
	}
	var d Totals
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, lat, err
	}
	return &d, lat, nil
}

func pct(vals []float64, q float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	v := append([]float64(nil), vals...)
	sort.Float64s(v)
	return v[int(math.Min(float64(len(v)-1), float64(len(v))*q))]
}

func readToken() string {
	if f := os.Getenv("TOKEN_FILE"); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			return strings.TrimSpace(string(b))
		}
		return ""
	}
	return os.Getenv("TOKEN")
}

// resolveWarnAbs mirrors p84 resolve_warn_abs.
func resolveWarnAbs(cfg Target, p Pod) (int64, string) {
	if cfg.WarnAbsBytes != 0 {
		return cfg.WarnAbsBytes, "persisted"
	}
	growth := int64(cfg.WarnGrowthMiB * Mi)
	if cfg.PodStartT != nil && p.FirstSeenT != 0 && p.FirstSeenT-*cfg.PodStartT > 10.0 {
		return growth, "late-absolute"
	}
	first := p.Total
	if p.FirstTotal != nil {
		first = *p.FirstTotal
	}
	mode := "first_total-unverified"
	if cfg.PodStartT != nil {
		mode = "first_total"
	}
	return first + growth, mode
}

func leaderIdentity(l *Leader) any {
	if l == nil {
		return nil
	}
	return l.identity
}
func mibOrNil(v *float64) any {
	if v == nil {
		return nil
	}
	return math.Round(*v/Mi*10) / 10
}

// validateTargets (phase85 final audit): a missing/zero
// warn_growth_mib used to mean warn_abs = first_total, i.e. an
// instant false WARN on first sight. Empty TARGETS ran forever
// warning nothing. Duplicate namespace/name collide in the
// estimator (keyed ns/name; same name, other ns is fine).
// All are config errors: refuse to start.
func validateTargets(targets map[string]Target) error {
	if len(targets) == 0 {
		return fmt.Errorf("TARGETS empty: nothing to watch")
	}
	seen := map[string]string{}
	for uid, cfg := range targets {
		if uid == "" || cfg.Name == "" {
			return fmt.Errorf("target uid/name must be non-empty (uid=%q name=%q)", uid, cfg.Name)
		}
		if cfg.WarnGrowthMiB <= 0 {
			return fmt.Errorf("target %s: warn_growth_mib must be > 0, got %v", cfg.Name, cfg.WarnGrowthMiB)
		}
		if cfg.WarnAbsBytes < 0 {
			return fmt.Errorf("target %s: warn_abs_bytes must be >= 0", cfg.Name)
		}
		if prev, dup := seen[cfg.key()]; dup {
			return fmt.Errorf("target %s used by two uids (%s, %s): estimator is keyed by namespace/name", cfg.key(), prev, uid)
		}
		seen[cfg.key()] = uid
	}
	return nil
}

// pollableRefs (phase85 final audit, leg B LOW wart): a discovery
// ref with no identity pin (conflict dropped it, or slice had no
// nodeName/targetRef) must NOT be polled with a fallback/IP SNI
// when a private CA is configured: that either fails hostname
// check (wasted cycle, leg B) or, worse, could match a cert that
// is not the node's. Skip it, fail closed, estimator covers the
// gap. Static AGENTS refs get TLS_SERVER_NAME applied at load
// instead, so they are not affected.
// Phase90 leg B shared agent identity (DaemonSet mode):
// AGENT_TLS_SERVER_NAME=<name> means every agent presents ONE shared
// server cert with SAN DNS:<name> (one Secret, DaemonSet on any node,
// no per-node cert, no CA key in the cluster). TLS then proves "an
// agent", not "this node". Node binding moves to the payload: the
// agent NODE_ID (fieldRef spec.nodeName in the bundle) must equal
// the EndpointSlice nodeName for that IP, else the poll is dropped
// fail closed (nodeIDOK). That stops wrong-node wiring / IP reuse;
// it is NOT a cryptographic per-node proof: a stolen shared agent
// key + token can fake node_id. Per-node certs (CSR API / signer)
// remain the stronger design, UNTESTED here. Default empty = old
// per-node cert pinning, unchanged.
func pollableRefs(refs []AgentRef, caConfigured bool, shared string) (ok, pinMissing []AgentRef) {
	for _, r := range refs {
		if shared != "" {
			if r.Node == "" {
				pinMissing = append(pinMissing, r) // cannot bind node_id
				continue
			}
			r.ServerName = shared
			ok = append(ok, r)
		} else if caConfigured && r.ServerName == "" {
			pinMissing = append(pinMissing, r)
		} else {
			ok = append(ok, r)
		}
	}
	return ok, pinMissing
}

// nodeIDOK: payload node_id binding. On in shared mode (always) and
// in per-node CSR mode when AGENT_NODE_ID_BIND=1 (agent NODE_ID =
// fieldRef spec.nodeName; phase91 leg B). When on: empty expected
// Node or mismatched/empty payload node_id = reject the whole
// totals snapshot (never merge it). Second lock behind TLS SNI pin.
func nodeIDOK(ref AgentRef, d *Totals, bind bool) bool {
	if !bind {
		return true
	}
	return ref.Node != "" && d != nil && d.NodeID == ref.Node
}

// loadSharedAgentIdentity validates AGENT_TLS_SERVER_NAME: one DNS
// label-ish name, no wildcard (wildcard would widen the shared key).
func loadSharedAgentIdentity(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if len(v) > 253 || strings.ContainsAny(v, " */\\\t") ||
		strings.HasPrefix(v, ".") || strings.HasSuffix(v, ".") ||
		strings.Contains(v, "..") {
		return "", fmt.Errorf("AGENT_TLS_SERVER_NAME %q: want one DNS name, no wildcard", v)
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return "", fmt.Errorf("AGENT_TLS_SERVER_NAME %q: lowercase DNS name only", v)
		}
	}
	return v, nil
}

func refsEqual(a, b []AgentRef) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func main() {
	port := int(envf("AGENT_PORT", 8080))
	timeoutS := math.Min(0.4, math.Max(0.05, envf("AGENT_TIMEOUT_S", 0.4)))
	pollS := math.Min(5, math.Max(0.05, envf("POLL_S", 0.5))) // clamp: negative/0 = busy-loop CPU
	staleS := envf("STALE_S", 6)
	durS := envf("RUN_S", 0)
	ns := os.Getenv("DISCOVERY_NS")
	if ns == "" {
		ns = "rcdr-lab"
	}
	if !validNamespace(ns) {
		fmt.Fprintf(os.Stderr, "DISCOVERY_NS=%q is not a valid namespace name\n", ns)
		os.Exit(2)
	}
	targetNS, tnsErr := parseTargetNamespaces(os.Getenv("TARGET_NAMESPACES"), ns)
	if tnsErr != nil {
		fmt.Fprintln(os.Stderr, tnsErr)
		os.Exit(2)
	}
	dynamicOn := envBool("DYNAMIC_TARGETS", false)
	targetMode := os.Getenv("TARGET_MODE")
	if targetMode == "" {
		targetMode = "poll"
	}
	discMode := os.Getenv("DISCOVERY_MODE")
	if discMode == "" {
		discMode = "poll"
	}
	if (targetMode != "poll" && targetMode != "watch") ||
		(discMode != "poll" && discMode != "watch") {
		fmt.Fprintln(os.Stderr, "TARGET_MODE/DISCOVERY_MODE must be poll|watch")
		os.Exit(2)
	}
	pol, perr := loadPolicy()
	if perr != nil {
		fmt.Fprintln(os.Stderr, "threshold policy:", perr)
		os.Exit(2)
	}
	sharedAgentTLS, sharedErr := loadSharedAgentIdentity(os.Getenv("AGENT_TLS_SERVER_NAME"))
	if sharedErr != nil {
		fmt.Fprintln(os.Stderr, sharedErr)
		os.Exit(2)
	}
	if sharedAgentTLS != "" {
		emit(map[string]any{"event": "agent-tls-identity", "mode": "shared",
			"server_name": sharedAgentTLS,
			"note":        "one shared agent server cert for all nodes (DaemonSet); payload node_id must equal EndpointSlice nodeName or poll dropped; NOT per-node cryptographic proof"})
	}
	nodeIDBind := envBool("AGENT_NODE_ID_BIND", false) || sharedAgentTLS != ""
	if nodeIDBind && sharedAgentTLS == "" {
		emit(map[string]any{"event": "agent-tls-identity", "mode": "per-node-csr",
			"note": "agent cert SAN must equal EndpointSlice nodeName (SNI pin) and payload node_id must equal it too, else poll dropped fail closed"})
	}
	sharedWarnedOn := envBool("SHARED_WARNED", false)
	// Phase89: admission guard label detection (guard89.go).
	guardLbl, guardOn, guardHeal, guardErr := loadGuardConfig()
	if guardErr != nil {
		fmt.Fprintln(os.Stderr, guardErr)
		os.Exit(2)
	}
	watchForceOldRV = envBool("WATCH_FORCE_OLD_RV", false)
	watchTimeoutS = int(envf("WATCH_TIMEOUT_S", 120))
	if watchTimeoutS < 1 {
		watchTimeoutS = 1
	}
	if watchTimeoutS > 300 {
		watchTimeoutS = 300
	}
	emit(map[string]any{"event": "threshold-policy",
		"default_warn_growth_mib": pol.DefaultGrowthMiB,
		"min_warn_growth_mib":     pol.MinGrowthMiB,
		"ceiling_warn_growth_mib": pol.ceilingGrowthMiB(),
		"min_warn_abs_bytes":      pol.MinWarnAbsBytes,
		"max_warn_abs_bytes":      pol.MaxWarnAbsBytes,
		"max_warn_abs_pct":        pol.MaxWarnAbsPct,
		"shared_warned":           sharedWarnedOn, "watch_timeout_s": watchTimeoutS,
		"target_namespaces": targetNS, "discovery_ns": ns,
		"note": "annotations may lower within bounds, never raise above ceiling (clamped); absolute annotations need operator bound"})
	if err := loadSharedWarnedKey(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if sharedWarnedOn && len(sharedWarnedKey) == 0 {
		emit(map[string]any{"event": "config-warn",
			"note": "SHARED_WARNED on without SHARED_WARNED_KEY_FILE: rcdr.io/warned is UNSIGNED and forgeable by anyone who can patch target Pods (missed WARN); set the same key file on every replica or block that annotation in admission"})
	}
	// Phase88: rotation/mixed-rollout state, greppable at startup.
	// Phase89: allow_v1_until/allow_v1_active show the expiry.
	allowV1Until, allowV1Active := allowV1Status()
	emit(map[string]any{"event": "shared-warned-key-config",
		"signed":           len(sharedWarnedKey) > 0,
		"prev_verify_only": len(sharedWarnedPrevKey) > 0,
		"allow_v1":         sharedWarnedAllowV1,
		"allow_v1_until":   allowV1Until,
		"allow_v1_active":  allowV1Active})
	if sharedWarnedAllowV1 && len(sharedWarnedKey) > 0 && allowV1Active {
		emit(map[string]any{"event": "config-warn",
			"allow_v1_until": allowV1Until,
			"note":           "SHARED_WARNED_ALLOW_V1=1: UNSIGNED v1 rcdr.io/warned is ACCEPTED despite a signing key (mixed-rollout window only) and is forgeable by anyone who can patch target Pods (missed WARN); it auto-expires at allow_v1_until (unix seconds; default startup+3600s, set SHARED_WARNED_ALLOW_V1_UNTIL or SHARED_WARNED_ALLOW_V1_UNTIL_FILE (mounted ConfigMap) for a fixed deadline that survives restart) and v1 is rejected after that; remove ALLOW_V1 once every replica signs v2"})
	}
	if sharedWarnedAllowV1 && len(sharedWarnedKey) > 0 && !allowV1Active {
		emit(map[string]any{"event": "config-warn",
			"allow_v1_until": allowV1Until,
			"note":           "SHARED_WARNED_ALLOW_V1=1 but the allow-v1 window is already expired (allow_v1_until in the past): unsigned v1 is REJECTED; old replicas still writing v1 will duplicate WARN until they sign v2"})
	}
	if os.Getenv("SHARED_WARNED_KEY_PREV_FILE") != "" && len(sharedWarnedPrevKey) == 0 {
		emit(map[string]any{"event": "config-warn",
			"note": "SHARED_WARNED_KEY_PREV_FILE set but prev file empty/absent: no verify-only key loaded (normal before rotation / after prev drop; if a rotation window was expected, prev-signed annotations will be rejected)"})
	}
	if len(targetNS) > 1 {
		emit(map[string]any{"event": "config-warn", "target_namespaces": targetNS,
			"note": "agent reports ONE namespace per process (ALLOW_NS): run one agent per target namespace per node, or targets in other namespaces get no exact totals (estimator only)"})
	}
	targetSelector := os.Getenv("TARGET_LABEL_SELECTOR")
	if targetSelector == "" {
		targetSelector = "rcdr.io/target=true"
	}
	targets := map[string]Target{}
	if v := os.Getenv("TARGETS"); v != "" {
		if err := json.Unmarshal([]byte(v), &targets); err != nil {
			fmt.Fprintln(os.Stderr, "TARGETS:", err)
			os.Exit(2)
		}
	}
	if len(targets) > 0 || !dynamicOn {
		if err := validateTargets(targets); err != nil {
			fmt.Fprintln(os.Stderr, "TARGETS:", err)
			os.Exit(2)
		}
	}
	staticUIDs := map[string]bool{}
	for uid := range targets {
		staticUIDs[uid] = true
	}
	uids := make([]string, 0, len(targets))
	for uid := range targets {
		uids = append(uids, uid)
	}
	sort.Strings(uids)

	c := &client{
		port: port, timeout: time.Duration(timeoutS * float64(time.Second)),
		recycleBefore: time.Duration(envf("CERT_RECYCLE_BEFORE_S", 3600)) * time.Second,
		recycleEvery:  time.Duration(envf("CERT_RECYCLE_INTERVAL_S", 10)) * time.Second,
		caFile:        os.Getenv("CA_FILE"), certFile: os.Getenv("CLIENT_CERT_FILE"),
		keyFile:    os.Getenv("CLIENT_KEY_FILE"),
		transports: map[string]*http.Transport{}, names: map[string]string{},
		ports: map[string]int{}, lastRecycle: map[string]time.Time{},
	}
	if err := c.loadMaterial(); err != nil {
		fmt.Fprintln(os.Stderr, "tls material:", err)
		os.Exit(2)
	}

	store, err := loadState(os.Getenv("STATE_FILE"))
	if err != nil {
		emit(map[string]any{"event": "state-load-error", "err": err.Error(),
			"note": "starting empty; corrupt state not trusted"})
	}
	base := map[string]int64{}
	warned := map[string]bool{}
	var estimator *Estimator
	if envBool("ESTIMATOR", true) {
		estimator = newEstimator()
	}
	for _, uid := range uids {
		cfg := targets[uid]
		if st := store.get(uid); st != nil {
			if st.WarnAbs != 0 {
				base[uid] = st.WarnAbs
			}
			if st.Warned {
				warned[uid] = true
			}
			if st.EstB != nil && estimator != nil {
				estimator.SetB(cfg.key(), float64(*st.EstB))
			}
			if st.WarnAbs != 0 || st.Warned || st.EstB != nil {
				emit(map[string]any{"event": "recovered-state", "uid": uid,
					"name": cfg.Name, "namespace": cfg.Namespace, "warn_abs": st.WarnAbs, "warned": st.Warned})
			}
		}
		if _, ok := base[uid]; !ok && cfg.WarnAbsBytes != 0 {
			base[uid] = cfg.WarnAbsBytes
		}
	}

	summaryMode := os.Getenv("SUMMARY_MODE")
	if summaryMode == "" {
		summaryMode = "feed"
	}
	if summaryMode != "feed" && summaryMode != "real" {
		fmt.Fprintln(os.Stderr, "SUMMARY_MODE must be feed|real")
		os.Exit(2)
	}
	leaderOn := envBool("LEADER_ELECTION", false)
	discSvc, discFile := os.Getenv("DISCOVERY_SVC"), os.Getenv("DISCOVERY_FILE")
	discSource := os.Getenv("DISCOVERY_SOURCE")
	if discSource == "" {
		discSource = "auto"
	}
	var k8s *k8sClient
	if leaderOn || summaryMode == "real" || dynamicOn || sharedWarnedOn ||
		guardOn || (discSvc != "" && discFile == "") {
		var err error
		k8s, err = newK8sClient(ns)
		if err != nil {
			fmt.Fprintln(os.Stderr, "k8s client:", err)
			os.Exit(2)
		}
	}
	// Estimator-only tier (phase93 chart strip) has no CA_FILE and
	// no discovery by design; warn only when agents are polled.
	if os.Getenv("CA_FILE") == "" && (discSvc != "" || os.Getenv("AGENTS") != "") {
		emit(map[string]any{"event": "config-warn",
			"note": "CA_FILE empty: agent TLS uses system roots; private agent CA will fail closed, bearer token still only sent over verified TLS"})
	}
	var leader *Leader
	stopLeader := make(chan struct{})
	defer close(stopLeader)
	if leaderOn {
		leader = newLeader(k8s, ns)
		go leader.Run(stopLeader)
	}
	canWarn := func() bool { return leader == nil || leader.Active() }
	// Phase89: admission guard label checker (guard89.go), async
	// so it can never block WARN. Runs on every replica.
	var guard *guardChecker
	stopGuard := make(chan struct{})
	defer close(stopGuard)
	if guardOn {
		guard = newGuardChecker(k8s, targetNS, guardLbl, guardHeal)
		emit(map[string]any{"event": "admission-guard-config",
			"label": guardLbl.raw, "namespaces": targetNS,
			"self_heal": guardHeal, "check_every_s": guardCheckEvery.Seconds(),
			"note": "needs namespaces get (resourceNames-scoped ClusterRole)" +
				map[bool]string{true: " + namespaces patch for self-heal (can change all namespace labels/annotations)", false: "; detection only, no patch grant"}[guardHeal]})
		go guard.run(stopGuard)
	}
	// Phase91 leg B: per-node CSR signer (csr_signer91.go). Runs on
	// every replica; approval/status races lose with 409, ignored.
	if envBool("CSR_SIGNER", false) && k8s == nil {
		var err error
		k8s, err = newK8sClient(ns)
		if err != nil {
			fmt.Fprintln(os.Stderr, "k8s client (csr signer):", err)
			os.Exit(2)
		}
	}
	csrSigner, csrErr := loadCSRSigner(k8s, ns)
	if csrErr != nil {
		fmt.Fprintln(os.Stderr, "csr signer:", csrErr)
		os.Exit(2)
	}
	stopCSR := make(chan struct{})
	defer close(stopCSR)
	if csrSigner != nil {
		go csrSigner.run(stopCSR)
	}
	// Standby shadow-warned (takeover duplicate fix, takeover.go).
	shadow := newShadowTracker(envf("STANDBY_SHADOW_GRACE_S", 3))
	holderFresh := func() bool {
		return leader != nil && leader.StandbyHolderFresh()
	}
	var summary *summaryPoller
	if summaryMode == "real" && estimator != nil {
		summary = newSummaryPoller(k8s, ns)
	}
	summaryFeed := os.Getenv("SUMMARY_FEED")
	if summaryFeed == "" {
		summaryFeed = "/shared/summary.jsonl"
	}
	estGate := os.Getenv("EST_GATE")
	if estGate == "" {
		estGate = "sanity3"
	}
	estSustainedS := envf("EST_SUSTAINED_S", 50)
	estNoexact := envBool("EST_NOEXACT", false)
	estMinDegradedS := envf("EST_MIN_DEGRADED_S", 6)

	var refs []AgentRef
	if v := os.Getenv("AGENTS"); v != "" {
		var raw []struct {
			IP         string `json:"ip"`
			ServerName string `json:"server_name"`
			Port       int    `json:"port"`
		}
		if err := json.Unmarshal([]byte(v), &raw); err != nil {
			fmt.Fprintln(os.Stderr, "AGENTS:", err)
			os.Exit(2)
		}
		for _, r := range raw {
			name := r.ServerName
			if name == "" {
				// Static AGENTS only: explicit operator fallback.
				// Discovery refs never get this (pin or skip).
				name = os.Getenv("TLS_SERVER_NAME")
			}
			refs = append(refs, AgentRef{IP: r.IP, ServerName: name, Port: r.Port})
		}
	}

	persist := func(uid string, cfg Target, caller string) {
		if err := store.update(uid, func(st *uidState) {
			st.Name = cfg.Name
			if b, ok := base[uid]; ok {
				st.WarnAbs = b
			}
			st.Warned = warned[uid]
			if estimator != nil {
				if bv, ok := estimator.BOf(cfg.key()); ok {
					iv := int64(bv)
					st.EstB = &iv
				}
			}
		}); err != nil {
			emit(map[string]any{"event": "persist-error", "uid": uid,
				"name": cfg.Name, "namespace": cfg.Namespace, "caller": caller, "err": err.Error()})
		}
	}

	shadowMark := func(uid string, cfg Target, source string) {
		warned[uid] = true
		emit(map[string]any{"event": "standby-warned-shadow", "uid": uid,
			"name": cfg.Name, "namespace": cfg.Namespace, "source": source, "holder": func() string {
				_, h, _, _, _, _ := leader.snapshot()
				return h
			}(),
			"note": "over line for grace with fresh holder: leader assumed warned, no WARN emitted, takeover will not re-warn"})
		persist(uid, cfg, "standby-shadow")
	}

	// Phase87 shared warned-state: leader patches Pod annotation
	// after WARN emit; standby/new leader adopts it (warned.go).
	sharedPatches, sharedPatchErrs, sharedAdopted := 0, 0, 0
	patchWarned := func(uid string, cfg Target, source string) {
		if !sharedWarnedOn || k8s == nil {
			return
		}
		t0 := time.Now()
		if err := k8s.patchPodWarned(cfg.Namespace, cfg.Name, uid, base[uid], nowS()); err != nil {
			sharedPatchErrs++
			emit(map[string]any{"event": "shared-warned-persist-error", "uid": uid,
				"name": cfg.Name, "namespace": cfg.Namespace, "source": source, "err": trunc(err.Error(), 160),
				"note": "WARN already emitted; shadow grace is fallback, dup possible on takeover inside grace"})
			return
		}
		sharedPatches++
		emit(map[string]any{"event": "shared-warned-persisted", "uid": uid,
			"name": cfg.Name, "namespace": cfg.Namespace, "source": source, "warn_abs": base[uid],
			"patch_ms": math.Round(float64(time.Since(t0).Microseconds())/10) / 100})
	}
	adoptShared := func(uid string, cfg Target) bool {
		if warned[uid] || !sharedSuppress(cfg.SharedWarnedAbs, base[uid]) {
			return false
		}
		warned[uid] = true
		sharedAdopted++
		shadow.forget(uid)
		emit(map[string]any{"event": "shared-warned-adopted", "uid": uid,
			"name": cfg.Name, "namespace": cfg.Namespace, "shared_warn_abs": cfg.SharedWarnedAbs,
			"warn_abs": base[uid],
			"note":     "leader already warned (shared annotation, uid match): no WARN emitted"})
		persist(uid, cfg, "shared-warned-adopted")
		return true
	}

	polls, pollErrors := 0, 0
	var latMs, cycleMs []float64
	degradedSince := map[string]float64{}
	noexactSince := map[string]float64{}
	lastExact := map[string]*lastExactT{}
	estBPersisted := map[string]bool{}
	estGateHeld := map[string]bool{}
	estShadow := map[string]bool{}
	lastDisc, lastSummary := 0.0, 0.0
	// Discovery API poll is async (phase85 final audit): it used
	// to block the main loop up to 5s (+5s Endpoints fallback) on
	// an apiserver hang, delaying exact WARN. Result is applied
	// in the main loop, so refs stay single-threaded.
	type discResult struct {
		refs []AgentRef
		via  string
		err  error
	}
	discCh := make(chan discResult, 64)
	discRunning := false
	pinMissingSeen := map[string]bool{}
	nodeMismatchSeen := map[string]bool{}
	basePersisted := map[string]bool{}
	for uid := range base {
		if st := store.get(uid); st != nil && st.WarnAbs != 0 {
			basePersisted[uid] = true
		}
	}

	// ---- phase86 dynamic targets + watch streams ----
	type dynSnap struct {
		targets  map[string]Target
		rejected map[string]string
		via      string
		err      error
	}
	dynCh := make(chan dynSnap, 64)
	dynWatchStats := &watchStats{}
	discWatchStats := &watchStats{}
	dynamicUIDs := map[string]bool{}
	rejectedSeen := map[string]string{}
	clampSeen := map[string]string{}
	staleWarnedSeen := map[string]string{}
	dynRunning := false
	lastDyn := 0.0
	podsPathFor := func(tns string) string {
		return fmt.Sprintf("/api/v1/namespaces/%s/pods?labelSelector=%s",
			url.PathEscape(tns), url.QueryEscape(targetSelector))
	}
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	dynAgg := newDynAggregator()
	if dynamicOn && targetMode == "watch" {
		for _, tns := range targetNS {
			tns := tns
			go k8s.listWatch(stopWatch, "pods-"+tns, podsPathFor(tns), podKey,
				func(items map[string]json.RawMessage) {
					raws := make([]json.RawMessage, 0, len(items))
					for _, r := range items {
						raws = append(raws, r)
					}
					t, rej, err := targetsFromRawPods(raws, pol)
					if err != nil {
						dynCh <- dynSnap{nil, nil, "watch-pods-" + tns, err}
						return
					}
					mt, mr := dynAgg.update(tns, t, rej)
					dynCh <- dynSnap{mt, mr, "watch-pods-" + tns, nil}
				}, dynWatchStats)
		}
	}
	if discSvc != "" && discFile == "" && discMode == "watch" {
		slicePath := fmt.Sprintf(
			"/apis/discovery.k8s.io/v1/namespaces/%s/endpointslices?labelSelector=%s",
			url.PathEscape(ns),
			url.QueryEscape("kubernetes.io/service-name="+discSvc))
		go k8s.listWatch(stopWatch, "endpointslices", slicePath, sliceKey,
			func(items map[string]json.RawMessage) {
				refs, err := refsFromSliceItems(items)
				discCh <- discResult{refs, "watch-slice", err}
			}, discWatchStats)
	}
	// applyDyn diffs one dynamic snapshot into targets (main
	// loop only, single-threaded). Static TARGETS uids are never
	// managed/removed by dynamic discovery.
	applyDyn := func(snap dynSnap) {
		if snap.err != nil {
			emit(map[string]any{"event": "target-discovery-error",
				"via": snap.via, "err": trunc(snap.err.Error(), 120)})
			return
		}
		for uid, reason := range snap.rejected {
			if rejectedSeen[uid] != reason {
				rejectedSeen[uid] = reason
				emit(map[string]any{"event": "target-rejected", "uid": uid,
					"reason": reason, "via": snap.via,
					"note": "invalid annotation: not tracked, fail closed"})
			}
		}
		for uid := range rejectedSeen {
			if _, bad := snap.rejected[uid]; !bad {
				delete(rejectedSeen, uid)
			}
		}
		for uid, cfg := range snap.targets {
			if cfg.Clamped != "" && clampSeen[uid] != cfg.Clamped {
				clampSeen[uid] = cfg.Clamped
				emit(map[string]any{"event": "target-clamped", "uid": uid,
					"name": cfg.Name, "namespace": cfg.Namespace, "clamped": cfg.Clamped,
					"warn_growth_mib": cfg.WarnGrowthMiB, "warn_abs_bytes": cfg.WarnAbsBytes,
					"via": snap.via, "note": "annotation above operator ceiling: clamped, still tracked"})
			}
			if cfg.SharedWarnedRaw != "" && staleWarnedSeen[uid] != cfg.SharedWarnedRaw {
				staleWarnedSeen[uid] = cfg.SharedWarnedRaw
				emit(map[string]any{"event": "shared-warned-stale-ignored", "uid": uid,
					"name": cfg.Name, "namespace": cfg.Namespace, "value": trunc(cfg.SharedWarnedRaw, 120),
					"via": snap.via, "note": "uid mismatch/malformed: not suppressed, WARN normally"})
			}
		}
		changed := false
		for uid, cfg := range snap.targets {
			if staticUIDs[uid] {
				continue
			}
			if cur, ok := targets[uid]; ok {
				if !targetEqual(cur, cfg) {
					targets[uid] = cfg
					changed = true
					// Operator set/changed absolute truth:
					// move base to it. Growth-only change
					// does not move an existing base.
					if cfg.WarnAbsBytes != 0 && base[uid] != cfg.WarnAbsBytes {
						base[uid] = cfg.WarnAbsBytes
						delete(basePersisted, uid)
					}
					emit(map[string]any{"event": "target-updated", "uid": uid,
						"name": cfg.Name, "namespace": cfg.Namespace, "warn_growth_mib": cfg.WarnGrowthMiB,
						"warn_abs_bytes": cfg.WarnAbsBytes, "clamped": cfg.Clamped,
						"shared_warned_abs": cfg.SharedWarnedAbs, "via": snap.via})
				}
				continue
			}
			collision := ""
			for ouid, ocfg := range targets {
				if ocfg.key() == cfg.key() && ouid != uid {
					collision = ouid
				}
			}
			if collision != "" {
				if rejectedSeen[uid] != "name-collision" {
					rejectedSeen[uid] = "name-collision"
					emit(map[string]any{"event": "target-rejected", "uid": uid,
						"name": cfg.Name, "namespace": cfg.Namespace, "via": snap.via,
						"reason": "namespace/name already tracked under uid " + collision +
							" (estimator keyed by namespace/name)"})
				}
				continue
			}
			targets[uid] = cfg
			dynamicUIDs[uid] = true
			changed = true
			if st := store.get(uid); st != nil {
				if st.WarnAbs != 0 {
					base[uid] = st.WarnAbs
					basePersisted[uid] = true
				}
				if st.Warned {
					warned[uid] = true
				}
				if st.EstB != nil && estimator != nil {
					estimator.SetB(cfg.key(), float64(*st.EstB))
				}
			}
			if _, ok := base[uid]; !ok && cfg.WarnAbsBytes != 0 {
				base[uid] = cfg.WarnAbsBytes
			}
			emit(map[string]any{"event": "target-added", "uid": uid,
				"name": cfg.Name, "namespace": cfg.Namespace, "warn_growth_mib": cfg.WarnGrowthMiB,
				"warn_abs_bytes": cfg.WarnAbsBytes, "clamped": cfg.Clamped,
				"shared_warned_abs": cfg.SharedWarnedAbs, "via": snap.via,
				"created_t": cfg.CreatedT, "emptydir_vols": cfg.EmptydirVols})
		}
		for uid := range dynamicUIDs {
			if _, ok := snap.targets[uid]; ok {
				continue
			}
			cfg := targets[uid]
			delete(targets, uid)
			delete(dynamicUIDs, uid)
			delete(base, uid)
			delete(warned, uid)
			delete(degradedSince, uid)
			delete(noexactSince, uid)
			delete(lastExact, uid)
			delete(estBPersisted, uid)
			delete(basePersisted, uid)
			delete(estGateHeld, uid)
			delete(estShadow, uid)
			delete(clampSeen, uid)
			delete(staleWarnedSeen, uid)
			shadow.forget(uid)
			if estimator != nil {
				estimator.Forget(cfg.key())
			}
			if err := store.delete(uid); err != nil {
				emit(map[string]any{"event": "persist-error", "uid": uid,
					"name": cfg.Name, "namespace": cfg.Namespace, "caller": "target-removed",
					"err": err.Error()})
			}
			changed = true
			emit(map[string]any{"event": "target-removed", "uid": uid,
				"name": cfg.Name, "namespace": cfg.Namespace, "via": snap.via})
		}
		if changed {
			uids = uids[:0]
			for uid := range targets {
				uids = append(uids, uid)
			}
			sort.Strings(uids)
		}
	}
	summaryRunning := false
	var summaryMu sync.Mutex
	start := time.Now()
	lastHB := time.Time{}

	for {
		if durS > 0 && time.Since(start).Seconds() >= durS {
			emit(map[string]any{"event": "done", "polls": polls,
				"poll_errors": pollErrors, "warned": len(warned)})
			return
		}
		now := nowS()
		if dynamicOn {
		drainDyn:
			for {
				select {
				case snap := <-dynCh:
					if snap.via == "poll-pods" {
						dynRunning = false
					}
					applyDyn(snap)
				default:
					break drainDyn
				}
			}
			if targetMode == "poll" && !dynRunning && now-lastDyn >= 1.0 {
				lastDyn, dynRunning = now, true
				go func() {
					// All namespaces or none: a partial list
					// would mass-remove the failed namespace.
					mt := map[string]Target{}
					mr := map[string]string{}
					for _, tns := range targetNS {
						raw, err := k8s.do("GET", podsPathFor(tns), nil, 5*time.Second)
						if err != nil {
							dynCh <- dynSnap{nil, nil, "poll-pods", err}
							return
						}
						var lst struct {
							Items []json.RawMessage `json:"items"`
						}
						if err := json.Unmarshal(raw, &lst); err != nil {
							dynCh <- dynSnap{nil, nil, "poll-pods", err}
							return
						}
						t, rej, err := targetsFromRawPods(lst.Items, pol)
						if err != nil {
							dynCh <- dynSnap{nil, nil, "poll-pods", err}
							return
						}
						for uid, cfg := range t {
							mt[uid] = cfg
						}
						for uid, r := range rej {
							mr[uid] = r
						}
					}
					dynCh <- dynSnap{mt, mr, "poll-pods", nil}
				}()
			}
			// dynRunning cleared only when the poll result is
			// applied above: polls never overlap, so snapshots
			// cannot apply out of order (stale list removing a
			// fresh target). 5s client timeout bounds a hang.
		}
		if discFile != "" {
			if data, err := os.ReadFile(discFile); err == nil {
				if r, kind, err := parseDiscovery(data); err == nil {
					if !refsEqual(r, refs) {
						emit(map[string]any{"event": "discovery",
							"via": "file-" + kind, "agents": len(r)})
					}
					refs = r
				}
			}
		} else if discSvc != "" {
		drainDisc:
			for {
				select {
				case dr := <-discCh:
					if discMode == "poll" {
						discRunning = false
					}
					if dr.err == nil {
						if !refsEqual(dr.refs, refs) {
							emit(map[string]any{"event": "discovery", "via": dr.via, "agents": len(dr.refs)})
						}
						refs = dr.refs
					} else {
						emit(map[string]any{"event": "discovery-error",
							"err": trunc(dr.err.Error(), 120)})
					}
				default:
					break drainDisc
				}
			}
			if discMode == "poll" && !discRunning && now-lastDisc >= 1.0 {
				lastDisc, discRunning = now, true
				go func() {
					r, via, err := k8s.discoveryPoll(discSvc, discSource)
					discCh <- discResult{r, via, err}
				}()
			}
		}
		if estimator != nil && summaryMode == "feed" {
			estimator.PollFeed(summaryFeed)
		}
		if summary != nil && now-lastSummary >= 2.0 {
			summaryMu.Lock()
			if !summaryRunning {
				summaryRunning, lastSummary = true, now
				snap := make(map[string]Target, len(targets))
				for uid, cfg := range targets {
					snap[uid] = cfg
				}
				go func(at float64) {
					summary.pollOnce(at, snap, estimator, canWarn())
					summaryMu.Lock()
					summaryRunning = false
					summaryMu.Unlock()
				}(now)
			}
			summaryMu.Unlock()
		}

		c.prepare()
		c.prune(refs)
		pollRefs, pinMissing := pollableRefs(refs, c.caFile != "", sharedAgentTLS)
		for _, r := range pinMissing {
			if !pinMissingSeen[r.IP] {
				pinMissingSeen[r.IP] = true
				emit(map[string]any{"event": "discovery-pin-missing", "ip": r.IP,
					"note": "no identity pin (or shared mode: no nodeName to bind node_id): not polled, fail closed, estimator covers"})
			}
		}
		for ip := range pinMissingSeen {
			still := false
			for _, r := range pinMissing {
				if r.IP == ip {
					still = true
				}
			}
			if !still {
				delete(pinMissingSeen, ip)
			}
		}
		token := readToken()
		cycleT0 := time.Now()
		type res struct {
			ref AgentRef
			d   *Totals
			lat time.Duration
			err error
		}
		results := make(chan res, len(pollRefs))
		var wg sync.WaitGroup
		for _, ref := range pollRefs {
			wg.Add(1)
			go func(ref AgentRef) {
				defer wg.Done()
				d, lat, err := c.poll(context.Background(), ref, token)
				results <- res{ref, d, lat, err}
			}(ref)
		}
		wg.Wait()
		close(results)
		cycleMs = append(cycleMs, float64(time.Since(cycleT0).Microseconds())/1000)
		if len(cycleMs) > 200 {
			cycleMs = cycleMs[len(cycleMs)-200:]
		}
		now = nowS()
		live := 0
		merged := map[string]Pod{}
		mergedIP := map[string]string{}
		for r := range results {
			if r.err != nil {
				pollErrors++
				continue
			}
			if !nodeIDOK(r.ref, r.d, nodeIDBind) {
				pollErrors++
				key := r.ref.IP + "|" + r.ref.Node + "|" + r.d.NodeID
				if !nodeMismatchSeen[key] {
					nodeMismatchSeen[key] = true
					emit(map[string]any{"event": "agent-node-id-mismatch",
						"ip": r.ref.IP, "expected_node": r.ref.Node,
						"got_node_id": r.d.NodeID,
						"note":        "node_id binding: totals dropped fail closed, estimator covers"})
				}
				continue
			}
			polls++
			latMs = append(latMs, float64(r.lat.Microseconds())/1000)
			if len(latMs) > 1000 {
				latMs = latMs[len(latMs)-1000:]
			}
			if r.d.AgentLastEventT == 0 || now-r.d.AgentLastEventT > staleS {
				continue
			}
			live++
			for uid, p := range r.d.Pods {
				if cur, ok := merged[uid]; !ok || p.Total > cur.Total {
					merged[uid] = p
					mergedIP[uid] = r.ref.IP
				}
			}
		}

		// Decision: exact first, estimator only when no exact.
		for _, uid := range uids {
			cfg := targets[uid]
			// Standby baseline persist on takeover (audit): a
			// baseline learned while standby was only in memory;
			// once this controller can warn, persist it before
			// any WARN depends on it.
			if canWarn() && !basePersisted[uid] {
				if _, ok := base[uid]; ok {
					persist(uid, cfg, "baseline-takeover")
					basePersisted[uid] = true
				}
			}
			if estimator != nil && !estBPersisted[uid] && canWarn() {
				if _, inBase := base[uid]; inBase {
					if _, ok := estimator.BOf(cfg.key()); ok {
						estBPersisted[uid] = true
						persist(uid, cfg, "est-b")
					}
				}
			}
			if p, hasExact := merged[uid]; hasExact {
				delete(degradedSince, uid)
				delete(noexactSince, uid)
				delete(estShadow, uid)
				if _, ok := base[uid]; !ok {
					var warnAbs int64
					var mode string
					if cfg.Dynamic {
						warnAbs, mode = resolveWarnAbsDynamic(cfg, p)
					} else {
						warnAbs, mode = resolveWarnAbs(cfg, p)
					}
					base[uid] = warnAbs
					emit(map[string]any{"event": "baseline", "uid": uid,
						"name": cfg.Name, "namespace": cfg.Namespace, "mode": mode, "warn_abs": warnAbs,
						"ip": mergedIP[uid]})
					if canWarn() {
						persist(uid, cfg, "baseline")
					}
				}
				tChange := now
				if prev := lastExact[uid]; prev != nil && prev.Total == p.Total {
					tChange = prev.TChange
				}
				lastExact[uid] = &lastExactT{T: now, Total: p.Total, TChange: tChange}
				adoptShared(uid, cfg)
				if p.Total >= base[uid] && !warned[uid] && !canWarn() {
					// Standby: shadow-mark after grace with fresh
					// holder (leader assumed warned); gap/young
					// crossings stay unmarked and warn on takeover.
					if shadow.observe(uid, holderFresh(), now) {
						shadowMark(uid, cfg, "exact")
					}
				} else if p.Total < base[uid] {
					shadow.forget(uid)
				}
				if p.Total >= base[uid] && !warned[uid] && canWarn() {
					warned[uid] = true
					emit(map[string]any{"event": "WARN", "uid": uid, "name": cfg.Name, "namespace": cfg.Namespace,
						"source": "exact", "degraded": false, "ip": mergedIP[uid],
						"measured_mib": math.Round(float64(p.Total)/Mi*10) / 10,
						"warn_abs_mib": math.Round(float64(base[uid])/Mi*10) / 10,
						"identity":     leaderIdentity(leader)})
					patchWarned(uid, cfg, "exact")
					persist(uid, cfg, "warn-exact")
					store.update(uid, func(st *uidState) {
						st.Source, st.WarnedT = "exact", now
					})
				}
				continue
			}
			if _, ok := degradedSince[uid]; !ok {
				degradedSince[uid] = now
			}
			degradedAge := now - degradedSince[uid]
			if _, ok := base[uid]; !ok && estNoexact && !warned[uid] && estimator != nil {
				if _, ok := noexactSince[uid]; !ok {
					noexactSince[uid] = now
				} else if now-noexactSince[uid] >= 12.0 {
					if bv, ok := estimator.BOf(cfg.key()); ok {
						warnBytes := cfg.WarnGrowthMiB * Mi
						ev0 := estimator.Evaluate(cfg.key(), cfg.WarnGrowthMiB, 1024, nil, estGate)
						var ageFirst, firstOwn *float64
						if ev0 != nil {
							firstOwn = ev0.FirstOwn
							if cfg.PodStartT != nil {
								ageFirst = fptr(ev0.FirstWall - *cfg.PodStartT)
							}
						}
						unknownLate := ageFirst == nil && firstOwn != nil &&
							*firstOwn >= 0.5*warnBytes
						late := !cfg.Dynamic && estGate == "sanity3" && firstOwn != nil &&
							(unknownLate || (ageFirst != nil &&
								((*ageFirst > 20.0 && *firstOwn >= 25*Mi) ||
									(*ageFirst > 10.0 && *firstOwn >= 0.5*warnBytes))))
						mode := "summary-b-noexact"
						if late {
							estimator.SetB(cfg.key(), 0)
							base[uid] = int64(warnBytes)
							mode = "summary-b-noexact-late-absolute"
							if unknownLate {
								mode += "-unknown-start"
							}
						} else {
							base[uid] = int64(bv + warnBytes)
						}
						degradedSince[uid] = noexactSince[uid]
						degradedAge = now - degradedSince[uid]
						emit(map[string]any{"event": "baseline", "uid": uid,
							"name": cfg.Name, "namespace": cfg.Namespace, "mode": mode, "warn_abs": base[uid],
							"noexact_age_s": math.Round((now-noexactSince[uid])*100) / 100})
						if canWarn() {
							persist(uid, cfg, "noexact-baseline")
						}
					}
				}
			}
			adoptShared(uid, cfg)
			if _, ok := base[uid]; !ok || warned[uid] || estimator == nil {
				continue
			}
			le := lastExact[uid]
			var anchorT *float64
			if le != nil {
				anchorT = fptr(le.T)
			}
			ev := estimator.Evaluate(cfg.key(), cfg.WarnGrowthMiB, 1024, anchorT, estGate)
			if ev == nil || !ev.Trig {
				continue
			}
			gateOk, gateWhy, eff := sanityGate(ev, le, base[uid], degradedAge, estGate, estSustainedS)
			if !gateOk {
				if !estGateHeld[uid] {
					estGateHeld[uid] = true
					emit(map[string]any{"event": "est-gate-held", "uid": uid,
						"name": cfg.Name, "namespace": cfg.Namespace,
						"degraded_age_s": math.Round(degradedAge*100) / 100,
						"est_mib":        mibOrNil(ev.Est), "eff_mib": mibOrNil(eff),
						"own_mib":      mibOrNil(ev.Own),
						"warn_abs_mib": math.Round(float64(base[uid])/Mi*10) / 10})
				}
				continue
			}
			if degradedAge < estMinDegradedS {
				if !estShadow[uid] {
					estShadow[uid] = true
					emit(map[string]any{"event": "est-shadow-would-warn", "uid": uid,
						"name": cfg.Name, "namespace": cfg.Namespace, "est_mib": mibOrNil(ev.Est),
						"degraded_age_s": math.Round(degradedAge*100) / 100,
						"note":           "held: degraded age < EST_MIN_DEGRADED_S"})
				}
				continue
			}
			if !canWarn() {
				// Estimator would-warn while standby: same
				// shadow rule as exact (grace + fresh holder).
				if shadow.observe(uid, holderFresh(), now) {
					shadowMark(uid, cfg, "estimator")
				}
				continue
			}
			warned[uid] = true
			emit(map[string]any{"event": "WARN", "uid": uid, "name": cfg.Name, "namespace": cfg.Namespace,
				"source": "estimator", "degraded": true,
				"degraded_age_s": math.Round(degradedAge*100) / 100,
				"est_mib":        mibOrNil(ev.Est),
				"est_warn_k_mib": math.Round(ev.WarnK/Mi*10) / 10,
				"est_B_mib":      math.Round(ev.B/Mi*10) / 10,
				"eph_mib":        mibOrNil(ev.Eph), "cache_mib": mibOrNil(ev.Cache),
				"feed_rows":  ev.Rows,
				"feed_age_s": math.Round((now-ev.LastWall)*100) / 100,
				"est_gate":   estGate, "gate_why": gateWhy,
				"eff_mib": mibOrNil(eff), "own_mib": mibOrNil(ev.Own),
				"warn_abs_mib": math.Round(float64(base[uid])/Mi*10) / 10,
				"identity":     leaderIdentity(leader)})
			patchWarned(uid, cfg, "estimator")
			persist(uid, cfg, "warn-estimator")
			store.update(uid, func(st *uidState) {
				st.Source, st.WarnedT = "estimator", now
			})
		}

		if time.Since(lastHB) >= 2*time.Second {
			lastHB = time.Now()
			last20 := cycleMs
			if len(last20) > 20 {
				last20 = last20[len(last20)-20:]
			}
			hb := map[string]any{"event": "hb", "live": live, "agents": len(refs),
				"pin_missing": len(pinMissingSeen),
				"polls":       polls, "poll_errors": pollErrors, "warned": len(warned),
				"targets":                  len(targets),
				"poll_lat_ms_med":          math.Round(pct(latMs, 0.5)*100) / 100,
				"poll_lat_ms_p95":          math.Round(pct(latMs, 0.95)*100) / 100,
				"poll_cycle_ms_med":        math.Round(pct(cycleMs, 0.5)*10) / 10,
				"poll_cycle_ms_p95":        math.Round(pct(cycleMs, 0.95)*10) / 10,
				"poll_cycle_ms_med_last20": math.Round(pct(last20, 0.5)*10) / 10,
				"poll_cycle_ms_p95_last20": math.Round(pct(last20, 0.95)*10) / 10}
			if estimator != nil {
				hb["est_rows"] = estimator.Rows()
			}
			if summary != nil {
				sp, se := summary.stats()
				hb["summary_polls"], hb["summary_errors"] = sp, se
			}
			if leader != nil {
				isL, holder, steps, stepErrs, degraded, lastOk := leader.snapshot()
				hb["role"] = "standby-warm"
				if leader.Active() {
					hb["role"] = "leader"
				}
				hb["is_leader"], hb["holder"] = isL, holder
				hb["identity"] = leader.identity
				hb["leader_steps"], hb["leader_step_errors"] = steps, stepErrs
				hb["api_degraded"] = degraded
				if lastOk > 0 {
					hb["lease_age_s"] = math.Round((now-lastOk)*100) / 100
				}
			} else {
				hb["role"] = "solo"
			}
			hb["targets_dynamic"] = len(dynamicUIDs)
			byNS := map[string]int{}
			for _, cfg := range targets {
				byNS[cfg.Namespace]++
			}
			hb["targets_by_ns"] = byNS
			hb["target_namespaces"] = targetNS
			hb["namespaces_listed"] = dynAgg.listedNS() // watch mode; typo/no-RBAC ns never appears here
			if guard != nil {
				hb["guard_label"] = guardLbl.raw
				hb["guard_label_ok"] = guard.snapshot() // per-ns; absent ns = unknown yet
			}
			hb["shared_warned_patches"] = sharedPatches
			hb["shared_warned_patch_errors"] = sharedPatchErrs
			hb["shared_warned_adopted"] = sharedAdopted
			if k8s != nil {
				hb["api_requests"] = k8s.apiRequests.Load()
				hb["api_bytes"] = k8s.apiBytes.Load()
			}
			hb["watch_events"] = dynWatchStats.events.Load() + discWatchStats.events.Load()
			hb["watch_relists"] = dynWatchStats.relists.Load() + discWatchStats.relists.Load()
			hb["watch_reconnects"] = dynWatchStats.reconnects.Load() + discWatchStats.reconnects.Load()
			hb["watch_errors"] = dynWatchStats.errors.Load() + discWatchStats.errors.Load()
			emit(hb)
		}
		time.Sleep(time.Duration(pollS * float64(time.Second)))
	}
}
