package main

// Minimal k8s REST client (stdlib only): Lease get/create/update,
// nodes list, nodes/proxy stats/summary, EndpointSlice/Endpoints
// discovery poll. Shapes mirror p84.py K8s + poll_summary_real +
// discovery poll. Phase86: list-watch streams in watch.go (Pods +
// EndpointSlices), dynamic targets in dynamic.go; poll modes kept
// for comparison/fallback. Persist is still a state file, not
// Pod annotations (labelled gap).
//
// Base URL: K8S_API_BASE, else KUBERNETES_SERVICE_HOST/PORT (the
// kubelet-injected apiserver IP, client-go in-cluster style: no
// cluster-DNS dependency; phase91 kind CoreDNS NXDOMAINed every
// name and the DNS-name default left both replicas standby), else
// https://kubernetes.default.svc.
// SA token re-read per request from K8S_TOKEN_FILE (default
// /var/run/secrets/kubernetes.io/serviceaccount/token) so token
// rotation is picked up.
// Phase85 final audit hardening: an http:// base is accepted
// ONLY for loopback (local fake-apiserver test seam); a
// non-loopback http base would send the SA bearer token in
// cleartext, so startup refuses it. For https, the CA file
// (K8S_CA_FILE, default SA ca.crt) must exist and parse, else
// startup refuses (no silent fallback to system roots);
// K8S_CA_FILE=system is the explicit opt-out.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type k8sClient struct {
	base        string
	ns          string
	tokenFile   string
	hc          *http.Client
	apiRequests atomic.Int64 // phase86: poll-vs-watch cost
	apiBytes    atomic.Int64 // response body bytes in
}

// validateK8SBase: https anywhere; http only loopback.
func validateK8SBase(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return fmt.Errorf("bad K8S_API_BASE %q", base)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("K8S_API_BASE %q is http non-loopback: SA token would go in cleartext, refusing", base)
	default:
		return fmt.Errorf("K8S_API_BASE %q: scheme must be https (http loopback test seam only)", base)
	}
}

// defaultK8SBase: explicit K8S_API_BASE wins; then the
// kubelet-injected KUBERNETES_SERVICE_HOST/PORT IP (no DNS needed,
// apiserver cert carries the service-IP SAN); then the DNS name.
func defaultK8SBase() string {
	if base := os.Getenv("K8S_API_BASE"); base != "" {
		return base
	}
	if host := os.Getenv("KUBERNETES_SERVICE_HOST"); host != "" {
		port := os.Getenv("KUBERNETES_SERVICE_PORT")
		if port == "" {
			port = "443"
		}
		return "https://" + net.JoinHostPort(host, port)
	}
	return "https://kubernetes.default.svc"
}

func newK8sClient(ns string) (*k8sClient, error) {
	base := defaultK8SBase()
	if err := validateK8SBase(base); err != nil {
		return nil, err
	}
	tokenFile := os.Getenv("K8S_TOKEN_FILE")
	if tokenFile == "" {
		tokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	}
	tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second}
	if strings.HasPrefix(base, "https://") {
		caFile := os.Getenv("K8S_CA_FILE")
		if caFile == "" {
			caFile = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
		}
		if caFile != "system" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				return nil, fmt.Errorf("k8s CA file %s: %w (set K8S_CA_FILE=system only if the apiserver cert chains to system roots)", caFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("k8s CA file %s: no certificates parsed, refusing", caFile)
			}
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
		}
	}
	return &k8sClient{base: strings.TrimRight(base, "/"), ns: ns,
		tokenFile: tokenFile, hc: &http.Client{Transport: tr, Timeout: 10 * time.Second}}, nil
}

type httpError struct {
	Code int
	Body string
}

func (e *httpError) Error() string { return fmt.Sprintf("http %d: %s", e.Code, e.Body) }

// do performs one REST call. Returns body bytes; non-2xx is
// *httpError with the status code (404/409/403 handling upstream).
func (k *k8sClient) do(method, path string, body any, timeout time.Duration) ([]byte, error) {
	return k.doCT(method, path, body, timeout, "application/json")
}
func (k *k8sClient) doCT(method, path string, body any, timeout time.Duration, contentType string) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, k.base+path, rdr)
	if err != nil {
		return nil, err
	}
	if tok, err := os.ReadFile(k.tokenFile); err == nil {
		if t := strings.TrimSpace(string(tok)); t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	k.apiRequests.Add(1)
	hc := k.hc
	if timeout > 0 {
		cp := *k.hc
		cp.Timeout = timeout
		hc = &cp
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	k.apiBytes.Add(int64(len(raw)))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snip := string(raw)
		if len(snip) > 200 {
			snip = snip[:200]
		}
		return nil, &httpError{Code: resp.StatusCode, Body: snip}
	}
	return raw, nil
}

func (k *k8sClient) getJSON(path string, timeout time.Duration, out any) error {
	raw, err := k.do("GET", path, nil, timeout)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// ---- Lease REST shape (coordination.k8s.io/v1) ----

type leaseObj struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		ResourceVersion string            `json:"resourceVersion,omitempty"`
		Labels          map[string]string `json:"labels,omitempty"`
		Annotations     map[string]string `json:"annotations,omitempty"`
	} `json:"metadata"`
	Spec struct {
		HolderIdentity       string `json:"holderIdentity,omitempty"`
		LeaseDurationSeconds int    `json:"leaseDurationSeconds,omitempty"`
		AcquireTime          string `json:"acquireTime,omitempty"`
		RenewTime            string `json:"renewTime,omitempty"`
		LeaseTransitions     int    `json:"leaseTransitions"`
	} `json:"spec"`
}

func (k *k8sClient) leaseGet(name string) (*leaseObj, error) {
	var o leaseObj
	path := fmt.Sprintf("/apis/coordination.k8s.io/v1/namespaces/%s/leases/%s", url.PathEscape(k.ns), url.PathEscape(name))
	if err := k.getJSON(path, 10*time.Second, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

func (k *k8sClient) leaseWrite(name string, body *leaseObj, create bool) error {
	var path, method string
	if create {
		path = fmt.Sprintf("/apis/coordination.k8s.io/v1/namespaces/%s/leases", url.PathEscape(k.ns))
		method = "POST"
	} else {
		path = fmt.Sprintf("/apis/coordination.k8s.io/v1/namespaces/%s/leases/%s", url.PathEscape(k.ns), url.PathEscape(name))
		method = "PUT"
	}
	_, err := k.do(method, path, body, 10*time.Second)
	return err
}

// ---- discovery API poll (p84 poll mode) ----

// discoveryPoll: EndpointSlice first; fallback to Endpoints only
// if slices absent (no items) or API/RBAC refuses (403/404), and
// only in auto mode. A slice list with 0 ready endpoints means
// agent down: Endpoints must not resurrect it.
func (k *k8sClient) discoveryPoll(svc, source string) ([]AgentRef, string, error) {
	if source != "endpoints" {
		sel := url.QueryEscape("kubernetes.io/service-name=" + svc)
		path := fmt.Sprintf("/apis/discovery.k8s.io/v1/namespaces/%s/endpointslices?labelSelector=%s", url.PathEscape(k.ns), sel)
		raw, err := k.do("GET", path, nil, 5*time.Second)
		if err == nil {
			var lst struct {
				Items []json.RawMessage `json:"items"`
			}
			if json.Unmarshal(raw, &lst) == nil && len(lst.Items) > 0 {
				refs, perr := parseEndpointSlices(raw)
				return refs, "poll-slice", perr
			}
			if source == "slice" {
				return nil, "poll-slice-empty", nil
			}
			// auto + no slices: fall through to Endpoints
		} else {
			code := 0
			if he, ok := err.(*httpError); ok {
				code = he.Code
			}
			if source == "slice" || (code != 403 && code != 404) {
				return nil, "", err
			}
		}
	}
	raw, err := k.do("GET", fmt.Sprintf("/api/v1/namespaces/%s/endpoints/%s", url.PathEscape(k.ns), url.PathEscape(svc)), nil, 5*time.Second)
	if err != nil {
		return nil, "", err
	}
	refs, perr := parseEndpoints(raw)
	via := "poll-endpoints"
	if source != "endpoints" {
		via = "poll-endpoints-fallback"
	}
	return refs, via, perr
}

// ---- summary poll (nodes/proxy stats/summary) ----

type summaryPoller struct {
	k8s       *k8sClient
	ns        string
	nodeName  string
	spec      string // SUMMARY_NODES: all|self|a,b,c
	mu        sync.Mutex
	nodes     []string
	nodesT    float64
	running   bool
	polls     int
	errors    int
	nodeErrs  map[string]int
	lastErrEm float64
	refreshT  float64
}

func newSummaryPoller(k *k8sClient, ns string) *summaryPoller {
	spec := os.Getenv("SUMMARY_NODES")
	if spec == "" {
		spec = "all"
	}
	return &summaryPoller{k8s: k, ns: ns, nodeName: os.Getenv("NODE_NAME"),
		spec: spec, nodeErrs: map[string]int{}}
}

// nodeList mirrors p84 summary_node_list (cache 30s, stale cache
// kept on list failure, self fallback labelled).
func (s *summaryPoller) nodeList(now float64) ([]string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spec == "self" {
		if s.nodeName != "" {
			return []string{s.nodeName}, "self"
		}
		return nil, "self"
	}
	if s.spec != "all" {
		var out []string
		for _, x := range strings.Split(s.spec, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out, "explicit"
	}
	if len(s.nodes) > 0 && now-s.nodesT < 30.0 {
		return append([]string(nil), s.nodes...), "all-cached"
	}
	var lst struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	err := s.k8s.getJSON("/api/v1/nodes", 3*time.Second, &lst)
	var nodes []string
	if err == nil {
		for _, i := range lst.Items {
			if i.Metadata.Name != "" {
				nodes = append(nodes, i.Metadata.Name)
			}
		}
		sort.Strings(nodes)
	}
	if err == nil && len(nodes) > 0 {
		s.nodes = nodes
		s.nodesT = now
		return append([]string(nil), nodes...), "all"
	}
	if now-s.nodesT >= 10.0 {
		fb := s.nodeName
		if len(s.nodes) > 0 {
			fb = "all-cached-stale"
		}
		emit(map[string]any{"event": "summary-nodes-list-error",
			"err": fmt.Sprint(err), "fallback": fb})
	}
	s.nodesT = now - 20.0
	if len(s.nodes) > 0 {
		return append([]string(nil), s.nodes...), "all-cached-stale"
	}
	if s.nodeName != "" {
		return []string{s.nodeName}, "fallback-self"
	}
	return nil, "fallback-self"
}

// pollOnce fetches summary for all nodes in parallel (per-node
// timeout 3s, overall shape p84 poll_summary_real), parses rows,
// feeds the estimator. Returns rows added.
func (s *summaryPoller) pollOnce(now float64, targets map[string]Target, est *Estimator, canWarn bool) int {
	nodes, nodesSrc := s.nodeList(now)
	if len(nodes) == 0 {
		s.mu.Lock()
		s.errors++
		s.mu.Unlock()
		return 0
	}
	t0 := time.Now()
	type res struct {
		node string
		raw  []byte
		err  error
	}
	results := make(chan res, len(nodes))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, node := range nodes {
		wg.Add(1)
		go func(node string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			raw, err := s.k8s.do("GET",
				fmt.Sprintf("/api/v1/nodes/%s/proxy/stats/summary", url.PathEscape(node)), nil, 3*time.Second)
			results <- res{node, raw, err}
		}(node)
	}
	wg.Wait()
	close(results)
	byNode := map[string][]byte{}
	nodeErrs := map[string]string{}
	for r := range results {
		if r.err != nil {
			nodeErrs[r.node] = r.err.Error()
		} else {
			byNode[r.node] = r.raw
		}
	}
	s.mu.Lock()
	for node, e := range nodeErrs {
		s.errors++
		s.nodeErrs[node]++
		if now-s.lastErrEm >= 10 {
			s.lastErrEm = now
			emit(map[string]any{"event": "summary-poll-error", "err": e,
				"errors": s.errors, "node": node})
		}
	}
	// refresh-on-403 (p84): expire node cache throttled 10s.
	var forbidden []string
	for node, e := range nodeErrs {
		if strings.Contains(e, "403") {
			forbidden = append(forbidden, node)
		}
	}
	if len(forbidden) > 0 && strings.HasPrefix(nodesSrc, "all") && now-s.refreshT >= 10.0 {
		sort.Strings(forbidden)
		s.refreshT = now
		s.nodesT = 0
		emit(map[string]any{"event": "summary-nodes-refresh-403", "nodes": forbidden})
	}
	s.mu.Unlock()
	if len(byNode) == 0 {
		return 0
	}
	match := map[string]string{}
	emptydir := map[string][]string{}
	hasEmptydir := map[string]bool{}
	for _, cfg := range targets {
		tns := cfg.Namespace
		if tns == "" {
			tns = s.ns // legacy static target: primary namespace
		}
		mkey := tns + "/" + cfg.Name
		match[mkey] = cfg.key()
		if cfg.EmptydirVols != nil {
			emptydir[mkey] = cfg.EmptydirVols
			hasEmptydir[mkey] = true
		}
	}
	totalRows := 0
	rowsByNode := map[string]int{}
	var gotNodes []string
	for node, raw := range byNode {
		rows, err := parseSummary(raw, node, now, match, emptydir, hasEmptydir)
		if err != nil {
			continue
		}
		gotNodes = append(gotNodes, node)
		rowsByNode[node] = len(rows)
		for _, r := range rows {
			if est.AddRow(r) {
				totalRows++
			}
		}
	}
	sort.Strings(gotNodes)
	s.mu.Lock()
	s.polls++
	polls := s.polls
	s.mu.Unlock()
	if polls == 1 || polls%15 == 0 {
		role := "standby-warm"
		if canWarn {
			role = "leader"
		}
		emit(map[string]any{"event": "summary-poll-ok", "polls": polls,
			"rows": totalRows, "targets": len(match),
			"lat_ms": float64(time.Since(t0).Microseconds()) / 1000,
			"nodes":  gotNodes, "nodes_src": nodesSrc,
			"rows_by_node": rowsByNode, "node_errors": nodeErrs, "role": role})
	}
	return totalRows
}

func (s *summaryPoller) stats() (polls, errors int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.polls, s.errors
}
