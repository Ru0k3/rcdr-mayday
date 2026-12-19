package main

// Phase86 leg A: dynamic targets. Controller discovers target
// Pods at runtime in its target namespaces (label selector, default
// rcdr.io/target=true), no restart, no static TARGETS needed.
// Threshold from Pod annotations, with safe defaults+validation:
//   rcdr.io/warn-growth-mib   growth over baseline (MiB)
//   rcdr.io/warn-abs-bytes    absolute warn level (operator truth)
//   rcdr.io/baseline-bytes    known baseline; warn = baseline+growth
// Invalid annotation = pod NOT tracked + target-rejected event
// (fail closed: a guessed threshold can false-WARN; operator
// fixes the annotation and the next snapshot tracks it).
//
// Baseline for a late-join Pod already large: if the agent first
// saw the Pod >10s after Pod start (or start unknown), first_total
// origin is unknown, so baseline is LEARNED from current total:
// warn_abs = current + growth. No instant false WARN; it warns
// only after growing another warn-growth. Tradeoff, labelled:
// absolute size already present is forgiven unless the operator
// sets warn-abs-bytes / baseline-bytes. If the agent saw the Pod
// within 10s of start, first_total is a true early baseline and
// warn_abs = first_total + growth (an instant WARN then is true
// growth, e.g. controller discovered it after a fast burst).

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	annWarnGrowthMiB = "rcdr.io/warn-growth-mib"
	annWarnAbsBytes  = "rcdr.io/warn-abs-bytes"
	annBaselineBytes = "rcdr.io/baseline-bytes"
	maxWarnGrowthMiB = 1048576 // 1 TiB
	maxWarnAbsBytes  = int64(1) << 50
	// Phase86 final audit floors: a 1-byte warn-abs / 0.001MiB
	// growth annotation is an instant false WARN (any pod
	// author/patcher in the namespace can set annotations).
	// Below 1MiB is rootfs noise, not a real ephemeral warn.
	minWarnGrowthMiB = 1.0
	minWarnAbsBytes  = int64(1) << 20 // 1 MiB
)

type podObj struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
		CreationTimestamp string            `json:"creationTimestamp"`
		DeletionTimestamp string            `json:"deletionTimestamp"`
		ResourceVersion   string            `json:"resourceVersion"`
	} `json:"metadata"`
	Spec struct {
		Volumes []struct {
			Name     string          `json:"name"`
			EmptyDir json.RawMessage `json:"emptyDir"`
		} `json:"volumes"`
		Containers []struct {
			Resources struct {
				Limits map[string]string `json:"limits"`
			} `json:"resources"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase     string `json:"phase"`
		StartTime string `json:"startTime"`
	} `json:"status"`
}

func parsePodTime(s string) *float64 {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return fptr(float64(t.UnixNano()) / 1e9)
}

// targetFromPod: phase86 signature kept for old tests; policy
// ceiling = default, absolute bound = hard max (legacy shape).
// Production path is targetFromPodPol with loadPolicy().
func targetFromPod(p *podObj, defaultGrowthMiB float64) (Target, bool, error) {
	return targetFromPodPol(p, thresholdPolicy{
		DefaultGrowthMiB: defaultGrowthMiB, MinGrowthMiB: minWarnGrowthMiB,
		MinWarnAbsBytes: minWarnAbsBytes, MaxWarnAbsBytes: maxWarnAbsBytes})
}

// targetFromPodPol converts one Pod object to a Target under the
// operator policy (policy.go). track=false, err=nil: pod not a
// target now (deleting/done). err!=nil: annotation invalid or
// untrusted absolute threshold, do not track (fail closed).
// Above-ceiling annotations are clamped, cfg.Clamped says how.
func targetFromPodPol(p *podObj, pol thresholdPolicy) (cfg Target, track bool, err error) {
	m := p.Metadata
	if m.Name == "" || m.UID == "" {
		return cfg, false, fmt.Errorf("pod name/uid empty")
	}
	if m.DeletionTimestamp != "" {
		return cfg, false, nil
	}
	if p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
		return cfg, false, nil
	}
	if verr := pol.validate(); verr != nil {
		return cfg, false, verr
	}
	var clamps []string
	growth := pol.DefaultGrowthMiB
	if v, ok := m.Annotations[annWarnGrowthMiB]; ok {
		f, perr := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if perr != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < pol.MinGrowthMiB {
			return cfg, false, fmt.Errorf("%s=%q invalid (want MiB >= %v; above ceiling %v clamps)",
				annWarnGrowthMiB, v, pol.MinGrowthMiB, pol.ceilingGrowthMiB())
		}
		growth = f
		if ceil := pol.ceilingGrowthMiB(); growth > ceil {
			clamps = append(clamps, fmt.Sprintf("%s=%v clamped to ceiling %v MiB", annWarnGrowthMiB, f, ceil))
			growth = ceil
		}
	}
	cfg = Target{Name: m.Name, Namespace: m.Namespace, WarnGrowthMiB: growth, Dynamic: true,
		EmptydirVols: []string{}}
	for _, v := range p.Spec.Volumes {
		if len(v.EmptyDir) > 0 && string(v.EmptyDir) != "null" {
			cfg.EmptydirVols = append(cfg.EmptydirVols, v.Name)
		}
	}
	sort.Strings(cfg.EmptydirVols)
	for _, c := range p.Spec.Containers {
		if q, ok := c.Resources.Limits["ephemeral-storage"]; ok {
			if n := parseQuantityBytes(q); n > cfg.EphLimitBytes {
				cfg.EphLimitBytes = n
			}
		}
	}
	cfg.CreatedT = parsePodTime(m.CreationTimestamp)
	cfg.PodStartT = parsePodTime(p.Status.StartTime)
	if cfg.PodStartT == nil {
		cfg.PodStartT = parsePodTime(m.CreationTimestamp)
	}
	if v, ok := m.Annotations[annWarned]; ok && strings.TrimSpace(v) != "" {
		abs, wts, wok := parseWarnedAnnTS(strings.TrimSpace(v), m.UID)
		if wok && cfg.CreatedT != nil && wts < *cfg.CreatedT-300 {
			wok = false // warned before the Pod existed: forged/stale
		}
		if wok {
			cfg.SharedWarnedAbs = abs
		} else {
			cfg.SharedWarnedRaw = strings.TrimSpace(v) // stale/malformed: ignore, warn normally
		}
	}
	parseBytes := func(key string) (int64, bool, error) {
		v, ok := m.Annotations[key]
		if !ok {
			return 0, false, nil
		}
		n, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if perr != nil || n < pol.MinWarnAbsBytes || n > maxWarnAbsBytes {
			return 0, false, fmt.Errorf("%s=%q invalid (want %d <= bytes <= %d)", key, v, pol.MinWarnAbsBytes, maxWarnAbsBytes)
		}
		return n, true, nil
	}
	base, hasBase, perr := parseBytes(annBaselineBytes)
	if perr != nil {
		return cfg, false, perr
	}
	absAnn, hasAbs, perr := parseBytes(annWarnAbsBytes)
	if perr != nil {
		return cfg, false, perr
	}
	if hasBase || hasAbs {
		ceil, bound, cerr := pol.absCeiling(cfg.EphLimitBytes)
		if cerr != nil {
			return cfg, false, cerr
		}
		if !bound {
			return cfg, false, fmt.Errorf("absolute threshold annotation (%s/%s) not trusted: operator set no POLICY_MAX_WARN_ABS_BYTES/PCT bound, fail closed",
				annWarnAbsBytes, annBaselineBytes)
		}
		clampAbs := func(key string, want int64) int64 {
			if want > ceil {
				clamps = append(clamps, fmt.Sprintf("%s=%d clamped to operator ceiling %d bytes", key, want, ceil))
				return ceil
			}
			return want
		}
		if hasBase {
			cfg.WarnAbsBytes = clampAbs(annBaselineBytes, base+int64(growth*Mi))
		}
		if hasAbs {
			cfg.WarnAbsBytes = clampAbs(annWarnAbsBytes, absAnn) // absolute wins, bounded
		}
	}
	cfg.Clamped = strings.Join(clamps, "; ")
	return cfg, true, nil
}

// targetsFromPods builds uid->Target from Pod objects.
// rejected maps uid->reason for invalid pods (event + skip).
func targetsFromPods(pods []podObj, pol thresholdPolicy) (map[string]Target, map[string]string) {
	out := map[string]Target{}
	rejected := map[string]string{}
	for i := range pods {
		cfg, track, err := targetFromPodPol(&pods[i], pol)
		if err != nil {
			key := pods[i].Metadata.UID
			if key == "" {
				key = pods[i].Metadata.Name
			}
			rejected[key] = pods[i].Metadata.Namespace + "/" + pods[i].Metadata.Name + ": " + err.Error()
			continue
		}
		if track {
			out[pods[i].Metadata.UID] = cfg
		}
	}
	return out, rejected
}

func targetsFromRawPods(items []json.RawMessage, pol thresholdPolicy) (map[string]Target, map[string]string, error) {
	pods := make([]podObj, 0, len(items))
	for _, raw := range items {
		var p podObj
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, nil, err
		}
		pods = append(pods, p)
	}
	t, r := targetsFromPods(pods, pol)
	return t, r, nil
}

// resolveWarnAbsDynamic: see file header. Never late-absolute.
func resolveWarnAbsDynamic(cfg Target, p Pod) (int64, string) {
	if cfg.WarnAbsBytes != 0 {
		return cfg.WarnAbsBytes, "annotation-warn-abs"
	}
	growth := int64(cfg.WarnGrowthMiB * Mi)
	if cfg.PodStartT != nil && p.FirstSeenT != 0 &&
		p.FirstSeenT-*cfg.PodStartT <= 10.0 {
		first := p.Total
		if p.FirstTotal != nil {
			first = *p.FirstTotal
		}
		return first + growth, "dynamic-first_total"
	}
	return p.Total + growth, "dynamic-late-learned"
}

func targetEqual(a, b Target) bool {
	if a.Name != b.Name || a.Namespace != b.Namespace || a.WarnGrowthMiB != b.WarnGrowthMiB ||
		a.WarnAbsBytes != b.WarnAbsBytes || a.Dynamic != b.Dynamic ||
		a.Clamped != b.Clamped || a.SharedWarnedAbs != b.SharedWarnedAbs ||
		a.SharedWarnedRaw != b.SharedWarnedRaw || a.EphLimitBytes != b.EphLimitBytes {
		return false
	}
	if (a.PodStartT == nil) != (b.PodStartT == nil) {
		return false
	}
	if a.PodStartT != nil && *a.PodStartT != *b.PodStartT {
		return false
	}
	if len(a.EmptydirVols) != len(b.EmptydirVols) {
		return false
	}
	for i := range a.EmptydirVols {
		if a.EmptydirVols[i] != b.EmptydirVols[i] {
			return false
		}
	}
	return true
}

// Phase87 leg B: multi-namespace targets. TARGET_NAMESPACES is a
// comma list (default: DISCOVERY_NS only, phase86/87A shape).
// Discovery Service + leader lease stay in DISCOVERY_NS (primary).
// Each target namespace needs its own Role/RoleBinding for the
// controller SA: pods list,watch (+patch if SHARED_WARNED=1).
// Identity is namespace/name/uid everywhere: same Pod name in two
// namespaces is two targets (estimator/summary keyed ns/name).
func parseTargetNamespaces(v, primary string) ([]string, error) {
	if strings.TrimSpace(v) == "" {
		return []string{primary}, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, x := range strings.Split(v, ",") {
		x = strings.TrimSpace(x)
		if !validNamespace(x) {
			return nil, fmt.Errorf("TARGET_NAMESPACES: %q is not a valid namespace name", x)
		}
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("TARGET_NAMESPACES: empty")
	}
	return out, nil
}

func validNamespace(x string) bool {
	if len(x) == 0 || len(x) > 63 {
		return false
	}
	for i, c := range x {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
		if !ok || (c == '-' && (i == 0 || i == len(x)-1)) {
			return false
		}
	}
	return true
}

// key is the estimator/summary identity: ns/name when a namespace
// is known (all dynamic targets), bare name for legacy static
// TARGETS without a namespace (feed-mode rows are name-only).
func (t Target) key() string {
	if t.Namespace != "" {
		return t.Namespace + "/" + t.Name
	}
	return t.Name
}

// dynAggregator merges per-namespace dynamic snapshots into one
// combined snapshot, so applyDyn removal diffing never deletes
// another namespace's targets when one namespace updates. A
// namespace that has not listed yet contributes nothing; a
// namespace whose watch is failing keeps its last snapshot
// (listWatch retries internally, stale beats mass-removal).
type dynAggregator struct {
	mu   sync.Mutex
	byNS map[string]nsSnap
}
type nsSnap struct {
	targets  map[string]Target
	rejected map[string]string
}

func newDynAggregator() *dynAggregator {
	return &dynAggregator{byNS: map[string]nsSnap{}}
}

func (a *dynAggregator) update(ns string, targets map[string]Target,
	rejected map[string]string) (map[string]Target, map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.byNS[ns] = nsSnap{targets, rejected}
	mt := map[string]Target{}
	mr := map[string]string{}
	for _, s := range a.byNS {
		for uid, cfg := range s.targets {
			mt[uid] = cfg
		}
		for uid, r := range s.rejected {
			mr[uid] = r
		}
	}
	return mt, mr
}

// listedNS: namespaces that have delivered at least one snapshot
// (watch mode). Heartbeat exposes it so a TARGET_NAMESPACES typo /
// missing RBAC namespace (never lists, watch-list-error repeats)
// is visible as target_namespaces != namespaces_listed instead of
// silently looking like an empty namespace.
func (a *dynAggregator) listedNS() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.byNS))
	for ns := range a.byNS {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}
