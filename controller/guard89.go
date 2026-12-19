package main

// Phase89 leg A task2: admission guard label detection.
// The unsigned/forge mitigations in warned.go lean on admission
// blocking rcdr.io/warned writes by non-controller identities,
// and that admission policy normally selects namespaces by a
// label. If someone removes that label from a target namespace,
// the guard silently stops applying and nothing notices. This
// checker closes that hole at detection level: every 10s it
// GETs each target namespace (TARGET_NAMESPACES, default
// DISCOVERY_NS) and verifies the label is still there.
//
// Env: ADMISSION_GUARD_LABEL="key=value" (unset = feature off;
// value may be empty, "key="). ADMISSION_GUARD_SELF_HEAL=1
// (default off): on missing/wrong label, merge-PATCH the label
// back. Self-heal without a label, a malformed label, or a
// self-heal typo is a startup error (exit 2 in main), never a
// silent off.
//
// RBAC cost, labelled: detection needs namespaces get -- that
// is cluster-scoped (namespaces are not namespaced), so a
// ClusterRole with resourceNames=<target namespaces> and verb
// get only; resourceNames does work for get-by-name. Self-heal
// adds verb patch on the same resourceNames-scoped ClusterRole:
// patch on a namespace can change ALL its labels/annotations
// (not just the guard label), so a compromised controller SA
// could strip other teams' namespace labels -- it still cannot
// touch Pods/secrets in other namespaces via this grant alone.
// Detection-only is the safer default; heal is opt-in.
//
// Behaviour: async goroutine, 3s timeout per call, never blocks
// or crashes the WARN path. Missing/wrong label emits
// admission-guard-label-missing on transition and at most once
// per 60s while it stays missing; restore emits
// admission-guard-label-restored; healed emits
// admission-guard-label-healed; GET/PATCH failures emit
// admission-guard-check-error / admission-guard-heal-error,
// throttled to 1/60s per namespace. A GET error does not mark
// the namespace missing (unknown != missing); heartbeat
// guard_label_ok only lists namespaces with a known state.
// Every replica checks (standby visibility too), so events may
// duplicate per replica; heal patches are idempotent.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type guardLabel struct {
	key, value, raw string
}

// parseGuardLabel parses "key=value". Empty input = disabled.
func parseGuardLabel(v string) (guardLabel, bool, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return guardLabel{}, false, nil
	}
	key, value, found := strings.Cut(v, "=")
	if !found || key == "" || strings.Contains(value, "=") ||
		strings.ContainsAny(key, " \t") || strings.ContainsAny(value, " \t") {
		return guardLabel{}, false,
			fmt.Errorf("ADMISSION_GUARD_LABEL=%q: want \"key=value\" (value may be empty)", v)
	}
	return guardLabel{key: key, value: value, raw: v}, true, nil
}

// loadGuardConfig reads the guard env at startup. Any typo is
// an error: a guard the operator asked for must not silently
// be off.
func loadGuardConfig() (lbl guardLabel, on, selfHeal bool, err error) {
	lbl, on, err = parseGuardLabel(os.Getenv("ADMISSION_GUARD_LABEL"))
	if err != nil {
		return guardLabel{}, false, false, err
	}
	selfHeal, err = parseEnvBool("ADMISSION_GUARD_SELF_HEAL",
		os.Getenv("ADMISSION_GUARD_SELF_HEAL"), false)
	if err != nil {
		return guardLabel{}, false, false, err
	}
	if selfHeal && !on {
		return guardLabel{}, false, false, fmt.Errorf(
			"ADMISSION_GUARD_SELF_HEAL=1 without ADMISSION_GUARD_LABEL: nothing to heal")
	}
	return lbl, on, selfHeal, nil
}

// guardLabelOK is the pure label check.
func guardLabelOK(labels map[string]string, lbl guardLabel) bool {
	v, ok := labels[lbl.key]
	return ok && v == lbl.value
}

const (
	guardCheckEvery   = 10 * time.Second
	guardRepeatS      = 60.0 // missing/error repeat throttle, seconds
	guardCallTimeout  = 3 * time.Second
	guardEventMissing = "admission-guard-label-missing"
)

type guardNSState struct {
	known       bool // at least one successful GET
	ok          bool
	lastMissing float64 // unix s of last missing emit, 0 = never
	lastErr     float64 // unix s of last error emit (check or heal)
}

type guardChecker struct {
	k8s        *k8sClient
	namespaces []string
	label      guardLabel
	selfHeal   bool
	nowFn      func() float64
	emitFn     func(map[string]any)

	mu    sync.Mutex
	state map[string]*guardNSState
}

func newGuardChecker(k *k8sClient, namespaces []string, lbl guardLabel, selfHeal bool) *guardChecker {
	return &guardChecker{
		k8s: k, namespaces: append([]string(nil), namespaces...),
		label: lbl, selfHeal: selfHeal,
		nowFn:  func() float64 { return float64(nowFunc().UnixNano()) / 1e9 },
		emitFn: emit,
		state:  map[string]*guardNSState{},
	}
}

// snapshot: per-namespace guard state for heartbeat. Only
// namespaces with a known state appear; absent = never checked
// successfully yet, not "ok".
func (g *guardChecker) snapshot() map[string]bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]bool{}
	for ns, st := range g.state {
		if st.known {
			out[ns] = st.ok
		}
	}
	return out
}

func (g *guardChecker) nsState(ns string) *guardNSState {
	st := g.state[ns]
	if st == nil {
		st = &guardNSState{}
		g.state[ns] = st
	}
	return st
}

// errEventLocked emits a throttled (1/60s per ns) error event.
// Caller holds g.mu.
func (g *guardChecker) errEventLocked(st *guardNSState, now float64, event, ns string, err error) {
	if st.lastErr != 0 && now-st.lastErr < guardRepeatS {
		return
	}
	st.lastErr = now
	g.emitFn(map[string]any{"event": event, "ns": ns,
		"label": g.label.raw, "err": trunc(err.Error(), 160)})
}

func (g *guardChecker) fetchLabels(ns string) (map[string]string, error) {
	raw, err := g.k8s.do("GET", "/api/v1/namespaces/"+url.PathEscape(ns),
		nil, guardCallTimeout)
	if err != nil {
		return nil, err
	}
	var obj struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	return obj.Metadata.Labels, nil
}

func (g *guardChecker) heal(ns string) error {
	body := map[string]any{"metadata": map[string]any{
		"labels": map[string]string{g.label.key: g.label.value}}}
	_, err := g.k8s.doCT("PATCH", "/api/v1/namespaces/"+url.PathEscape(ns),
		body, guardCallTimeout, "application/merge-patch+json")
	return err
}

// checkOnce checks every target namespace once. Network calls
// happen outside g.mu so heartbeat snapshot never waits on the
// apiserver; state transitions/emits are under g.mu.
func (g *guardChecker) checkOnce() {
	for _, ns := range g.namespaces {
		now := g.nowFn()
		labels, err := g.fetchLabels(ns)
		if err != nil {
			g.mu.Lock()
			g.errEventLocked(g.nsState(ns), now,
				"admission-guard-check-error", ns, err)
			g.mu.Unlock()
			continue // unknown, not missing: keep last known state
		}
		if guardLabelOK(labels, g.label) {
			g.mu.Lock()
			st := g.nsState(ns)
			wasMissing := st.known && !st.ok
			st.known, st.ok = true, true
			g.mu.Unlock()
			if wasMissing {
				g.emitFn(map[string]any{
					"event": "admission-guard-label-restored",
					"ns":    ns, "label": g.label.raw})
			}
			continue
		}
		// Missing or wrong value.
		g.mu.Lock()
		st := g.nsState(ns)
		transition := !st.known || st.ok
		st.known, st.ok = true, false
		if transition || st.lastMissing == 0 || now-st.lastMissing >= guardRepeatS {
			st.lastMissing = now
			g.emitFn(map[string]any{"event": guardEventMissing,
				"ns": ns, "label": g.label.raw,
				"note": "admission guard label missing/wrong on target namespace: admission policy selecting by this label no longer applies here"})
		}
		g.mu.Unlock()
		if !g.selfHeal {
			continue
		}
		if err := g.heal(ns); err != nil {
			g.mu.Lock()
			g.errEventLocked(g.nsState(ns), g.nowFn(),
				"admission-guard-heal-error", ns, err)
			g.mu.Unlock()
			continue
		}
		// Patch accepted: mark ok optimistically; if admission
		// strips it again the next check sees missing anew.
		g.mu.Lock()
		g.nsState(ns).ok = true
		g.mu.Unlock()
		g.emitFn(map[string]any{"event": "admission-guard-label-healed",
			"ns": ns, "label": g.label.raw})
	}
}

// run checks immediately, then every guardCheckEvery, until
// stop closes. Errors inside checkOnce are events, never fatal.
func (g *guardChecker) run(stop <-chan struct{}) {
	g.checkOnce()
	t := time.NewTicker(guardCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			g.checkOnce()
		}
	}
}
