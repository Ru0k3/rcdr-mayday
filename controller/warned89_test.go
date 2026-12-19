package main

// Phase89 leg A tests: allow-v1 auto-expiry (explicit UNTIL,
// default load+3600, invalid UNTIL, past UNTIL, expired event
// once) + admission guard label detection (parse, missing
// transition/throttle, restored, self-heal, heal/check error
// throttle) against a fake apiserver. Clock is injected
// (nowFunc / checker.nowFn), events captured via emit swap /
// checker.emitFn.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// setup89: signed mode (current key only), fake clock at t0,
// captured emit. allow/until are env values ("" = unset).
// Returns clock pointer (unix seconds, move it to travel) and
// captured events.
func setup89(t *testing.T, allow, until string) (*int64, *[]map[string]any) {
	t.Helper()
	resetWarned88()
	warnedMu.Lock()
	sharedWarnedAllowV1Until, sharedWarnedAllowV1ExpiredEmitted = 0, false
	warnedMu.Unlock()
	clock := int64(1800000000) // fixed fake now
	oldNow, oldEmit := nowFunc, emit
	nowFunc = func() time.Time { return time.Unix(clock, 0) }
	events := &[]map[string]any{}
	var mu sync.Mutex
	emit = func(kv map[string]any) {
		mu.Lock()
		*events = append(*events, kv)
		mu.Unlock()
	}
	envs := []string{"SHARED_WARNED_KEY_FILE", "SHARED_WARNED_KEY_PREV_FILE",
		"SHARED_WARNED_ALLOW_V1", "SHARED_WARNED_ALLOW_V1_UNTIL"}
	for _, e := range envs {
		os.Unsetenv(e)
	}
	t.Cleanup(func() {
		resetWarned88()
		warnedMu.Lock()
		sharedWarnedAllowV1Until, sharedWarnedAllowV1ExpiredEmitted = 0, false
		warnedMu.Unlock()
		nowFunc, emit = oldNow, oldEmit
		for _, e := range envs {
			os.Unsetenv(e)
		}
	})
	curFile := filepath.Join(t.TempDir(), "current")
	writeKey88(t, curFile, key88K2)
	os.Setenv("SHARED_WARNED_KEY_FILE", curFile)
	if allow != "" {
		os.Setenv("SHARED_WARNED_ALLOW_V1", allow)
	}
	if until != "" {
		os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL", until)
	}
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	return &clock, events
}

func countEvents89(events *[]map[string]any, name string) int {
	n := 0
	for _, e := range *events {
		if e["event"] == name {
			n++
		}
	}
	return n
}

func TestWarned89AllowV1UntilExplicitExpiry(t *testing.T) {
	clock, events := setup89(t, "1", "1800000100") // until = t0+100
	t0 := *clock
	v1 := fmt.Sprintf("v1:uid-1:%d:%.3f", 45*Mi, float64(t0))
	v2 := signed88(key88K2, "uid-1", 45*Mi, float64(t0))
	if until, active := allowV1Status(); until != t0+100 || !active {
		t.Fatalf("status at load: until=%d active=%v", until, active)
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); !ok {
		t.Fatal("v1 must be accepted before UNTIL")
	}
	*clock = t0 + 99
	if _, ok := parseWarnedAnn(v1, "uid-1"); !ok {
		t.Fatal("v1 must be accepted at UNTIL-1")
	}
	*clock = t0 + 100 // at UNTIL: closed
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("v1 must be rejected at UNTIL")
	}
	*clock = t0 + 10000
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("v1 must stay rejected after UNTIL")
	}
	if _, ok := parseWarnedAnn(v2, "uid-1"); !ok {
		t.Fatal("v2 must be unaffected by allow-v1 expiry")
	}
	if n := countEvents89(events, "shared-warned-allow-v1-expired"); n != 1 {
		t.Fatalf("expired event must fire exactly once, got %d: %v", n, *events)
	}
	if _, active := allowV1Status(); active {
		t.Fatal("allow_v1_active must be false after UNTIL")
	}
}

func TestWarned89AllowV1DefaultExpiry3600(t *testing.T) {
	clock, _ := setup89(t, "1", "") // UNTIL unset: load+3600
	t0 := *clock
	if until, active := allowV1Status(); until != t0+3600 || !active {
		t.Fatalf("default until must be load+3600: until=%d active=%v", until, active)
	}
	v1 := fmt.Sprintf("v1:uid-1:%d:%.3f", 45*Mi, float64(t0))
	*clock = t0 + 3599
	if _, ok := parseWarnedAnn(v1, "uid-1"); !ok {
		t.Fatal("v1 must be accepted inside default 1h window")
	}
	*clock = t0 + 3600
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("v1 must auto-expire at load+3600 (never forever)")
	}
}

func TestWarned89AllowV1UntilInvalidAndPast(t *testing.T) {
	clock, events := setup89(t, "1", "1800000100")
	t0 := *clock
	v1 := fmt.Sprintf("v1:uid-1:%d:%.3f", 45*Mi, float64(t0))
	// Invalid UNTIL = startup error, previous state untouched,
	// even with ALLOW_V1 off (fail closed on typo).
	for _, bad := range []string{"abc", "0", "-5", "12.5", "1800000100x"} {
		os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL", bad)
		if err := loadSharedWarnedKey(); err == nil {
			t.Fatalf("UNTIL=%q must error", bad)
		}
		if _, ok := parseWarnedAnn(v1, "uid-1"); !ok {
			t.Fatalf("failed UNTIL=%q load must keep previous window", bad)
		}
	}
	os.Setenv("SHARED_WARNED_ALLOW_V1", "0")
	os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL", "abc")
	if err := loadSharedWarnedKey(); err == nil {
		t.Fatal("invalid UNTIL must error even with ALLOW_V1=0")
	}
	// UNTIL in the past at startup: loads fine, v1 never accepted.
	os.Setenv("SHARED_WARNED_ALLOW_V1", "1")
	os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL", fmt.Sprint(t0-1))
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatalf("past UNTIL must not be an error: %v", err)
	}
	if _, active := allowV1Status(); active {
		t.Fatal("past UNTIL must be inactive at startup")
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("past UNTIL: v1 must be rejected from the start")
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("past UNTIL: v1 must stay rejected")
	}
	if n := countEvents89(events, "shared-warned-allow-v1-expired"); n != 1 {
		t.Fatalf("past UNTIL expired event once, got %d", n)
	}
	// ALLOW_V1 off + UNTIL set (future): still rejected, no window.
	os.Setenv("SHARED_WARNED_ALLOW_V1", "0")
	os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL", fmt.Sprint(t0+10000))
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("UNTIL alone must not open the v1 window")
	}
}

// ---- admission guard label ----

func TestGuard89ParseAndConfig(t *testing.T) {
	if _, on, err := parseGuardLabel(""); on || err != nil {
		t.Fatalf("empty label must be off: on=%v err=%v", on, err)
	}
	lbl, on, err := parseGuardLabel("rcdr.io/admission-guard=true")
	if !on || err != nil || lbl.key != "rcdr.io/admission-guard" || lbl.value != "true" {
		t.Fatalf("parse: %+v on=%v err=%v", lbl, on, err)
	}
	if lbl, on, err := parseGuardLabel("key="); !on || err != nil || lbl.value != "" {
		t.Fatalf("empty value must be allowed: %+v on=%v err=%v", lbl, on, err)
	}
	for _, bad := range []string{"noequals", "=v", "k =v", "k=v=w", "k=v v"} {
		if _, _, err := parseGuardLabel(bad); err == nil {
			t.Fatalf("label %q must error", bad)
		}
	}
	if !guardLabelOK(map[string]string{"k": "v"}, guardLabel{key: "k", value: "v"}) ||
		guardLabelOK(map[string]string{"k": "x"}, guardLabel{key: "k", value: "v"}) ||
		guardLabelOK(nil, guardLabel{key: "k", value: "v"}) ||
		guardLabelOK(map[string]string{}, guardLabel{key: "k", value: ""}) {
		t.Fatal("guardLabelOK wrong")
	}
	// Env config: heal without label and heal typo both error.
	t.Setenv("ADMISSION_GUARD_LABEL", "")
	t.Setenv("ADMISSION_GUARD_SELF_HEAL", "1")
	if _, _, _, err := loadGuardConfig(); err == nil {
		t.Fatal("self-heal without label must error")
	}
	t.Setenv("ADMISSION_GUARD_LABEL", "k=v")
	t.Setenv("ADMISSION_GUARD_SELF_HEAL", "ture")
	if _, _, _, err := loadGuardConfig(); err == nil {
		t.Fatal("self-heal typo must error")
	}
	t.Setenv("ADMISSION_GUARD_SELF_HEAL", "1")
	if _, on, heal, err := loadGuardConfig(); !on || !heal || err != nil {
		t.Fatalf("valid guard config: on=%v heal=%v err=%v", on, heal, err)
	}
}

// fakeGuardAPI is a fake apiserver for namespace GET/PATCH.
type fakeGuardAPI struct {
	mu        sync.Mutex
	labels    map[string]map[string]string // ns -> labels
	getErr    bool
	patchErr  bool
	patches   int
	lastPatch map[string]any
}

func (f *fakeGuardAPI) handler(w http.ResponseWriter, r *http.Request) {
	ns := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case "GET":
		if f.getErr {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"kind":"Status"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": ns, "labels": f.labels[ns]}})
	case "PATCH":
		f.patches++
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.lastPatch = body
		if f.patchErr {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"kind":"Status"}`)
			return
		}
		if f.labels[ns] == nil {
			f.labels[ns] = map[string]string{}
		}
		md, _ := body["metadata"].(map[string]any)
		lb, _ := md["labels"].(map[string]any)
		for k, v := range lb {
			f.labels[ns][k], _ = v.(string)
		}
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"name": ns}})
	default:
		w.WriteHeader(405)
	}
}

func setupGuard89(t *testing.T, f *fakeGuardAPI, selfHeal bool) (*guardChecker, *float64, *[]map[string]any) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	k := &k8sClient{base: srv.URL, ns: "rcdr-lab",
		tokenFile: "/nonexistent/token", hc: srv.Client()}
	lbl, _, err := parseGuardLabel("rcdr.io/admission-guard=true")
	if err != nil {
		t.Fatal(err)
	}
	g := newGuardChecker(k, []string{"team-a"}, lbl, selfHeal)
	clock := float64(1800000000)
	g.nowFn = func() float64 { return clock }
	events := &[]map[string]any{}
	g.emitFn = func(m map[string]any) { *events = append(*events, m) }
	return g, &clock, events
}

func TestGuard89MissingThrottleRestore(t *testing.T) {
	f := &fakeGuardAPI{labels: map[string]map[string]string{
		"team-a": {"rcdr.io/admission-guard": "true"}}}
	g, clock, events := setupGuard89(t, f, false)
	g.checkOnce()
	if len(*events) != 0 || !g.snapshot()["team-a"] {
		t.Fatalf("label present: no events, ok=true; events=%v snap=%v", *events, g.snapshot())
	}
	// Label removed: transition emit, then throttled repeats.
	f.mu.Lock()
	f.labels["team-a"] = map[string]string{}
	f.mu.Unlock()
	g.checkOnce()
	g.checkOnce()
	*clock += 30
	g.checkOnce()
	if n := countEvents89(events, "admission-guard-label-missing"); n != 1 {
		t.Fatalf("missing must emit once then throttle, got %d", n)
	}
	if ok, known := g.snapshot()["team-a"]; !known || ok {
		t.Fatalf("snapshot must show team-a=false, got %v", g.snapshot())
	}
	*clock += 31 // 61s after first missing emit: repeat allowed
	g.checkOnce()
	if n := countEvents89(events, "admission-guard-label-missing"); n != 2 {
		t.Fatalf("missing repeat after 60s, got %d", n)
	}
	// Wrong value counts as missing too (no new transition emit
	// inside throttle window), then restore emits restored.
	f.mu.Lock()
	f.labels["team-a"] = map[string]string{"rcdr.io/admission-guard": "false"}
	f.mu.Unlock()
	*clock += 10
	g.checkOnce()
	if n := countEvents89(events, "admission-guard-label-missing"); n != 2 {
		t.Fatalf("wrong value inside throttle must not re-emit, got %d", n)
	}
	f.mu.Lock()
	f.labels["team-a"] = map[string]string{"rcdr.io/admission-guard": "true"}
	f.mu.Unlock()
	g.checkOnce()
	if n := countEvents89(events, "admission-guard-label-restored"); n != 1 {
		t.Fatalf("restore must emit once, got %d: %v", n, *events)
	}
	if !g.snapshot()["team-a"] {
		t.Fatal("snapshot must show restored ok=true")
	}
	if f.patches != 0 {
		t.Fatal("detection-only must never PATCH")
	}
}

func TestGuard89SelfHeal(t *testing.T) {
	f := &fakeGuardAPI{labels: map[string]map[string]string{"team-a": {}}}
	g, _, events := setupGuard89(t, f, true)
	g.checkOnce()
	if countEvents89(events, "admission-guard-label-missing") != 1 ||
		countEvents89(events, "admission-guard-label-healed") != 1 {
		t.Fatalf("want missing+healed, got %v", *events)
	}
	f.mu.Lock()
	got := f.labels["team-a"]["rcdr.io/admission-guard"]
	patches := f.patches
	f.mu.Unlock()
	if got != "true" || patches != 1 {
		t.Fatalf("heal must PATCH label back: labels=%v patches=%d", f.labels, patches)
	}
	if !g.snapshot()["team-a"] {
		t.Fatal("snapshot ok=true after heal")
	}
	// Next check sees the healed label: no restored/missing spam.
	g.checkOnce()
	if len(*events) != 2 {
		t.Fatalf("no further events after heal, got %v", *events)
	}
}

func TestGuard89HealAndCheckErrorsThrottled(t *testing.T) {
	// Heal failure: missing emitted, heal-error throttled, patch
	// retried each check but error event at most 1/60s.
	f := &fakeGuardAPI{labels: map[string]map[string]string{"team-a": {}},
		patchErr: true}
	g, clock, events := setupGuard89(t, f, true)
	g.checkOnce()
	*clock += 10
	g.checkOnce()
	if n := countEvents89(events, "admission-guard-heal-error"); n != 1 {
		t.Fatalf("heal-error throttled to 1, got %d: %v", n, *events)
	}
	f.mu.Lock()
	patches := f.patches
	f.mu.Unlock()
	if patches != 2 {
		t.Fatalf("heal retried per check, patches=%d", patches)
	}
	*clock += 61
	g.checkOnce()
	if n := countEvents89(events, "admission-guard-heal-error"); n != 2 {
		t.Fatalf("heal-error repeat after 60s, got %d", n)
	}

	// GET failure: check-error throttled, state stays unknown
	// (absent from snapshot, not false), recovery with label
	// present emits no restored (was never known missing).
	f2 := &fakeGuardAPI{labels: map[string]map[string]string{
		"team-a": {"rcdr.io/admission-guard": "true"}}, getErr: true}
	g2, clock2, events2 := setupGuard89(t, f2, false)
	g2.checkOnce()
	*clock2 += 10
	g2.checkOnce()
	if n := countEvents89(events2, "admission-guard-check-error"); n != 1 {
		t.Fatalf("check-error throttled to 1, got %d", n)
	}
	if _, known := g2.snapshot()["team-a"]; known {
		t.Fatalf("GET error must leave state unknown, snap=%v", g2.snapshot())
	}
	f2.mu.Lock()
	f2.getErr = false
	f2.mu.Unlock()
	g2.checkOnce()
	if n := countEvents89(events2, "admission-guard-label-restored"); n != 0 {
		t.Fatal("no restored when never known missing")
	}
	if !g2.snapshot()["team-a"] {
		t.Fatal("snapshot ok=true after GET recovery")
	}
}
