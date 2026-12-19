package main

// Phase86 leg A tests: dynamic target parse/validation/baseline,
// list-watch 410 relist + disconnect resume, poll-vs-watch fake
// apiserver bench (bytes/requests/latency logged, labelled fake).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mkPod(name, uid, phase string, ann map[string]string) podObj {
	var p podObj
	p.Metadata.Name = name
	p.Metadata.UID = uid
	p.Metadata.Annotations = ann
	p.Metadata.CreationTimestamp = "2026-12-19T00:00:00Z"
	p.Status.Phase = phase
	p.Status.StartTime = "2026-12-19T00:00:05Z"
	p.Spec.Volumes = []struct {
		Name     string          `json:"name"`
		EmptyDir json.RawMessage `json:"emptyDir"`
	}{{Name: "data", EmptyDir: json.RawMessage(`{}`)},
		{Name: "token", EmptyDir: nil}}
	return p
}

func TestDynamicTargetParse(t *testing.T) {
	// default growth + emptydir vols only
	cfg, track, err := targetFromPod(func() *podObj { p := mkPod("a", "u1", "Running", nil); return &p }(), 100)
	if err != nil || !track || cfg.WarnGrowthMiB != 100 || !cfg.Dynamic ||
		len(cfg.EmptydirVols) != 1 || cfg.EmptydirVols[0] != "data" || cfg.PodStartT == nil {
		t.Fatalf("default: %+v track=%v err=%v", cfg, track, err)
	}
	// annotation growth + baseline -> warn_abs; warn-abs wins
	p := mkPod("b", "u2", "Running", map[string]string{
		annWarnGrowthMiB: "40", annBaselineBytes: "10485760"})
	cfg, track, err = targetFromPod(&p, 100)
	if err != nil || !track || cfg.WarnGrowthMiB != 40 ||
		cfg.WarnAbsBytes != 10*Mi+40*Mi {
		t.Fatalf("baseline ann: %+v %v %v", cfg, track, err)
	}
	p.Metadata.Annotations[annWarnAbsBytes] = "123456789"
	cfg, _, _ = targetFromPod(&p, 100)
	if cfg.WarnAbsBytes != 123456789 {
		t.Fatalf("warn-abs wins: %+v", cfg)
	}
	// invalid annotations: fail closed, not tracked
	for _, ann := range []map[string]string{
		{annWarnGrowthMiB: "0"}, {annWarnGrowthMiB: "-5"},
		{annWarnGrowthMiB: "abc"}, {annWarnGrowthMiB: "NaN"},
		{annWarnGrowthMiB: "+Inf"},
		{annWarnAbsBytes: "0"}, {annWarnAbsBytes: "-1"},
		{annBaselineBytes: "1.5"},
	} {
		p := mkPod("c", "u3", "Running", ann)
		if _, track, err := targetFromPod(&p, 100); track || err == nil {
			t.Fatalf("invalid %v tracked=%v err=%v", ann, track, err)
		}
	}
	// deleting / done pods not tracked, no error
	p = mkPod("d", "u4", "Running", nil)
	p.Metadata.DeletionTimestamp = "2026-12-19T01:00:00Z"
	if _, track, err := targetFromPod(&p, 100); track || err != nil {
		t.Fatalf("deleting: track=%v err=%v", track, err)
	}
	p = mkPod("e", "u5", "Succeeded", nil)
	if _, track, err := targetFromPod(&p, 100); track || err != nil {
		t.Fatalf("succeeded: track=%v err=%v", track, err)
	}
	// Pending tracked (baseline learned when agent first sees it)
	p = mkPod("f", "u6", "Pending", nil)
	if _, track, err := targetFromPod(&p, 100); !track || err != nil {
		t.Fatalf("pending: track=%v err=%v", track, err)
	}
}

func TestDynamicBaselineLateJoin(t *testing.T) {
	start := 1000.0
	cfg := Target{Name: "late", WarnGrowthMiB: 40, Dynamic: true, PodStartT: &start}
	// Late-join already large: agent first saw 600s after start,
	// total 500MiB. Learned baseline = 540MiB: NO instant WARN.
	first := int64(500 * Mi)
	abs, mode := resolveWarnAbsDynamic(cfg, Pod{Total: 500 * Mi,
		FirstTotal: &first, FirstSeenT: 1600})
	if mode != "dynamic-late-learned" || abs != 540*Mi {
		t.Fatalf("late: abs=%d mode=%s", abs, mode)
	}
	// Agent saw it early, controller discovered after burst:
	// first_total 2MiB, now 90MiB -> warn_abs 42MiB, instant WARN
	// is TRUE growth.
	first = 2 * Mi
	abs, mode = resolveWarnAbsDynamic(cfg, Pod{Total: 90 * Mi,
		FirstTotal: &first, FirstSeenT: 1005})
	if mode != "dynamic-first_total" || abs != 42*Mi {
		t.Fatalf("early: abs=%d mode=%s", abs, mode)
	}
	// Unknown start / no first_seen: learned, no instant.
	cfg.PodStartT = nil
	abs, mode = resolveWarnAbsDynamic(cfg, Pod{Total: 90 * Mi})
	if mode != "dynamic-late-learned" || abs != 130*Mi {
		t.Fatalf("unknown: abs=%d mode=%s", abs, mode)
	}
	// Annotation absolute truth wins even late.
	cfg.WarnAbsBytes = 50 * Mi
	abs, mode = resolveWarnAbsDynamic(cfg, Pod{Total: 90 * Mi, FirstSeenT: 9999})
	if mode != "annotation-warn-abs" || abs != 50*Mi {
		t.Fatalf("ann: abs=%d mode=%s", abs, mode)
	}
	// Static resolve unchanged (late-absolute kept for TARGETS).
	cfg2 := Target{Name: "s", WarnGrowthMiB: 40, PodStartT: &start}
	abs, mode = resolveWarnAbs(cfg2, Pod{Total: 90 * Mi, FirstSeenT: 1600})
	if mode != "late-absolute" || abs != 40*Mi {
		t.Fatalf("static changed: abs=%d mode=%s", abs, mode)
	}
}

func TestEstimatorForgetAndStateDelete(t *testing.T) {
	e := newEstimator()
	e.AddRow(&Row{Name: "x", Eph: fptr(10 * Mi), Wall: 1})
	e.Forget("x")
	if _, ok := e.BOf("x"); ok {
		t.Fatal("B not forgotten")
	}
	dir := t.TempDir()
	st, err := loadState(dir + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	st.update("u1", func(s *uidState) { s.Warned = true; s.WarnAbs = 42 })
	if st.get("u1") == nil {
		t.Fatal("state missing")
	}
	if err := st.delete("u1"); err != nil {
		t.Fatal(err)
	}
	st2, _ := loadState(dir + "/state.json")
	if st2.get("u1") != nil {
		t.Fatal("state delete not persisted")
	}
}

// fake apiserver for watch tests: list + watch with scripted
// behaviour. Counts requests/bytes server-side.
type fakeWatchAPI struct {
	mu       sync.Mutex
	items    map[string]string // uid -> pod json
	rv       int
	watchers []chan string
	reqs     atomic.Int64
	bytesOut atomic.Int64
	goneOnce atomic.Bool // next watch gets 410
}

func podJSON(name, uid string, rv int) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"uid":%q,"resourceVersion":"%d",`+
		`"labels":{"rcdr.io/target":"true"},`+
		`"annotations":{"rcdr.io/warn-growth-mib":"40"}},`+
		`"status":{"phase":"Running"}}`, name, uid, rv)
}

func (f *fakeWatchAPI) handler(w http.ResponseWriter, r *http.Request) {
	f.reqs.Add(1)
	write := func(s string) {
		f.bytesOut.Add(int64(len(s)))
		fmt.Fprint(w, s)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}
	if r.URL.Query().Get("watch") != "1" {
		f.mu.Lock()
		items := []string{}
		for _, v := range f.items {
			items = append(items, v)
		}
		rv := f.rv
		f.mu.Unlock()
		write(fmt.Sprintf(`{"kind":"PodList","metadata":{"resourceVersion":"%d"},"items":[%s]}`,
			rv, strings.Join(items, ",")))
		return
	}
	if f.goneOnce.CompareAndSwap(true, false) {
		w.WriteHeader(410)
		write(`{"kind":"Status","code":410,"reason":"Expired"}`)
		return
	}
	ch := make(chan string, 16)
	f.mu.Lock()
	f.watchers = append(f.watchers, ch)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		for i, c := range f.watchers {
			if c == ch {
				f.watchers = append(f.watchers[:i], f.watchers[i+1:]...)
			}
		}
		f.mu.Unlock()
	}()
	fl := w.(http.Flusher)
	w.WriteHeader(200)
	fl.Flush() // real apiserver flushes watch headers at once
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return // server disconnect
			}
			write(ev + "\n")
			fl.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (f *fakeWatchAPI) waitWatchers(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		c := len(f.watchers)
		f.mu.Unlock()
		if c >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("watchers never reached %d", n)
}
func (f *fakeWatchAPI) emit(typ, obj string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rv++
	ev := fmt.Sprintf(`{"type":%q,"object":%s}`, typ, obj)
	for _, ch := range f.watchers {
		ch <- ev
	}
}
func (f *fakeWatchAPI) disconnectAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ch := range f.watchers {
		close(ch)
	}
	f.watchers = nil
}
func (f *fakeWatchAPI) setItem(uid, obj string) {
	f.mu.Lock()
	f.items[uid] = obj
	f.mu.Unlock()
}
func (f *fakeWatchAPI) delItem(uid string) {
	f.mu.Lock()
	delete(f.items, uid)
	f.mu.Unlock()
}

func testK8s(t *testing.T, url string) *k8sClient {
	t.Helper()
	t.Setenv("K8S_API_BASE", url)
	t.Setenv("K8S_TOKEN_FILE", "/nonexistent-token")
	k, err := newK8sClient("rcdr-lab")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func waitSnap(t *testing.T, ch chan map[string]json.RawMessage,
	pred func(map[string]json.RawMessage) bool, what string) map[string]json.RawMessage {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case snap := <-ch:
			if pred(snap) {
				return snap
			}
		case <-deadline:
			t.Fatalf("timeout waiting %s", what)
		}
	}
}

func TestListWatchAddDelete410Disconnect(t *testing.T) {
	f := &fakeWatchAPI{items: map[string]string{"u1": podJSON("a", "u1", 1)}, rv: 1}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	defer func() { srv.CloseClientConnections(); srv.Close() }()
	k := testK8s(t, srv.URL)
	stop := make(chan struct{})
	defer close(stop)
	snaps := make(chan map[string]json.RawMessage, 64)
	stats := &watchStats{}
	go k.listWatch(stop, "pods", "/api/v1/namespaces/rcdr-lab/pods?labelSelector=x",
		podKey, func(m map[string]json.RawMessage) { snaps <- m }, stats)
	waitSnap(t, snaps, func(m map[string]json.RawMessage) bool { return len(m) == 1 }, "initial list")
	f.waitWatchers(t, 1)
	// ADDED while running
	f.setItem("u2", podJSON("b", "u2", 2))
	f.emit("ADDED", podJSON("b", "u2", 2))
	waitSnap(t, snaps, func(m map[string]json.RawMessage) bool { return len(m) == 2 }, "added")
	// DELETED
	f.delItem("u1")
	f.emit("DELETED", podJSON("a", "u1", 3))
	snap := waitSnap(t, snaps, func(m map[string]json.RawMessage) bool {
		_, hasA := m["u1"]
		return len(m) == 1 && !hasA
	}, "deleted")
	_ = snap
	// 410 on next watch: disconnect + goneOnce -> relist, state kept
	f.goneOnce.Store(true)
	f.disconnectAll()
	waitSnap(t, snaps, func(m map[string]json.RawMessage) bool { return len(m) == 1 }, "relist after 410")
	f.waitWatchers(t, 1)
	if stats.relists.Load() < 1 {
		t.Fatalf("relists=%d want >=1", stats.relists.Load())
	}
	// plain disconnect: resume watch, then event still arrives
	f.disconnectAll()
	f.waitWatchers(t, 1) // resumed watch registered
	f.setItem("u3", podJSON("c", "u3", 4))
	f.emit("ADDED", podJSON("c", "u3", 4))
	waitSnap(t, snaps, func(m map[string]json.RawMessage) bool { return len(m) == 2 }, "added after disconnect")
	if stats.reconnects.Load() < 1 || stats.events.Load() < 3 {
		t.Fatalf("stats reconnects=%d events=%d", stats.reconnects.Load(), stats.events.Load())
	}
	t.Logf("watch stats events=%d relists=%d reconnects=%d errors=%d api_reqs=%d api_bytes=%d",
		stats.events.Load(), stats.relists.Load(), stats.reconnects.Load(),
		stats.errors.Load(), k.apiRequests.Load(), k.apiBytes.Load())
}

// Poll vs watch, same fake shape: 20 pods listed, idle 3s, one
// pod added. Poll = list every 1s (current controller shape).
// Watch = 1 list + stream. Numbers logged for REPORT-A.
func TestPollVsWatchFakeBench(t *testing.T) {
	mk := func() (*fakeWatchAPI, *httptest.Server) {
		f := &fakeWatchAPI{items: map[string]string{}, rv: 1}
		for i := 0; i < 20; i++ {
			uid := fmt.Sprintf("u%d", i)
			f.items[uid] = podJSON(fmt.Sprintf("pod-%d", i), uid, 1)
		}
		return f, httptest.NewServer(http.HandlerFunc(f.handler))
	}
	path := "/api/v1/namespaces/rcdr-lab/pods?labelSelector=x"

	// --- watch mode ---
	fw, srvW := mk()
	defer func() { srvW.CloseClientConnections(); srvW.Close() }()
	kw := testK8s(t, srvW.URL)
	stop := make(chan struct{})
	snaps := make(chan map[string]json.RawMessage, 64)
	stats := &watchStats{}
	go kw.listWatch(stop, "pods", path, podKey,
		func(m map[string]json.RawMessage) { snaps <- m }, stats)
	waitSnap(t, snaps, func(m map[string]json.RawMessage) bool { return len(m) == 20 }, "watch list")
	fw.waitWatchers(t, 1)
	time.Sleep(3 * time.Second) // idle: watch sends nothing
	t0 := time.Now()
	fw.setItem("uNew", podJSON("new", "uNew", 2))
	fw.emit("ADDED", podJSON("new", "uNew", 2))
	waitSnap(t, snaps, func(m map[string]json.RawMessage) bool { return len(m) == 21 }, "watch added")
	watchLat := time.Since(t0)
	close(stop)
	time.Sleep(100 * time.Millisecond)
	t.Logf("FAKE-BENCH watch: idle3s+1add reqs=%d bytes=%d discovery_latency=%v",
		kw.apiRequests.Load(), kw.apiBytes.Load(), watchLat)

	// --- poll mode (1s list, as phase85 discovery poll) ---
	fp, srvP := mk()
	defer func() { srvP.CloseClientConnections(); srvP.Close() }()
	kp := testK8s(t, srvP.URL)
	pollOnce := func() int {
		raw, err := kp.do("GET", path, nil, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		var lst struct {
			Items []json.RawMessage `json:"items"`
		}
		json.Unmarshal(raw, &lst)
		return len(lst.Items)
	}
	if n := pollOnce(); n != 20 {
		t.Fatalf("poll list n=%d", n)
	}
	var addT atomic.Int64
	go func() {
		// add at a random-ish phase of the 1s poll cycle
		time.Sleep(2300 * time.Millisecond)
		addT.Store(time.Now().UnixNano())
		fp.setItem("uNew", podJSON("new", "uNew", 2))
	}()
	var pollLat time.Duration
	for {
		time.Sleep(1 * time.Second) // 1s API poll, phase85 shape
		if pollOnce() == 21 {
			pollLat = time.Since(time.Unix(0, addT.Load()))
			break
		}
	}
	t.Logf("FAKE-BENCH poll1s: idle~3s+1add reqs=%d bytes=%d discovery_latency=%v",
		kp.apiRequests.Load(), kp.apiBytes.Load(), pollLat)
	if kw.apiBytes.Load() >= kp.apiBytes.Load() {
		t.Fatalf("watch bytes %d not < poll bytes %d", kw.apiBytes.Load(), kp.apiBytes.Load())
	}
	if watchLat > 500*time.Millisecond {
		t.Fatalf("watch latency %v", watchLat)
	}
}

func TestRefsFromSliceItems(t *testing.T) {
	items := map[string]json.RawMessage{
		"s1": json.RawMessage(`{"metadata":{"name":"s1"},"ports":[{"name":"agent","port":8080,"protocol":"TCP"}],` +
			`"endpoints":[{"addresses":["10.0.0.5"],"nodeName":"node-a","conditions":{"ready":true}}]}`),
	}
	refs, err := refsFromSliceItems(items)
	if err != nil || len(refs) != 1 || refs[0].IP != "10.0.0.5" ||
		refs[0].ServerName != "node-a" || refs[0].Port != 8080 {
		t.Fatalf("refs=%+v err=%v", refs, err)
	}
	refs, err = refsFromSliceItems(map[string]json.RawMessage{})
	if err != nil || len(refs) != 0 {
		t.Fatalf("empty refs=%+v err=%v", refs, err)
	}
}
