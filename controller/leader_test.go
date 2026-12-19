package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Fake apiserver: Lease CRUD with resourceVersion + 409 on stale
// rv, nodes list, summary proxy, endpointslices/endpoints.
type fakeAPI struct {
	mu         sync.Mutex
	lease      *leaseObj
	rv         int
	failLease  bool
	sliceCode  int // 0 = serve slices
	sliceItems string
	summary    map[string]string
	nodes      []string
	requests   []string
}

func (f *fakeAPI) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		p := r.URL.Path
		switch {
		case strings.Contains(p, "/leases"):
			if f.failLease {
				w.WriteHeader(500)
				fmt.Fprint(w, `{"kind":"Status","code":500}`)
				return
			}
			if r.Method == "GET" {
				if f.lease == nil {
					w.WriteHeader(404)
					fmt.Fprint(w, `{"kind":"Status","code":404}`)
					return
				}
				json.NewEncoder(w).Encode(f.lease)
				return
			}
			var body leaseObj
			json.NewDecoder(r.Body).Decode(&body)
			if r.Method == "PUT" && f.lease != nil &&
				body.Metadata.ResourceVersion != f.lease.Metadata.ResourceVersion {
				w.WriteHeader(409)
				fmt.Fprint(w, `{"kind":"Status","code":409}`)
				return
			}
			if r.Method == "POST" && f.lease != nil {
				w.WriteHeader(409)
				fmt.Fprint(w, `{"kind":"Status","code":409}`)
				return
			}
			f.rv++
			body.Metadata.ResourceVersion = fmt.Sprint(f.rv)
			f.lease = &body
			json.NewEncoder(w).Encode(f.lease)
		case p == "/api/v1/nodes":
			items := ""
			for i, n := range f.nodes {
				if i > 0 {
					items += ","
				}
				items += fmt.Sprintf(`{"metadata":{"name":%q}}`, n)
			}
			fmt.Fprintf(w, `{"kind":"NodeList","items":[%s]}`, items)
		case strings.Contains(p, "/proxy/stats/summary"):
			parts := strings.Split(p, "/")
			node := parts[4] // /api/v1/nodes/{node}/proxy/...
			if s, ok := f.summary[node]; ok {
				fmt.Fprint(w, s)
			} else {
				w.WriteHeader(404)
			}
		case strings.Contains(p, "/endpointslices"):
			if f.sliceCode != 0 {
				w.WriteHeader(f.sliceCode)
				return
			}
			fmt.Fprintf(w, `{"kind":"EndpointSliceList","items":%s}`, f.sliceItems)
		case strings.Contains(p, "/endpoints/"):
			fmt.Fprint(w, `{"kind":"Endpoints","subsets":[{"addresses":[{"ip":"10.0.0.7","nodeName":"node-a"}],"ports":[{"port":8443}]}]}`)
		default:
			w.WriteHeader(404)
		}
	})
}

func testLeader(t *testing.T, f *fakeAPI, identity string, clock *float64) (*Leader, *[]map[string]any) {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	k := &k8sClient{base: srv.URL, ns: "rcdr-lab",
		tokenFile: "/nonexistent/token", hc: srv.Client()}
	events := &[]map[string]any{}
	l := &Leader{api: k, ns: "rcdr-lab", identity: identity,
		lease: "test-lease", duration: 5, renewS: 1,
		nowFn:  func() float64 { return *clock },
		emitFn: func(m map[string]any) { *events = append(*events, m) }}
	return l, events
}

func TestLeaderAcquireRenewStandbyTakeover(t *testing.T) {
	clock := 1000000.0
	f := &fakeAPI{}
	a, _ := testLeader(t, f, "ctrl-a", &clock)
	if err := a.Step(); err != nil { // 404 -> create
		t.Fatal(err)
	}
	if !a.Active() || f.lease.Spec.HolderIdentity != "ctrl-a" ||
		f.lease.Spec.LeaseTransitions != 0 {
		t.Fatalf("acquire: active=%v lease=%+v", a.Active(), f.lease.Spec)
	}
	acquire := f.lease.Spec.AcquireTime
	clock += 2
	if err := a.Step(); err != nil { // renew
		t.Fatal(err)
	}
	if f.lease.Spec.AcquireTime != acquire || f.lease.Spec.LeaseTransitions != 0 {
		t.Fatalf("renew must preserve acquireTime/transitions: %+v", f.lease.Spec)
	}
	// B standby while A fresh.
	b, _ := testLeader(t, f, "ctrl-b", &clock)
	// b has its own server in testLeader; point it at same fake via a's api
	b.api = a.api
	if err := b.Step(); err != nil {
		t.Fatal(err)
	}
	if b.Active() {
		t.Fatal("standby must not be active while holder fresh")
	}
	// A dies; lease expires; B takeover bumps transitions.
	clock += 10
	if err := b.Step(); err != nil {
		t.Fatal(err)
	}
	if !b.Active() || f.lease.Spec.HolderIdentity != "ctrl-b" ||
		f.lease.Spec.LeaseTransitions != 1 {
		t.Fatalf("takeover: active=%v lease=%+v", b.Active(), f.lease.Spec)
	}
	// A now standby (holder fresh).
	if err := a.Step(); err != nil {
		t.Fatal(err)
	}
	if a.Active() {
		t.Fatal("old leader must step to standby after takeover")
	}
}

func TestLeaderFencingStepdownAndDegraded(t *testing.T) {
	clock := 2000000.0
	f := &fakeAPI{}
	a, events := testLeader(t, f, "ctrl-a", &clock)
	if err := a.Step(); err != nil {
		t.Fatal(err)
	}
	if !a.Active() {
		t.Fatal("leader after acquire")
	}
	// Apiserver dies. Inside fencing window still active;
	// past window (duration-renew-1=3s) stepdown + degraded.
	f.mu.Lock()
	f.failLease = true
	f.mu.Unlock()
	clock += 2
	err := a.Step()
	if err == nil {
		t.Fatal("step must error when apiserver down")
	}
	a.handleError(err)
	if !a.Active() {
		t.Fatal("still inside fencing window at +2s")
	}
	clock += 2 // +4s from last ok, past 3s window
	err = a.Step()
	a.handleError(err)
	if a.Active() {
		t.Fatal("must fence/step down past window")
	}
	var sawDegraded, sawStepdown bool
	for _, e := range *events {
		sawDegraded = sawDegraded || e["event"] == "api-degraded"
		sawStepdown = sawStepdown || e["event"] == "leader-stepdown"
	}
	if !sawDegraded || !sawStepdown {
		t.Fatalf("events=%v", *events)
	}
	// Recovery emits api-recovered, clears degraded.
	f.mu.Lock()
	f.failLease = false
	f.mu.Unlock()
	clock += 1
	if err := a.Step(); err != nil {
		t.Fatal(err)
	}
	a.handleSuccess()
	sawRecovered := false
	for _, e := range *events {
		sawRecovered = sawRecovered || e["event"] == "api-recovered"
	}
	if !sawRecovered {
		t.Fatalf("no api-recovered in %v", *events)
	}
	// 409 contention is not degraded.
	before := a.consecutiveErrors
	if !a.handleError(&httpError{Code: 409}) || a.consecutiveErrors != before {
		t.Fatal("409 must be contention, not an error episode")
	}
}
