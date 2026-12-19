package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

const summaryJSON = `{
 "node":{"fs":{"usedBytes":3000000000},
         "runtime":{"containerFs":{"usedBytes":2000000000},
                    "imageFs":{"usedBytes":500000000}}},
 "pods":[
  {"podRef":{"name":"w-0","namespace":"rcdr-lab"},
   "ephemeral-storage":{"usedBytes":52428800},
   "volume":[{"name":"data","usedBytes":41943040},
             {"name":"kube-api-access-x","usedBytes":4096}],
   "containers":[{"rootfs":{"usedBytes":10485760},
                  "logs":{"usedBytes":1048576},
                  "memory":{"usageBytes":104857600,"rssBytes":52428800}}]},
  {"podRef":{"name":"other","namespace":"rcdr-lab"},
   "ephemeral-storage":{"usedBytes":10485760}},
  {"podRef":{"name":"w-1","namespace":"other-ns"},
   "ephemeral-storage":{"usedBytes":20971520}}
 ]}`

func TestParseSummaryRows(t *testing.T) {
	rows, err := parseSummary([]byte(summaryJSON), "node-0", 123.5,
		map[string]string{"rcdr-lab/w-0": "rcdr-lab/w-0", "rcdr-lab/w-1": "rcdr-lab/w-1"}, nil, nil)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	r := rows[0]
	if r.Name != "rcdr-lab/w-0" || r.Node != "node-0" || r.Wall != 123.5 {
		t.Fatalf("row identity %+v", r)
	}
	if *r.Eph != 52428800 || *r.Vol != 41943040 || !*r.HasVol {
		t.Fatalf("eph/vol/has_vol eph=%v vol=%v has=%v", *r.Eph, *r.Vol, *r.HasVol)
	}
	if *r.Cache != 52428800 { // usage - rss
		t.Fatalf("cache=%v", *r.Cache)
	}
	if *r.Rootfs != 10485760 || *r.Logs != 1048576 {
		t.Fatalf("rootfs/logs %v %v", *r.Rootfs, *r.Logs)
	}
	// others_eph = non-target same-ns + wrong-ns pods on this node
	if *r.OthersEph != 10485760+20971520 {
		t.Fatalf("others_eph=%v", *r.OthersEph)
	}
	if *r.NodeUsed != 3000000000 || *r.NodeContUsed != 2000000000 ||
		*r.NodeImgUsed != 500000000 {
		t.Fatalf("node signals %+v", r)
	}
	// emptydir filter: only named vols count, has_vol from list
	rows, _ = parseSummary([]byte(summaryJSON), "node-0", 1,
		map[string]string{"rcdr-lab/w-0": "rcdr-lab/w-0"},
		map[string][]string{"rcdr-lab/w-0": {"data"}}, map[string]bool{"rcdr-lab/w-0": true})
	if *rows[0].Vol != 41943040 || !*rows[0].HasVol {
		t.Fatalf("emptydir vol=%v has=%v", *rows[0].Vol, *rows[0].HasVol)
	}
	rows, _ = parseSummary([]byte(summaryJSON), "node-0", 1,
		map[string]string{"rcdr-lab/w-0": "rcdr-lab/w-0"},
		map[string][]string{"rcdr-lab/w-0": {}}, map[string]bool{"rcdr-lab/w-0": true})
	if *rows[0].Vol != 0 || *rows[0].HasVol {
		t.Fatalf("no emptydir vol=%v has=%v", *rows[0].Vol, *rows[0].HasVol)
	}
}

func TestSummaryPollAndDiscoveryPollFakeAPI(t *testing.T) {
	f := &fakeAPI{
		nodes:   []string{"node-0", "node-1"},
		summary: map[string]string{"node-0": summaryJSON, "node-1": summaryJSON},
		sliceItems: `[{"kind":"EndpointSlice","ports":[{"name":"agent","port":8443}],
		 "endpoints":[{"addresses":["10.0.0.1"],"nodeName":"node-0","conditions":{"ready":true}},
		              {"addresses":["10.0.0.2"],"nodeName":"node-1","conditions":{"ready":false}}]}]`,
	}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	k := &k8sClient{base: srv.URL, ns: "rcdr-lab",
		tokenFile: "/nonexistent/token", hc: srv.Client()}
	sp := &summaryPoller{k8s: k, ns: "rcdr-lab", spec: "all",
		nodeErrs: map[string]int{}}
	est := newEstimator()
	targets := map[string]Target{"uid-0": {Name: "w-0", WarnGrowthMiB: 40}}
	if n := sp.pollOnce(1000, targets, est, true); n != 2 {
		t.Fatalf("summary rows from 2 nodes n=%d", n)
	}
	if est.Rows() != 2 {
		t.Fatalf("estimator rows=%d", est.Rows())
	}
	refs, via, err := k.discoveryPoll("rcdr-agent", "auto")
	if err != nil || via != "poll-slice" || len(refs) != 1 ||
		refs[0].ServerName != "node-0" || refs[0].Port != 8443 {
		t.Fatalf("slice poll refs=%+v via=%s err=%v", refs, via, err)
	}
	// 403 on slices -> Endpoints fallback (auto only).
	f.mu.Lock()
	f.sliceCode = 403
	f.mu.Unlock()
	refs, via, err = k.discoveryPoll("rcdr-agent", "auto")
	if err != nil || via != "poll-endpoints-fallback" || len(refs) != 1 ||
		refs[0].IP != "10.0.0.7" {
		t.Fatalf("fallback refs=%+v via=%s err=%v", refs, via, err)
	}
	if _, _, err = k.discoveryPoll("rcdr-agent", "slice"); err == nil {
		t.Fatal("slice-forced must not fall back on 403")
	}
	// No slice items + slice-forced = empty, no resurrection.
	f.mu.Lock()
	f.sliceCode = 0
	f.sliceItems = `[]`
	f.mu.Unlock()
	refs, via, err = k.discoveryPoll("rcdr-agent", "slice")
	if err != nil || via != "poll-slice-empty" || len(refs) != 0 {
		t.Fatalf("slice-empty refs=%+v via=%s err=%v", refs, via, err)
	}
}

func TestStateRoundtripDedupeAndCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	estB := int64(12345)
	s.update("uid-0", func(st *uidState) {
		st.Name, st.WarnAbs, st.Warned, st.EstB = "w-0", 40*Mi, true, &estB
		st.Source = "estimator"
	})
	s2, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	got := s2.get("uid-0")
	if got == nil || !got.Warned || got.WarnAbs != 40*Mi ||
		got.EstB == nil || *got.EstB != 12345 || got.Source != "estimator" {
		t.Fatalf("recovered state %+v", got)
	}
	// atomic write leaves no tmp files
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("tmp leftovers: %v", entries)
	}
	// corrupt state is an error, not silently trusted
	os.WriteFile(path, []byte("{nope"), 0o600)
	if _, err := loadState(path); err == nil {
		t.Fatal("corrupt state must error")
	}
	// empty path = in-memory only
	s3, _ := loadState("")
	s3.update("u", func(st *uidState) { st.Warned = true })
	if !s3.get("u").Warned {
		t.Fatal("in-memory state")
	}
}
