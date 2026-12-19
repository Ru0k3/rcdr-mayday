package main

// Phase87 leg B: multi-namespace identity ns/name/uid.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseTargetNamespaces(t *testing.T) {
	got, err := parseTargetNamespaces("", "rcdr-lab")
	if err != nil || len(got) != 1 || got[0] != "rcdr-lab" {
		t.Fatalf("default %v %v", got, err)
	}
	got, err = parseTargetNamespaces(" rcdr-lab, rcdr-lab2 ,rcdr-lab ", "rcdr-lab")
	if err != nil || len(got) != 2 || got[1] != "rcdr-lab2" {
		t.Fatalf("list+dedupe %v %v", got, err)
	}
	for _, bad := range []string{"Bad_NS", "-x", "x-", "a/b", "a..b", ",", "rcdr-lab,,x"} {
		if _, err := parseTargetNamespaces(bad, "rcdr-lab"); err == nil {
			t.Fatalf("%q must refuse", bad)
		}
	}
}

func TestSameNameTwoNamespaces(t *testing.T) {
	pol := thresholdPolicy{DefaultGrowthMiB: 15, MinGrowthMiB: 5,
		MinWarnAbsBytes: minWarnAbsBytes}
	mk := func(ns, uid string) podObj {
		p := mkPod("same", uid, "Running",
			map[string]string{annWarnGrowthMiB: "10"})
		p.Metadata.Namespace = ns
		return p
	}
	targets, rejected := targetsFromPods(
		[]podObj{mk("rcdr-lab", "uid-1"), mk("rcdr-lab2", "uid-2")}, pol)
	if len(rejected) != 0 || len(targets) != 2 {
		t.Fatalf("targets=%v rejected=%v", targets, rejected)
	}
	if targets["uid-1"].key() != "rcdr-lab/same" ||
		targets["uid-2"].key() != "rcdr-lab2/same" {
		t.Fatalf("keys %q %q", targets["uid-1"].key(), targets["uid-2"].key())
	}
	// validateTargets: same name other ns ok, same ns/name dup refused
	if err := validateTargets(targets); err != nil {
		t.Fatalf("same name two ns must validate: %v", err)
	}
	dup := map[string]Target{
		"u1": {Name: "same", Namespace: "rcdr-lab", WarnGrowthMiB: 10},
		"u2": {Name: "same", Namespace: "rcdr-lab", WarnGrowthMiB: 10}}
	if err := validateTargets(dup); err == nil {
		t.Fatal("same ns/name two uids must refuse")
	}
	// legacy static target keeps bare-name key (feed rows)
	if (Target{Name: "w"}).key() != "w" {
		t.Fatal("legacy key changed")
	}
}

func TestDynAggregatorIsolation(t *testing.T) {
	a := newDynAggregator()
	mt, _ := a.update("rcdr-lab",
		map[string]Target{"u1": {Name: "same", Namespace: "rcdr-lab"}}, nil)
	if len(mt) != 1 {
		t.Fatalf("first %v", mt)
	}
	mt, mr := a.update("rcdr-lab2",
		map[string]Target{"u2": {Name: "same", Namespace: "rcdr-lab2"}},
		map[string]string{"u9": "rcdr-lab2/bad: x"})
	if len(mt) != 2 || len(mr) != 1 {
		t.Fatalf("merged %v %v", mt, mr)
	}
	// lab empties: lab2 target must survive (no cross-ns removal)
	mt, mr = a.update("rcdr-lab", map[string]Target{}, nil)
	if len(mt) != 1 || mt["u2"].Namespace != "rcdr-lab2" || len(mr) != 1 {
		t.Fatalf("after lab empty %v %v", mt, mr)
	}
}

func TestParseSummarySameNameTwoNamespaces(t *testing.T) {
	doc := `{"node":{"fs":{"usedBytes":1},"runtime":{}},
	 "pods":[
	  {"podRef":{"name":"same","namespace":"rcdr-lab"},
	   "ephemeral-storage":{"usedBytes":10485760},
	   "volume":[{"name":"data","usedBytes":5242880}],"containers":[]},
	  {"podRef":{"name":"same","namespace":"rcdr-lab2"},
	   "ephemeral-storage":{"usedBytes":20971520},
	   "volume":[{"name":"data","usedBytes":15728640}],"containers":[]},
	  {"podRef":{"name":"same","namespace":"other"},
	   "ephemeral-storage":{"usedBytes":1048576},"volume":[],"containers":[]}]}`
	match := map[string]string{
		"rcdr-lab/same": "rcdr-lab/same", "rcdr-lab2/same": "rcdr-lab2/same"}
	rows, err := parseSummary([]byte(doc), "node-0", 1, match, nil, nil)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	byKey := map[string]*Row{}
	for _, r := range rows {
		byKey[r.Name] = r
	}
	if *byKey["rcdr-lab/same"].Eph != 10485760 ||
		*byKey["rcdr-lab2/same"].Eph != 20971520 {
		t.Fatalf("cross-ns row mixup %+v %+v",
			byKey["rcdr-lab/same"], byKey["rcdr-lab2/same"])
	}
	if *rows[0].OthersEph != 1048576 {
		t.Fatalf("others_eph=%v", *rows[0].OthersEph)
	}
}

func TestPatchPodWarnedSecondNamespace(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			io.ReadAll(r.Body)
			w.Write([]byte(`{}`))
		}))
	defer srv.Close()
	k := &k8sClient{base: srv.URL, ns: "rcdr-lab",
		tokenFile: "/nonexistent", hc: srv.Client()}
	if err := k.patchPodWarned("rcdr-lab2", "same", "uid-2", 15*Mi, 99); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/namespaces/rcdr-lab2/pods/same" {
		t.Fatalf("path %q", gotPath)
	}
	if !strings.Contains(gotPath, "rcdr-lab2") {
		t.Fatal("patch must land in target namespace, not primary")
	}
}
