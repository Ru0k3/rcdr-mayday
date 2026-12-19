package main

import "testing"

// Phase90 leg B: shared agent identity (DaemonSet) + node_id binding.
func TestShared90bPollable(t *testing.T) {
	refs := []AgentRef{
		{IP: "10.0.0.1", ServerName: "node-a", Node: "node-a"},
		{IP: "10.0.0.2", ServerName: "node-b", Node: "node-b"},
		{IP: "10.0.0.3", ServerName: "pod-x", Node: ""}, // targetRef only
	}
	ok, missing := pollableRefs(refs, true, "p90b-agent")
	if len(ok) != 2 || len(missing) != 1 || missing[0].IP != "10.0.0.3" {
		t.Fatalf("shared pollable ok=%v missing=%v", ok, missing)
	}
	for _, r := range ok {
		if r.ServerName != "p90b-agent" {
			t.Fatalf("shared ServerName not applied: %+v", r)
		}
	}
	// Default mode unchanged: per-node pins kept, targetRef pollable.
	ok, missing = pollableRefs(refs, true, "")
	if len(ok) != 3 || len(missing) != 0 || ok[0].ServerName != "node-a" {
		t.Fatalf("per-node pollable ok=%v missing=%v", ok, missing)
	}
}

func TestShared90bNodeIDOK(t *testing.T) {
	ref := AgentRef{IP: "10.0.0.1", ServerName: "p90b-agent", Node: "node-a"}
	if !nodeIDOK(ref, &Totals{NodeID: "node-a"}, true) {
		t.Fatal("matching node_id rejected")
	}
	if nodeIDOK(ref, &Totals{NodeID: "node-b"}, true) {
		t.Fatal("wrong-node node_id accepted")
	}
	if nodeIDOK(ref, &Totals{NodeID: ""}, true) {
		t.Fatal("empty node_id accepted in shared mode")
	}
	if nodeIDOK(AgentRef{IP: "10.0.0.9"}, &Totals{NodeID: "node-a"}, true) {
		t.Fatal("no expected node accepted in shared mode")
	}
	// Bind off (old chart synthetic NODE_ID): payload check off.
	if !nodeIDOK(ref, &Totals{NodeID: "anything"}, false) {
		t.Fatal("bind off must not check node_id")
	}
	// Phase91 per-node CSR mode: bind on, stolen X cert claiming Y dropped.
	if nodeIDOK(ref, &Totals{NodeID: "node-b"}, true) {
		t.Fatal("per-node bind: wrong node_id accepted")
	}
}

func TestShared90bLoadIdentity(t *testing.T) {
	for _, bad := range []string{"*.example", "Node A", "-x/y", "a..b", ".a", "UPPER"} {
		if _, err := loadSharedAgentIdentity(bad); err == nil {
			t.Fatalf("bad identity %q accepted", bad)
		}
	}
	if v, err := loadSharedAgentIdentity(" p90b-agent "); err != nil || v != "p90b-agent" {
		t.Fatalf("good identity v=%q err=%v", v, err)
	}
	if v, err := loadSharedAgentIdentity(""); err != nil || v != "" {
		t.Fatalf("empty identity v=%q err=%v", v, err)
	}
}

func TestShared90bDiscoveryNode(t *testing.T) {
	data := []byte(`{"kind":"EndpointSliceList","items":[{"ports":[{"name":"agent","port":8080,"protocol":"TCP"}],
	"endpoints":[
	 {"addresses":["10.0.0.1"],"nodeName":"node-a","targetRef":{"name":"agent-aaa"},"conditions":{"ready":true}},
	 {"addresses":["10.0.0.2"],"targetRef":{"name":"agent-bbb"},"conditions":{"ready":true}}]}]}`)
	refs, _, err := parseDiscovery(data)
	if err != nil || len(refs) != 2 {
		t.Fatalf("refs=%v err=%v", refs, err)
	}
	byIP := map[string]AgentRef{}
	for _, r := range refs {
		byIP[r.IP] = r
	}
	if byIP["10.0.0.1"].Node != "node-a" || byIP["10.0.0.1"].ServerName != "node-a" {
		t.Fatalf("nodeName ref %+v", byIP["10.0.0.1"])
	}
	if byIP["10.0.0.2"].Node != "" || byIP["10.0.0.2"].ServerName != "agent-bbb" {
		t.Fatalf("targetRef ref %+v", byIP["10.0.0.2"])
	}
}
