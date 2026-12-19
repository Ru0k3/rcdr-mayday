package main

import "testing"

// Phase85 final self-audit fixes.
func TestValidateTargetsAudit(t *testing.T) {
	good := map[string]Target{"u1": {Name: "a", WarnGrowthMiB: 60}}
	if err := validateTargets(good); err != nil {
		t.Fatal(err)
	}
	for name, tg := range map[string]map[string]Target{
		"empty":       {},
		"zero-growth": {"u1": {Name: "a"}},
		"neg-growth":  {"u1": {Name: "a", WarnGrowthMiB: -1}},
		"no-name":     {"u1": {WarnGrowthMiB: 60}},
		"dup-name": {"u1": {Name: "a", WarnGrowthMiB: 60},
			"u2": {Name: "a", WarnGrowthMiB: 60}},
	} {
		if err := validateTargets(tg); err == nil {
			t.Fatalf("%s: must refuse", name)
		}
	}
}

func TestValidateK8SBaseAudit(t *testing.T) {
	for _, ok := range []string{
		"https://kubernetes.default.svc", "https://10.0.0.1:6443",
		"http://127.0.0.1:8080", "http://[::1]:8080", "http://localhost:8080",
	} {
		if err := validateK8SBase(ok); err != nil {
			t.Fatalf("%s must pass: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://kubernetes.default.svc", "http://10.0.0.1:8080",
		"ftp://x", "not a url", "",
	} {
		if err := validateK8SBase(bad); err == nil {
			t.Fatalf("%q must refuse (SA token cleartext / bad scheme)", bad)
		}
	}
}

func TestPollableRefsPinMissingAudit(t *testing.T) {
	refs := []AgentRef{
		{IP: "10.0.0.1", ServerName: "node-a", Port: 8080},
		{IP: "10.0.0.2", ServerName: "", Port: 8080},
	}
	ok, missing := pollableRefs(refs, true, "")
	if len(ok) != 1 || ok[0].IP != "10.0.0.1" || len(missing) != 1 {
		t.Fatalf("CA configured: pin-missing must be skipped, ok=%+v missing=%+v", ok, missing)
	}
	ok, missing = pollableRefs(refs, false, "")
	if len(ok) != 2 || len(missing) != 0 {
		t.Fatalf("no CA: unchanged behaviour, ok=%+v missing=%+v", ok, missing)
	}
}
