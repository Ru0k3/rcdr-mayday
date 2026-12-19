package main

// Phase87 final self-audit tests: one per fix.
// 1 signed warned (forge rejected), 2 warned sanity bounds,
// 3 strict env bool/float, 4 strict POLICY_FILE + policy caps,
// 5 aggregator listedNS (namespace typo visibility).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAudit87SignedWarnedForgeRejected(t *testing.T) {
	now := float64(time.Now().Unix())
	unsigned := formatWarnedAnn("uid-1", 999*Mi, now) // forged while unsigned
	if _, ok := parseWarnedAnn(unsigned, "uid-1"); !ok {
		t.Fatal("unsigned mode must keep v1 compat")
	}
	key := filepath.Join(t.TempDir(), "key")
	os.WriteFile(key, []byte("0123456789abcdef0123456789abcdef\n"), 0o600)
	t.Setenv("SHARED_WARNED_KEY_FILE", key)
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	defer func() { sharedWarnedKey = nil }()
	// forge: unsigned v1 and fake-mac v2 both rejected in signed mode
	if _, ok := parseWarnedAnn(unsigned, "uid-1"); ok {
		t.Fatal("unsigned v1 must be rejected when key set (forge hole)")
	}
	fake := "v2:uid-1:104857600:" + strings.Split(unsigned, ":")[3] + ":deadbeef"
	if _, ok := parseWarnedAnn(fake, "uid-1"); ok {
		t.Fatal("v2 with wrong HMAC must be rejected")
	}
	// genuine signed value round-trips; tampered warn_abs rejected
	v := formatWarnedAnn("uid-1", 45*Mi, now)
	if abs, ok := parseWarnedAnn(v, "uid-1"); !ok || abs != 45*Mi {
		t.Fatalf("signed round-trip: %d %v (%s)", abs, ok, v)
	}
	tampered := strings.Replace(v, ":47185920:", ":999999999:", 1)
	if tampered == v {
		t.Fatalf("tamper setup failed: %s", v)
	}
	if _, ok := parseWarnedAnn(tampered, "uid-1"); ok {
		t.Fatal("tampered warn_abs must fail HMAC")
	}
	// short key = startup error, never silent unsigned fallback
	os.WriteFile(key, []byte("short"), 0o600)
	if err := loadSharedWarnedKey(); err == nil {
		t.Fatal("short key must error")
	}
}

func TestAudit87WarnedSanityBounds(t *testing.T) {
	now := float64(time.Now().Unix())
	if _, ok := parseWarnedAnn(formatWarnedAnn("u", maxWarnAbsBytes+1, now), "u"); ok {
		t.Fatal("warn_abs above hard max must be rejected")
	}
	if _, ok := parseWarnedAnn(formatWarnedAnn("u", 45*Mi, now+100000), "u"); ok {
		t.Fatal("future ts must be rejected")
	}
	// ts before Pod creation (mkPod created 2026-12-19) = forged/stale
	p := mkPod("w", "uid-9", "Running",
		map[string]string{annWarned: formatWarnedAnn("uid-9", 45*Mi, 1000000000)})
	cfg, _, _ := targetFromPodPol(&p, pol87())
	if cfg.SharedWarnedAbs != 0 || cfg.SharedWarnedRaw == "" {
		t.Fatalf("pre-creation warned must be ignored: %+v", cfg)
	}
}

func TestAudit87StrictEnv(t *testing.T) {
	for v, want := range map[string]bool{"1": true, "true": true, "TRUE": true,
		"yes": true, "0": false, "false": false, "": false} {
		got, err := parseEnvBool("X", v, false)
		if err != nil || got != want {
			t.Fatalf("bool %q = %v %v want %v", v, got, err, want)
		}
	}
	if _, err := parseEnvBool("SHARED_WARNED", "ture", false); err == nil {
		t.Fatal("bool typo must error, not silently mean off")
	}
	if f, err := parseEnvFloat("POLL_S", "0.25", 0.5); err != nil || f != 0.25 {
		t.Fatalf("float ok: %v %v", f, err)
	}
	for _, bad := range []string{"abc", "NaN", "+Inf", "1,5"} {
		if _, err := parseEnvFloat("POLL_S", bad, 0.5); err == nil {
			t.Fatalf("float %q must error, not silently default", bad)
		}
	}
}

func TestAudit87PolicyFileStrictAndCaps(t *testing.T) {
	f := filepath.Join(t.TempDir(), "policy.json")
	// typo'd key: must fail, not fall back to default 100MiB
	os.WriteFile(f, []byte(`{"default_warn_growth_mibb":15}`), 0o644)
	t.Setenv("POLICY_FILE", f)
	if _, err := loadPolicy(); err == nil {
		t.Fatal("unknown POLICY_FILE key must error")
	}
	os.WriteFile(f, []byte(`{"default_warn_growth_mib":15} {"x":1}`), 0o644)
	if _, err := loadPolicy(); err == nil {
		t.Fatal("trailing data in POLICY_FILE must error")
	}
	// operator typo scale: growth above hard max rejected
	p := pol87()
	p.DefaultGrowthMiB = float64(maxWarnGrowthMiB) + 1
	if err := p.validate(); err == nil {
		t.Fatal("default growth above hard max must be invalid")
	}
	p = pol87()
	p.MinWarnAbsBytes = maxWarnAbsBytes + 1
	if err := p.validate(); err == nil {
		t.Fatal("min warn-abs above hard max must be invalid")
	}
}

func TestAudit87ListedNS(t *testing.T) {
	a := newDynAggregator()
	if got := a.listedNS(); len(got) != 0 {
		t.Fatalf("none listed yet: %v", got)
	}
	a.update("rcdr-lab", map[string]Target{}, map[string]string{})
	got := a.listedNS()
	if len(got) != 1 || got[0] != "rcdr-lab" {
		t.Fatalf("listed = %v, want [rcdr-lab] (typo ns absent = visible)", got)
	}
}
