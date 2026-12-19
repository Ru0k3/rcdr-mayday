package main

// Phase90 leg A tests: SHARED_WARNED_ALLOW_V1_UNTIL_FILE
// persistent deadline. A restart (loadSharedWarnedKey again)
// re-reads the same stored deadline: future stays future with
// the SAME until (no load+3600 re-arm), past stays expired.
// Missing/empty/invalid file and UNTIL+UNTIL_FILE both set are
// startup errors, previous state untouched.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestWarned90UntilFilePersistsAcrossRestart(t *testing.T) {
	clock, _ := setup89(t, "1", "1800000100") // env UNTIL first
	t0 := *clock
	// Switch to a deadline file (chart ConfigMap shape).
	os.Unsetenv("SHARED_WARNED_ALLOW_V1_UNTIL")
	f := filepath.Join(t.TempDir(), "until")
	if err := os.WriteFile(f, []byte(fmt.Sprint(t0+100)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL_FILE", f)
	t.Cleanup(func() { os.Unsetenv("SHARED_WARNED_ALLOW_V1_UNTIL_FILE") })
	v1 := fmt.Sprintf("v1:uid-1:%d:%.3f", 45*Mi, float64(t0))
	// Restart before expiry: same until, still active, NOT t0+3600.
	*clock = t0 + 50
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	if until, active := allowV1Status(); until != t0+100 || !active {
		t.Fatalf("restart must keep stored deadline: until=%d active=%v", until, active)
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); !ok {
		t.Fatal("v1 must be accepted before stored deadline after restart")
	}
	// Restart after expiry: same until, rejected, no re-arm.
	*clock = t0 + 5000
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	if until, active := allowV1Status(); until != t0+100 || active {
		t.Fatalf("restart after expiry must not re-arm: until=%d active=%v", until, active)
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("forged v1 must stay rejected after restart past deadline")
	}
}

func TestWarned90UntilFileErrors(t *testing.T) {
	clock, _ := setup89(t, "1", "1800000100")
	t0 := *clock
	v1 := fmt.Sprintf("v1:uid-1:%d:%.3f", 45*Mi, float64(t0))
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, []byte(" \n"), 0o600)
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("soon\n"), 0o600)
	t.Cleanup(func() { os.Unsetenv("SHARED_WARNED_ALLOW_V1_UNTIL_FILE") })
	// Both UNTIL and UNTIL_FILE set: ambiguous, error.
	os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL_FILE", bad)
	if err := loadSharedWarnedKey(); err == nil {
		t.Fatal("UNTIL + UNTIL_FILE both set must error")
	}
	os.Unsetenv("SHARED_WARNED_ALLOW_V1_UNTIL")
	for _, file := range []string{filepath.Join(dir, "missing"), empty, bad} {
		os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL_FILE", file)
		if err := loadSharedWarnedKey(); err == nil {
			t.Fatalf("UNTIL_FILE=%q must error", file)
		}
		if _, ok := parseWarnedAnn(v1, "uid-1"); !ok {
			t.Fatalf("failed UNTIL_FILE=%q load must keep previous window", file)
		}
	}
	// Invalid file errors even with ALLOW_V1 off (fail closed).
	os.Setenv("SHARED_WARNED_ALLOW_V1", "0")
	os.Setenv("SHARED_WARNED_ALLOW_V1_UNTIL_FILE", bad)
	if err := loadSharedWarnedKey(); err == nil {
		t.Fatal("invalid UNTIL_FILE must error even with ALLOW_V1=0")
	}
}
