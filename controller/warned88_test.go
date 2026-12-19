package main

// Phase88 leg A tests: dual-key rotation window, prev drop,
// reload without restart, reload failure keeps last good,
// forge rejected, allow-v1 mixed-rollout window, startup errors.
// MACs are built independently here (not via warnedMACWith) so a
// format/MAC change in warned.go cannot silently agree with itself.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	key88K1 = "k1-0123456789abcdef0123456789ab"
	key88K2 = "k2-fedcba9876543210fedcba987654"
	key88K3 = "k3-00112233445566778899aabbccdd"
	key88Fx = "forge-0123456789abcdef01234567"
)

var warned88Writes int

// writeKey88 rewrites a key file and bumps mtime monotonically,
// so the inode/mtime/size stamp always changes even for a
// same-size same-inode rewrite done within one clock tick.
func writeKey88(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	warned88Writes++
	mt := time.Now().Add(time.Duration(warned88Writes) * time.Second)
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
}

func resetWarned88() {
	warnedMu.Lock()
	defer warnedMu.Unlock()
	sharedWarnedKey, sharedWarnedPrevKey = nil, nil
	sharedWarnedAllowV1 = false
	warnedKeyFile, warnedPrevFile = "", ""
	warnedKeyStamp, warnedPrevStamp = fileKey{}, fileKey{}
}

// setup88 resets all warned state/env, writes cur+prev key files
// (prev may be "" = empty placeholder), loads, returns paths.
func setup88(t *testing.T, cur, prev string) (curFile, prevFile string) {
	t.Helper()
	resetWarned88()
	os.Unsetenv("SHARED_WARNED_KEY_FILE")
	os.Unsetenv("SHARED_WARNED_KEY_PREV_FILE")
	os.Unsetenv("SHARED_WARNED_ALLOW_V1")
	t.Cleanup(func() {
		resetWarned88()
		os.Unsetenv("SHARED_WARNED_KEY_FILE")
		os.Unsetenv("SHARED_WARNED_KEY_PREV_FILE")
		os.Unsetenv("SHARED_WARNED_ALLOW_V1")
	})
	dir := t.TempDir()
	curFile = filepath.Join(dir, "current")
	prevFile = filepath.Join(dir, "prev")
	writeKey88(t, curFile, cur)
	writeKey88(t, prevFile, prev)
	os.Setenv("SHARED_WARNED_KEY_FILE", curFile)
	os.Setenv("SHARED_WARNED_KEY_PREV_FILE", prevFile)
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	return curFile, prevFile
}

func signed88(key, uid string, warnAbs int64, ts float64) string {
	m := hmac.New(sha256.New, []byte(key))
	fmt.Fprintf(m, "v2:%s:%d:%.3f", uid, warnAbs, ts)
	return fmt.Sprintf("v2:%s:%d:%.3f:%s", uid, warnAbs, ts,
		hex.EncodeToString(m.Sum(nil)))
}

func TestWarned88DualKeySignCurrentVerifyBoth(t *testing.T) {
	setup88(t, key88K2, key88K1) // rotated: current K2, prev K1
	now := float64(time.Now().Unix())
	// signing always uses current, never prev
	got := formatWarnedAnn("uid-1", 45*Mi, now)
	if got != signed88(key88K2, "uid-1", 45*Mi, now) {
		t.Fatalf("sign must use current key only: %s", got)
	}
	// verify accepts current-signed and prev-signed (window)
	for name, v := range map[string]string{
		"current": signed88(key88K2, "uid-1", 45*Mi, now),
		"prev":    signed88(key88K1, "uid-1", 45*Mi, now),
	} {
		if abs, ok := parseWarnedAnn(v, "uid-1"); !ok || abs != 45*Mi {
			t.Fatalf("%s-signed must verify in window: %d %v", name, abs, ok)
		}
	}
}

func TestWarned88PrevDroppedOnReloadRejected(t *testing.T) {
	_, prevFile := setup88(t, key88K2, key88K1)
	now := float64(time.Now().Unix())
	prevSigned := signed88(key88K1, "uid-1", 45*Mi, now)
	if _, ok := parseWarnedAnn(prevSigned, "uid-1"); !ok {
		t.Fatal("prev-signed must verify before drop")
	}
	// drop by emptying prev (documented procedure), no restart,
	// no explicit load: next parse reloads from the file change
	writeKey88(t, prevFile, "")
	if _, ok := parseWarnedAnn(prevSigned, "uid-1"); ok {
		t.Fatal("prev-signed must be rejected after prev dropped")
	}
	if _, ok := parseWarnedAnn(signed88(key88K2, "uid-1", 45*Mi, now), "uid-1"); !ok {
		t.Fatal("current-signed must still verify after prev drop")
	}
	// re-adding prev reopens the window; removing the file drops it
	writeKey88(t, prevFile, key88K1)
	if _, ok := parseWarnedAnn(prevSigned, "uid-1"); !ok {
		t.Fatal("prev-signed must verify after prev re-added")
	}
	if err := os.Remove(prevFile); err != nil {
		t.Fatal(err)
	}
	if _, ok := parseWarnedAnn(prevSigned, "uid-1"); ok {
		t.Fatal("prev-signed must be rejected after prev file removed")
	}
}

func TestWarned88ReloadNewCurrentWithoutRestart(t *testing.T) {
	curFile, prevFile := setup88(t, key88K1, "") // pre-rotation
	now := float64(time.Now().Unix())
	k1Signed := formatWarnedAnn("uid-1", 45*Mi, now)
	if k1Signed != signed88(key88K1, "uid-1", 45*Mi, now) {
		t.Fatalf("pre-rotation sign: %s", k1Signed)
	}
	// Secret update only: current=K2, prev=K1. No load call.
	writeKey88(t, curFile, key88K2)
	writeKey88(t, prevFile, key88K1)
	if _, ok := parseWarnedAnn(k1Signed, "uid-1"); !ok {
		t.Fatal("K1-signed must verify via prev after live rotation")
	}
	if got := formatWarnedAnn("uid-1", 45*Mi, now); got != signed88(key88K2, "uid-1", 45*Mi, now) {
		t.Fatalf("after rotation signing must use K2 without restart: %s", got)
	}
}

func TestWarned88ForgeRejected(t *testing.T) {
	setup88(t, key88K2, key88K1)
	now := float64(time.Now().Unix())
	good := signed88(key88K2, "uid-1", 45*Mi, now)
	bad := map[string]string{
		"wrong-key":     signed88(key88Fx, "uid-1", 45*Mi, now),
		"tampered-abs":  strings.Replace(good, ":47185920:", ":999999999:", 1),
		"fake-mac":      fmt.Sprintf("v2:uid-1:%d:%.3f:deadbeef", 45*Mi, now),
		"unsigned-v1":   fmt.Sprintf("v1:uid-1:%d:%.3f", 999*Mi, now),
		"v3-valid-mac":  "v3" + strings.TrimPrefix(good, "v2"),
		"prev-wronguid": signed88(key88K1, "uid-2", 45*Mi, now),
	}
	for name, v := range bad {
		if v == good {
			t.Fatalf("%s setup failed", name)
		}
		if _, ok := parseWarnedAnn(v, "uid-1"); ok {
			t.Fatalf("forge %s must be rejected: %s", name, v)
		}
	}
}

func TestWarned88AllowV1Window(t *testing.T) {
	setup88(t, key88K2, "")
	now := float64(time.Now().Unix())
	v1 := fmt.Sprintf("v1:uid-1:%d:%.3f", 45*Mi, now)
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("v1 must be rejected by default when a key is set")
	}
	os.Setenv("SHARED_WARNED_ALLOW_V1", "0")
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("SHARED_WARNED_ALLOW_V1=0 must keep v1 rejected")
	}
	// typo must error at load, not silently pick a side; state kept
	os.Setenv("SHARED_WARNED_ALLOW_V1", "ture")
	if err := loadSharedWarnedKey(); err == nil {
		t.Fatal("SHARED_WARNED_ALLOW_V1 typo must error")
	}
	if _, ok := parseWarnedAnn(v1, "uid-1"); ok {
		t.Fatal("failed allow-v1 load must not change state")
	}
	// explicit window: v1 accepted, v2 still verified, forge still out
	os.Setenv("SHARED_WARNED_ALLOW_V1", "1")
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	if abs, ok := parseWarnedAnn(v1, "uid-1"); !ok || abs != 45*Mi {
		t.Fatalf("allow-v1 must accept v1 in mixed rollout: %d %v", abs, ok)
	}
	if _, ok := parseWarnedAnn(signed88(key88K2, "uid-1", 45*Mi, now), "uid-1"); !ok {
		t.Fatal("allow-v1 must still accept genuine v2")
	}
	if _, ok := parseWarnedAnn(signed88(key88Fx, "uid-1", 45*Mi, now), "uid-1"); ok {
		t.Fatal("allow-v1 must not accept forged v2")
	}
}

func TestWarned88StartupErrors(t *testing.T) {
	curFile, prevFile := setup88(t, key88K2, key88K1)
	now := float64(time.Now().Unix())
	// prev without current = startup error, nothing committed
	resetWarned88()
	os.Unsetenv("SHARED_WARNED_KEY_FILE")
	os.Setenv("SHARED_WARNED_KEY_PREV_FILE", prevFile)
	if err := loadSharedWarnedKey(); err == nil {
		t.Fatal("prev without current must error")
	}
	if got := formatWarnedAnn("uid-1", 45*Mi, now); !strings.HasPrefix(got, "v1:") {
		t.Fatalf("failed load must commit no key, got %s", got)
	}
	// short prev = startup error, nothing committed
	writeKey88(t, prevFile, "short")
	os.Setenv("SHARED_WARNED_KEY_FILE", curFile)
	if err := loadSharedWarnedKey(); err == nil {
		t.Fatal("short prev must error")
	}
	if got := formatWarnedAnn("uid-1", 45*Mi, now); !strings.HasPrefix(got, "v1:") {
		t.Fatalf("short-prev load must commit no key, got %s", got)
	}
	// empty prev placeholder starts fine, current-only verify
	writeKey88(t, prevFile, "")
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatal(err)
	}
	if _, ok := parseWarnedAnn(signed88(key88K1, "uid-1", 45*Mi, now), "uid-1"); ok {
		t.Fatal("empty prev must not verify prev-signed")
	}
	// absent prev file also starts (restart after prev removal)
	if err := os.Remove(prevFile); err != nil {
		t.Fatal(err)
	}
	if err := loadSharedWarnedKey(); err != nil {
		t.Fatalf("absent prev at startup must be allowed: %v", err)
	}
	if got := formatWarnedAnn("uid-1", 45*Mi, now); got != signed88(key88K2, "uid-1", 45*Mi, now) {
		t.Fatalf("sign after absent-prev start: %s", got)
	}
}

func TestWarned88ReloadFailureKeepsLastGood(t *testing.T) {
	curFile, prevFile := setup88(t, key88K2, key88K1)
	now := float64(time.Now().Unix())
	k2Signed := signed88(key88K2, "uid-1", 45*Mi, now)
	k1Signed := signed88(key88K1, "uid-1", 45*Mi, now)
	// broken Secret update: current truncated short. Must keep
	// signing+verifying with the last good pair, never unsigned.
	writeKey88(t, curFile, "short")
	if got := formatWarnedAnn("uid-1", 45*Mi, now); got != k2Signed {
		t.Fatalf("short current on reload must keep last good signing key: %s", got)
	}
	if _, ok := parseWarnedAnn(k1Signed, "uid-1"); !ok {
		t.Fatal("short current on reload must keep prev verify window")
	}
	if _, ok := parseWarnedAnn(fmt.Sprintf("v1:uid-1:%d:%.3f", 45*Mi, now), "uid-1"); ok {
		t.Fatal("reload failure must never drop to unsigned v1")
	}
	// current file missing entirely: same, last good kept
	if err := os.Remove(curFile); err != nil {
		t.Fatal(err)
	}
	if got := formatWarnedAnn("uid-1", 45*Mi, now); got != k2Signed {
		t.Fatalf("missing current on reload must keep last good: %s", got)
	}
	// fixing the Secret (new stamp) recovers: rotate to K3/prev K2
	writeKey88(t, curFile, key88K3)
	writeKey88(t, prevFile, key88K2)
	if got := formatWarnedAnn("uid-1", 45*Mi, now); got != signed88(key88K3, "uid-1", 45*Mi, now) {
		t.Fatalf("fixed Secret must reload and sign K3: %s", got)
	}
	if _, ok := parseWarnedAnn(k2Signed, "uid-1"); !ok {
		t.Fatal("K2-signed must verify via new prev after recovery")
	}
	if _, ok := parseWarnedAnn(k1Signed, "uid-1"); ok {
		t.Fatal("K1 must be out after recovery rotation to K3/K2")
	}
}

func TestWarned88ReloadShortPrevKeepsWindow(t *testing.T) {
	_, prevFile := setup88(t, key88K2, key88K1)
	now := float64(time.Now().Unix())
	k1Signed := signed88(key88K1, "uid-1", 45*Mi, now)
	// prev present-but-short on reload = broken update, not a
	// drop: last good pair kept (drop is empty/absent only)
	writeKey88(t, prevFile, "short")
	if _, ok := parseWarnedAnn(k1Signed, "uid-1"); !ok {
		t.Fatal("short prev on reload must keep last good prev")
	}
	if got := formatWarnedAnn("uid-1", 45*Mi, now); got != signed88(key88K2, "uid-1", 45*Mi, now) {
		t.Fatalf("short prev on reload must keep current signing: %s", got)
	}
	// then a proper drop (empty) closes the window
	writeKey88(t, prevFile, "")
	if _, ok := parseWarnedAnn(k1Signed, "uid-1"); ok {
		t.Fatal("empty prev after broken update must drop prev")
	}
}
