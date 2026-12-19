package main

// Phase87 leg A task2: shared warned-state.
// Leader, right after emitting WARN, merge-patches the Pod
// annotation rcdr.io/warned = "v1:<uid>:<warn_abs_bytes>:<unix_ts>".
// Standby (and a restarted/new leader) reads it from the normal
// dynamic snapshot before WARN: uid must match this Pod's uid
// (stale annotation copied onto a recreated Pod with a new uid
// is ignored, fail toward WARN) and the recorded warn_abs must
// be >= current threshold (warned at a higher/equal line means
// this line already crossed+warned; warned at a lower line does
// not suppress a later higher threshold). Malformed = ignored.
// This closes the phase86 residual duplicate window (leader
// warned then died inside the 3s shadow grace), as long as the
// patch landed before death. Patch is synchronous after WARN
// emit (2s timeout): emit-first so a patch failure/kill cannot
// turn into a missed WARN; residual dup window is now only
// WARN-emit -> patch-landing (measured live), shadow grace is
// the fallback if the patch fails.
// Privilege cost, labelled: needs pods patch in each target
// namespace (Role per namespace, ns-scoped; resourceNames cannot list dynamic
// pods). k8s pods patch is broader than one annotation: the SA
// could patch pod labels/annotations (remove target label, forge
// rcdr.io/warned with matching uid+threshold, lower thresholds
// within policy floors). Compromised controller SA = missed/
// false WARN in that namespace. It cannot patch other
// namespaces, evict (separate subresource), or read secrets.
// Opt-in SHARED_WARNED=1; off = phase86 shadow-only behaviour.
// Phase87 final audit: unsigned v1 is forgeable by anyone who can
// patch the Pod (or set annotations + learn the uid): a forged
// rcdr.io/warned with matching uid + huge warn_abs suppresses WARN
// (missed). Mitigation: SHARED_WARNED_KEY_FILE (same secret file on
// every controller replica, >=16 bytes) switches to v2 HMAC-SHA256
// signed values and unsigned/forged v1 is then REJECTED. Without a
// key, v1 still works (upgrade compat) but startup emits a loud
// config-warn; admission must then block rcdr.io/warned writes by
// non-controller identities. Sanity bounds either way: warn_abs
// <= hard max, ts not >300s in future, ts not before Pod creation
// (checked in dynamic.go) -- these stop pre-planted/stale values,
// they do NOT stop a live forge with ts=now; only the HMAC does.
//
// Phase88 leg A: HMAC key rotation + mixed rollout.
// SHARED_WARNED_KEY_PREV_FILE is a VERIFY-ONLY second key: signing
// always uses the current key, verification accepts current OR
// prev. Rotation is a Secret-volume update, no restart: both key
// files are re-stat'ed (inode/mtime/size, keyOf) on every
// format/parse and reloaded as a pair when either stamp changes
// (kubelet swaps the secret symlink atomically, so current+prev
// change together). Reload failure (current missing/empty/short,
// prev present-but-short) NEVER drops to unsigned and never
// half-applies: the last good pair keeps signing+verifying and a
// shared-warned-key-reload-error event is emitted once per file
// change; fixing the Secret (another stamp change) retries.
// Prev file empty or absent = no prev key: that is both the
// pre-rotation placeholder and how the window is closed (drop
// prev by emptying it; removing it also drops on reload, and a
// later restart still starts, prev absent = no prev). Prev set
// without a current key, or a short prev at startup, is a startup
// error (exit 2 in main), never a silent unsigned fallback.
// SHARED_WARNED_ALLOW_V1=1 is the explicit mixed-rollout window:
// with a key set, unsigned v1 is accepted ONLY then (old replicas
// still write v1, new replicas must adopt it or duplicate WARN);
// default is reject. It reopens the forge hole for the window, so
// startup emits a loud config-warn and it must be removed (env
// change = rollout/restart) once every replica signs v2. Env vars
// are read once at startup: PREV_FILE/ALLOW_V1 must be in the
// deployment BEFORE rotation/rollout starts; only the key file
// CONTENTS rotate live. See phase88/LEG-A-NOTES.md.
//
// Phase89 leg A: allow-v1 auto-expiry. The mixed-rollout window
// must not stay open forever because someone forgot to remove
// SHARED_WARNED_ALLOW_V1. SHARED_WARNED_ALLOW_V1_UNTIL=<unix
// seconds> sets the deadline: in signed mode unsigned v1 is
// accepted only while now < UNTIL, rejected at/after it. If
// ALLOW_V1=1 and UNTIL is unset, the deadline defaults to
// startup load time + 3600s (never forever; a restart re-arms
// another hour, so UNTIL is the honest fixed deadline for a
// long rollout). UNTIL set but non-numeric or <=0 is a startup
// error (fail closed, like an ALLOW_V1 typo), even if ALLOW_V1
// is off. UNTIL already in the past at startup is not an
// error: v1 is simply already expired and never accepted.
// First parse that observes the expiry emits
// shared-warned-allow-v1-expired once. Expiry gates v1 only in
// signed mode; unsigned mode (no key) keeps phase87 v1 compat.
// Admission-guard label detection is in guard89.go.
//
// Phase90 leg A: deadline persistence. SHARED_WARNED_ALLOW_V1_
// UNTIL_FILE=<path> reads the deadline (unix seconds) from a
// mounted file (chart: ConfigMap) at startup, so the deadline
// lives outside the Pod spec/process: a controller restart
// re-reads the SAME stored deadline and never re-arms the 1h
// default. UNTIL and UNTIL_FILE both set = startup error
// (ambiguous). Missing/empty/invalid file = startup error
// (fail closed), even with ALLOW_V1 off. File contents are
// read once at startup (like env); changing the ConfigMap
// takes effect on next restart, it does not live-reload.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sharedWarnedKey: current signing+verify key, from
// SHARED_WARNED_KEY_FILE. Non-empty = v2 signed mode.
// sharedWarnedPrevKey: verify-only, SHARED_WARNED_KEY_PREV_FILE.
// Both guarded by warnedMu; reload keeps the last good pair.
var (
	sharedWarnedKey     []byte
	sharedWarnedPrevKey []byte
	sharedWarnedAllowV1 bool
	// Phase89: allow-v1 deadline, unix seconds. Set on every
	// successful loadSharedWarnedKey: explicit UNTIL, or
	// load+3600 when ALLOW_V1=1 and UNTIL unset, or 0 when
	// ALLOW_V1 off and UNTIL unset. Guarded by warnedMu.
	sharedWarnedAllowV1Until          int64
	sharedWarnedAllowV1ExpiredEmitted bool

	warnedMu        sync.Mutex
	warnedKeyFile   string
	warnedPrevFile  string
	warnedKeyStamp  fileKey
	warnedPrevStamp fileKey
)

// nowFunc is the clock for allow-v1 expiry (and the warned ts
// future bound); tests inject a fake. Default real time.
var nowFunc = time.Now

const allowV1DefaultWindowS = 3600

// parseAllowV1Until resolves SHARED_WARNED_ALLOW_V1_UNTIL.
// Unset + allow = now+3600 (auto-expire, never forever);
// unset + no allow = 0 (no window). Set must be unix seconds
// >0, else startup error. A past value is valid (already
// expired), not an error.
func parseAllowV1Until(v string, allow bool, nowUnix int64) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		if allow {
			return nowUnix + allowV1DefaultWindowS, nil
		}
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("SHARED_WARNED_ALLOW_V1_UNTIL=%q: want unix seconds > 0", v)
	}
	return n, nil
}

// resolveAllowV1Until: UNTIL env, or UNTIL_FILE (phase90
// persistent deadline in a mounted ConfigMap/Secret file).
// Both set, or a missing/empty/invalid file, is a startup
// error: never silently fall back to the re-arming default.
func resolveAllowV1Until(allow bool, nowUnix int64) (int64, error) {
	v := os.Getenv("SHARED_WARNED_ALLOW_V1_UNTIL")
	file := os.Getenv("SHARED_WARNED_ALLOW_V1_UNTIL_FILE")
	if file != "" {
		if strings.TrimSpace(v) != "" {
			return 0, fmt.Errorf("SHARED_WARNED_ALLOW_V1_UNTIL and " +
				"SHARED_WARNED_ALLOW_V1_UNTIL_FILE both set: keep one")
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return 0, fmt.Errorf("SHARED_WARNED_ALLOW_V1_UNTIL_FILE: %w", err)
		}
		v = strings.TrimSpace(string(raw))
		if v == "" {
			return 0, fmt.Errorf("SHARED_WARNED_ALLOW_V1_UNTIL_FILE=%q: empty, want unix seconds > 0", file)
		}
	}
	return parseAllowV1Until(v, allow, nowUnix)
}

// allowV1ActiveLocked: v1 window open right now? Caller holds
// warnedMu. Until=0 with allow set (never loaded) = closed,
// fail closed.
func allowV1ActiveLocked(nowUnix int64) bool {
	return sharedWarnedAllowV1 && sharedWarnedAllowV1Until > 0 &&
		nowUnix < sharedWarnedAllowV1Until
}

// allowV1Status for startup/heartbeat-style reporting.
func allowV1Status() (until int64, active bool) {
	warnedMu.Lock()
	defer warnedMu.Unlock()
	return sharedWarnedAllowV1Until, allowV1ActiveLocked(nowFunc().Unix())
}

// readWarnedKeyFile reads one key file. allowEmpty (prev only):
// missing/empty file = no key, not an error. A present key must
// be >=16 bytes after trimming whitespace, either way.
func readWarnedKeyFile(path, envName string, allowEmpty bool) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if allowEmpty && os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: %w", envName, err)
	}
	key := []byte(strings.TrimSpace(string(raw)))
	if len(key) == 0 && allowEmpty {
		return nil, nil
	}
	if len(key) < 16 {
		return nil, fmt.Errorf("%s: key too short (%d bytes, want >=16)", envName, len(key))
	}
	return key, nil
}

// loadSharedWarnedKey: startup load (main exits 2 on error).
// Commits nothing on error, so a failed explicit reload in tests
// leaves the previous state untouched. No key file = unsigned
// v1 mode (phase87 compat, main config-warns).
func loadSharedWarnedKey() error {
	curFile := os.Getenv("SHARED_WARNED_KEY_FILE")
	prevFile := os.Getenv("SHARED_WARNED_KEY_PREV_FILE")
	allowV1, err := parseEnvBool("SHARED_WARNED_ALLOW_V1",
		os.Getenv("SHARED_WARNED_ALLOW_V1"), false)
	if err != nil {
		return err
	}
	allowV1Until, err := resolveAllowV1Until(allowV1, nowFunc().Unix())
	if err != nil {
		return err
	}
	if prevFile != "" && curFile == "" {
		return fmt.Errorf("SHARED_WARNED_KEY_PREV_FILE set without " +
			"SHARED_WARNED_KEY_FILE: prev is verify-only, a current signing key is required")
	}
	warnedMu.Lock()
	defer warnedMu.Unlock()
	if curFile == "" {
		sharedWarnedKey, sharedWarnedPrevKey = nil, nil
		sharedWarnedAllowV1 = allowV1
		sharedWarnedAllowV1Until = allowV1Until
		sharedWarnedAllowV1ExpiredEmitted = false
		warnedKeyFile, warnedPrevFile = "", ""
		warnedKeyStamp, warnedPrevStamp = fileKey{}, fileKey{}
		return nil
	}
	// Stamp before reading: a change mid-read then still differs
	// from the recorded stamp and reloads again on next use.
	curStamp, prevStamp := keyOf(curFile), keyOf(prevFile)
	cur, err := readWarnedKeyFile(curFile, "SHARED_WARNED_KEY_FILE", false)
	if err != nil {
		return err
	}
	var prev []byte
	if prevFile != "" {
		prev, err = readWarnedKeyFile(prevFile, "SHARED_WARNED_KEY_PREV_FILE", true)
		if err != nil {
			return err
		}
	}
	sharedWarnedKey, sharedWarnedPrevKey = cur, prev
	sharedWarnedAllowV1 = allowV1
	sharedWarnedAllowV1Until = allowV1Until
	sharedWarnedAllowV1ExpiredEmitted = false
	warnedKeyFile, warnedPrevFile = curFile, prevFile
	warnedKeyStamp, warnedPrevStamp = curStamp, prevStamp
	return nil
}

// reloadWarnedKeysLocked: called on every format/parse. No-op
// unless a key file stamp changed (Secret volume update). The
// pair reloads atomically: any error keeps the last good pair
// (signing and verifying, never unsigned) and emits once per
// change -- the attempted stamps are recorded either way, so a
// fixed Secret is a new stamp and retries, a broken one does
// not spam or re-read on every Pod snapshot.
func reloadWarnedKeysLocked() {
	if warnedKeyFile == "" {
		return
	}
	curStamp, prevStamp := keyOf(warnedKeyFile), keyOf(warnedPrevFile)
	if curStamp == warnedKeyStamp && prevStamp == warnedPrevStamp {
		return
	}
	cur, err := readWarnedKeyFile(warnedKeyFile, "SHARED_WARNED_KEY_FILE", false)
	var prev []byte
	if err == nil && warnedPrevFile != "" {
		prev, err = readWarnedKeyFile(warnedPrevFile, "SHARED_WARNED_KEY_PREV_FILE", true)
	}
	warnedKeyStamp, warnedPrevStamp = curStamp, prevStamp
	if err != nil {
		emit(map[string]any{"event": "shared-warned-key-reload-error",
			"err":  err.Error(),
			"note": "keeping last good warned keys (still signed, never unsigned); fix the Secret to retry"})
		return
	}
	sharedWarnedKey, sharedWarnedPrevKey = cur, prev
	emit(map[string]any{"event": "shared-warned-keys-reloaded",
		"prev_verify_only": len(prev) > 0, "allow_v1": sharedWarnedAllowV1,
		"allow_v1_until":  sharedWarnedAllowV1Until,
		"allow_v1_active": allowV1ActiveLocked(nowFunc().Unix()),
		"note": "signing with current key; verify accepts current" +
			map[bool]string{true: " or prev", false: " only (no prev)"}[len(prev) > 0]})
}

func warnedMACWith(key []byte, uid string, warnAbs int64, ts float64) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "v2:%s:%d:%.3f", uid, warnAbs, ts)
	return hex.EncodeToString(m.Sum(nil))
}

const annWarned = "rcdr.io/warned"

// formatWarnedAnn always signs with the CURRENT key, never prev.
func formatWarnedAnn(uid string, warnAbs int64, ts float64) string {
	warnedMu.Lock()
	defer warnedMu.Unlock()
	reloadWarnedKeysLocked()
	if len(sharedWarnedKey) > 0 {
		return fmt.Sprintf("v2:%s:%d:%.3f:%s", uid, warnAbs, ts,
			warnedMACWith(sharedWarnedKey, uid, warnAbs, ts))
	}
	return fmt.Sprintf("v1:%s:%d:%.3f", uid, warnAbs, ts)
}

// parseWarnedAnn returns warnAbs only for a well-formed value
// whose uid matches podUID. ok=false: absent/malformed/stale/
// forged. Signed mode (key set): v2 with a valid HMAC under the
// current OR prev key; unsigned v1 only while the
// SHARED_WARNED_ALLOW_V1 window is still open (phase89 expiry:
// now < allow-v1-until, default load+3600s). Unsigned mode (no
// key): v1 only, as phase87.
func parseWarnedAnn(v, podUID string) (warnAbs int64, ok bool) {
	abs, _, ok := parseWarnedAnnTS(v, podUID)
	return abs, ok
}

func parseWarnedAnnTS(v, podUID string) (warnAbs int64, ts float64, ok bool) {
	warnedMu.Lock()
	defer warnedMu.Unlock()
	reloadWarnedKeysLocked()
	nowUnix := nowFunc().Unix()
	// Phase89: first parse after the allow-v1 deadline says so
	// once, whatever annotation it was looking at, so the
	// window closing is greppable even if no v1 ever arrives.
	if len(sharedWarnedKey) > 0 && sharedWarnedAllowV1 &&
		!allowV1ActiveLocked(nowUnix) && !sharedWarnedAllowV1ExpiredEmitted {
		sharedWarnedAllowV1ExpiredEmitted = true
		emit(map[string]any{"event": "shared-warned-allow-v1-expired",
			"allow_v1_until": sharedWarnedAllowV1Until,
			"note":           "allow-v1 window closed: unsigned v1 rcdr.io/warned is rejected again (signed v2 unaffected); remove SHARED_WARNED_ALLOW_V1"})
	}
	parts := strings.Split(v, ":")
	if len(parts) != 4 && len(parts) != 5 {
		return 0, 0, false
	}
	if !((parts[0] == "v1" && len(parts) == 4) ||
		(parts[0] == "v2" && len(parts) == 5)) {
		return 0, 0, false // v1 is 4 fields, v2 is 5, nothing else
	}
	if parts[1] == "" || parts[1] != podUID {
		return 0, 0, false
	}
	n, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || n <= 0 || n > maxWarnAbsBytes {
		return 0, 0, false
	}
	ts, err = strconv.ParseFloat(parts[3], 64)
	if err != nil || math.IsNaN(ts) || math.IsInf(ts, 0) || ts <= 0 ||
		ts > float64(nowUnix)+300 {
		return 0, 0, false
	}
	if parts[0] == "v1" {
		if len(sharedWarnedKey) > 0 && !allowV1ActiveLocked(nowUnix) {
			return 0, 0, false // signed mode: unsigned = forge (or window expired), reject
		}
		return n, ts, true
	}
	if len(sharedWarnedKey) == 0 {
		return 0, 0, false // unsigned mode cannot verify v2
	}
	mac := []byte(parts[4])
	if hmac.Equal(mac, []byte(warnedMACWith(sharedWarnedKey, podUID, n, ts))) {
		return n, ts, true
	}
	if len(sharedWarnedPrevKey) > 0 &&
		hmac.Equal(mac, []byte(warnedMACWith(sharedWarnedPrevKey, podUID, n, ts))) {
		return n, ts, true // rotation window: prev-signed still counts
	}
	return 0, 0, false
}

// sharedSuppress: recorded warn at/above current line suppresses.
func sharedSuppress(sharedWarnAbs, currentWarnAbs int64) bool {
	return sharedWarnAbs > 0 && currentWarnAbs > 0 && sharedWarnAbs >= currentWarnAbs
}

func (k *k8sClient) patchPodWarned(ns, name, uid string, warnAbs int64, ts float64) error {
	if ns == "" {
		ns = k.ns // legacy static target without namespace
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s",
		url.PathEscape(ns), url.PathEscape(name))
	body := map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{annWarned: formatWarnedAnn(uid, warnAbs, ts)}}}
	_, err := k.doCT("PATCH", path, body, 2*time.Second, "application/merge-patch+json")
	return err
}
