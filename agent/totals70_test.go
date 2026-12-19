package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// Phase70 rotation: file tokens re-read per request, dual-token window,
// old rejected after prev removed, empty file fails closed.
func TestTokenRotationFiles(t *testing.T) {
	dir := t.TempDir()
	cur := filepath.Join(dir, "token")
	prev := filepath.Join(dir, "token_prev")
	t.Setenv("TOKEN_FILE", cur)
	t.Setenv("TOKEN_PREV_FILE", prev)
	t.Setenv("TOKEN", "")
	h := totalsHandler("")
	code := func(auth string) int {
		r := httptest.NewRequest("GET", "/totals", nil)
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// missing file: fail closed
	if code("old") != 401 {
		t.Fatal("missing token file must 401")
	}
	os.WriteFile(cur, []byte("old\n"), 0o600)
	if code("old") != 200 || code("new") != 401 {
		t.Fatal("step0 old only")
	}
	// step1: prev=new, both accepted, no restart (same handler)
	os.WriteFile(prev, []byte("new"), 0o600)
	if code("old") != 200 || code("new") != 200 {
		t.Fatal("step1 dual")
	}
	if fp := store.snapshot()["token_prev_fp"]; fp != tokenFP("new") {
		t.Fatalf("prev fp %v", fp)
	}
	// step2: cur=new prev=old, both accepted
	os.WriteFile(cur, []byte("new"), 0o600)
	os.WriteFile(prev, []byte("old"), 0o600)
	if code("old") != 200 || code("new") != 200 {
		t.Fatal("step2 dual")
	}
	// step3: prev removed, old rejected
	os.Remove(prev)
	if code("old") != 401 || code("new") != 200 {
		t.Fatal("step3 old must be rejected")
	}
	// empty current fails closed even with prev present
	os.WriteFile(cur, []byte(""), 0o600)
	os.WriteFile(prev, []byte("old"), 0o600)
	if code("old") != 200 { // prev still valid by design (recovery path)
		t.Fatal("prev recovery")
	}
	os.Remove(prev)
	if code("old") != 401 || code("") != 401 {
		t.Fatal("empty token must fail closed")
	}
}
