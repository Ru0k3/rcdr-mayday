package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTotalsFirstTotalAndAuth(t *testing.T) {
	store = &totalsStore{pods: map[string]*podTotal{}, first: map[string]podTotal{}}
	store.observe(map[string]any{"event": "ready", "uid": "u1", "total": int64(500 << 20), "rootfs_exact": true})
	store.observe(map[string]any{"event": "total", "uid": "u1", "total": int64(600 << 20), "rootfs_exact": true})
	h := totalsHandler("sekrit")
	// no token -> 401, wrong -> 401, POST -> 405
	for _, tc := range []struct {
		method, auth string
		want         int
	}{{"GET", "", 401}, {"GET", "Bearer nope", 401}, {"POST", "Bearer sekrit", 405}} {
		r := httptest.NewRequest(tc.method, "/totals", nil)
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s auth=%q: got %d want %d", tc.method, tc.auth, w.Code, tc.want)
		}
	}
	r := httptest.NewRequest("GET", "/totals", nil)
	r.Header.Set("Authorization", "Bearer sekrit")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("good token: %d", w.Code)
	}
	var snap struct {
		Pods map[string]podTotal `json:"pods"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	p := snap.Pods["u1"]
	if p.Total != 600<<20 || p.FirstTotal != 500<<20 || p.FirstSeenT == 0 {
		t.Fatalf("first_total not preserved: %+v", p)
	}
	// churn: self without u1 drops pod, re-add keeps first_total
	store.observe(map[string]any{"event": "self", "pods": map[string]int64{}})
	if len(store.snapshot()["pods"].(map[string]podTotal)) != 0 {
		t.Fatal("churned pod not dropped")
	}
	store.observe(map[string]any{"event": "ready", "uid": "u1", "total": int64(700 << 20)})
	if got := store.snapshot()["pods"].(map[string]podTotal)["u1"].FirstTotal; got != 500<<20 {
		t.Fatalf("first_total after churn = %d", got)
	}
	var _ = http.MethodGet
}
