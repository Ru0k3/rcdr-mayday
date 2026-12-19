package main

import "testing"

// Already-warned pod: standby sees it over line with a fresh
// holder for the full grace -> shadow-mark, no re-warn after
// takeover.
func TestShadowMarksAfterGraceFreshHolder(t *testing.T) {
	s := newShadowTracker(3)
	if s.observe("u", true, 100) {
		t.Fatal("must not mark on first sight")
	}
	if s.observe("u", true, 102.9) {
		t.Fatal("must not mark before grace")
	}
	if !s.observe("u", true, 103) {
		t.Fatal("must shadow-mark after grace with fresh holder")
	}
}

// Leader killed before warn / crossing during gap: holder renew
// stale -> never shadow-mark, takeover WARN still fires (missed 0).
func TestShadowNeverMarksStaleHolder(t *testing.T) {
	s := newShadowTracker(3)
	s.observe("u", true, 100) // crossing seen, leader alive
	if s.observe("u", false, 101) {
		t.Fatal("stale holder must reset, not mark")
	}
	for _, now := range []float64{102, 105, 120} {
		if s.observe("u", false, now) {
			t.Fatal("gap crossing must never shadow-mark")
		}
	}
}

// Crossing just before kill (< grace of fresh time): not marked.
func TestShadowYoungCrossingNotMarked(t *testing.T) {
	s := newShadowTracker(3)
	s.observe("u", true, 100)
	if s.observe("u", true, 101) {
		t.Fatal("young crossing must not mark")
	}
	if s.observe("u", false, 102) { // leader died
		t.Fatal("must not mark after leader death")
	}
	// New holder later: timer restarts from zero.
	s.observe("u", true, 110)
	if s.observe("u", true, 112) {
		t.Fatal("timer must restart after reset")
	}
	if !s.observe("u", true, 113) {
		t.Fatal("full fresh grace after restart must mark")
	}
}

func TestShadowForget(t *testing.T) {
	s := newShadowTracker(3)
	s.observe("u", true, 100)
	s.forget("u")
	if s.observe("u", true, 104) {
		t.Fatal("forget must reset timer")
	}
}

// POD_NAME guard: same hardcoded POD_NAME on two replicas must
// not collide when hostnames differ (leg B split-brain).
func TestLeaderIdentityGuard(t *testing.T) {
	if got := leaderIdentityFor("p86b-same", "ctrl-aaa"); got != "p86b-same@ctrl-aaa" {
		t.Fatalf("mismatch identity = %q", got)
	}
	if got := leaderIdentityFor("p86b-same", "ctrl-bbb"); got == leaderIdentityFor("p86b-same", "ctrl-aaa") {
		t.Fatal("same POD_NAME replicas must get distinct identities")
	}
	if got := leaderIdentityFor("ctrl-aaa", "ctrl-aaa"); got != "ctrl-aaa" {
		t.Fatalf("fieldRef identity must stay pod name, got %q", got)
	}
	if got := leaderIdentityFor("", "ctrl-aaa"); got != "ctrl-aaa" {
		t.Fatalf("hostname fallback = %q", got)
	}
	if got := leaderIdentityFor("ctrl-aaa", ""); got != "ctrl-aaa" {
		t.Fatalf("no hostname = %q", got)
	}
}

// Annotation floors: tiny thresholds are instant false WARN.
func TestAnnotationFloors(t *testing.T) {
	mk := func(ann map[string]string) *podObj {
		var p podObj
		p.Metadata.Name = "w"
		p.Metadata.UID = "u1"
		p.Metadata.Annotations = ann
		p.Status.Phase = "Running"
		return &p
	}
	for name, ann := range map[string]map[string]string{
		"tiny-growth":   {annWarnGrowthMiB: "0.001"},
		"tiny-warn-abs": {annWarnAbsBytes: "1"},
		"tiny-baseline": {annBaselineBytes: "100"},
	} {
		if _, track, err := targetFromPod(mk(ann), 100); err == nil || track {
			t.Fatalf("%s must be rejected fail-closed", name)
		}
	}
	if _, track, err := targetFromPod(mk(map[string]string{
		annWarnGrowthMiB: "1", annWarnAbsBytes: "1048576"}), 100); err != nil || !track {
		t.Fatalf("floor values must pass: track=%v err=%v", track, err)
	}
}
