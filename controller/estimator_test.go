package main

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func rowAt(wall float64, name string, truthMiB float64) *Row {
	eph := math.Floor(truthMiB/10) * 10 * Mi
	return &Row{Wall: wall, Name: name, Node: "node-0", HasVol: boolPtr(true),
		NodeUsed: fptr(2048*Mi + truthMiB*Mi), NodeContUsed: fptr(1024*Mi + truthMiB*Mi),
		NodeImgUsed: fptr(512 * Mi), Eph: fptr(eph), Cache: fptr(truthMiB * Mi),
		Rootfs: fptr(0), Logs: fptr(0), Vol: fptr(truthMiB * Mi), OthersEph: fptr(0)}
}
func boolPtr(b bool) *bool { return &b }

func TestEstimatorBurstTriggersNearSilent(t *testing.T) {
	est := newEstimator()
	// burst: 0 until t=5, then 8MiB/s to 130. near: ramp to 30, flat.
	for i := 0; i <= 60; i++ {
		tsec := float64(i) * 0.5
		burst := math.Min(130, 8*math.Max(0, tsec-5))
		near := math.Min(30, 10*tsec)
		// node_used shared: both truths on same node.
		br := rowAt(tsec, "burst", burst)
		br.NodeUsed = fptr(2048*Mi + (burst+near)*Mi)
		br.NodeContUsed = fptr(1024*Mi + (burst+near)*Mi)
		nr := rowAt(tsec, "near", near)
		nr.NodeUsed = br.NodeUsed
		nr.NodeContUsed = br.NodeContUsed
		est.AddRow(br)
		est.AddRow(nr)
	}
	ev := est.Evaluate("burst", 40, 1024, nil, "sanity3")
	if ev == nil || !ev.Trig || ev.Est == nil || *ev.Est < 120*Mi {
		t.Fatalf("burst must trigger, est~130MiB: %+v", ev)
	}
	if ok, why, _ := sanityGate(ev, nil, 40*Mi, 20, "sanity3", 50); !ok || why != "no-exact-corrbig" {
		t.Fatalf("burst gate want no-exact-corrbig, got %v %s", ok, why)
	}
	nv := est.Evaluate("near", 40, 1024, nil, "sanity3")
	if nv == nil || nv.Trig {
		t.Fatalf("near 30MiB must stay silent: %+v est=%v", nv, mibOrNil(nv.Est))
	}
}

func TestEstimatorFeedPollIncremental(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed.jsonl")
	os.WriteFile(path, []byte("{\"wall\":1,\"name\":\"a\",\"eph\":0,\"has_vol\":true}\n{\"wall\":2,\"name\":\"a\",\"eph\":1048576}\n{\"wall\":3,\"na"), 0o600)
	est := newEstimator()
	if n := est.PollFeed(path); n != 2 {
		t.Fatalf("first poll n=%d", n)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("me\":\"a\",\"eph\":2097152}\n")
	f.Close()
	if n := est.PollFeed(path); n != 1 || est.Rows() != 3 {
		t.Fatalf("partial line completion n=%d rows=%d", n, est.Rows())
	}
	if bv, ok := est.BOf("a"); !ok || bv != 0 {
		t.Fatalf("B from first eph: %v %v", bv, ok)
	}
}

// Direct transcription of p84 others-growth (O(rows^2)) to prove
// the precomputed version returns identical values.
func othersDirect(e *Estimator, name string, sig []*Row) []float64 {
	var others []float64
	for _, d := range sig {
		tot := 0.0
		for other, osig := range e.sig {
			if other == name || len(osig) == 0 {
				continue
			}
			myNode, oNode := sig[len(sig)-1].Node, osig[len(osig)-1].Node
			if myNode != "" && oNode != "" && myNode != oNode {
				continue
			}
			var cand []*Row
			for _, r := range osig {
				if r.Wall <= d.Wall+1.0 {
					cand = append(cand, r)
				}
			}
			if len(cand) == 0 {
				continue
			}
			r0, r1 := cand[0], cand[len(cand)-1]
			g := 0.0
			if r1.Cache != nil && r0.Cache != nil {
				g = math.Max(g, *r1.Cache-*r0.Cache)
			}
			_, c0 := signals71(r0)
			_, c1 := signals71(r1)
			if c0 != nil && c1 != nil {
				g = math.Max(g, *c1-*c0)
			}
			tot += math.Max(0, g)
		}
		others = append(others, tot)
	}
	for i := 1; i < len(others); i++ {
		others[i] = math.Max(others[i], others[i-1])
	}
	return others
}

func TestOthersGrowthMatchesDirectTranscription(t *testing.T) {
	est := newEstimator()
	for i := 0; i < 40; i++ {
		tsec := float64(i) * 1.7
		est.AddRow(rowAt(tsec, "me", float64(i)))
		r := rowAt(tsec+0.3, "same-node", float64(i*i%50))
		est.AddRow(r)
		r2 := rowAt(tsec, "other-node", float64(i*3))
		r2.Node = "node-9"
		est.AddRow(r2)
		r3 := rowAt(tsec+5, "late", float64(i))
		est.AddRow(r3)
	}
	sig := est.sig["me"]
	got := est.othersGrowthSeries("me", sig)
	want := othersDirect(est, "me", sig)
	if len(got) != len(want) {
		t.Fatalf("len %d vs %d", len(got), len(want))
	}
	for i := range got {
		if math.Abs(got[i]-want[i]) > 1 {
			t.Fatalf("others[%d]=%v want %v", i, got[i], want[i])
		}
	}
}

func TestTrigger71RootfsGate(t *testing.T) {
	// No vol: est over warn but no own movement since eph anchor
	// and B+cache < warn -> no trigger. Cache growth -> trigger.
	mk := func(cacheMiB float64) []*Row {
		return []*Row{
			{Wall: 0, Eph: fptr(0), NodeContUsed: fptr(100 * Mi), OthersEph: fptr(0), Cache: fptr(0)},
			{Wall: 2, Eph: fptr(10 * Mi), NodeContUsed: fptr(100 * Mi), OthersEph: fptr(0), Cache: fptr(cacheMiB * Mi)},
		}
	}
	est := []*float64{fptr(0), fptr(50 * Mi)}
	if trig := trigger71(mk(5), est, fptr(0), 40*Mi, false, nil, 20); trig[1] {
		t.Fatal("rootfs trigger must hold without own/cache movement")
	}
	sig := mk(45)
	sig[1].NodeContUsed = fptr(160 * Mi)
	if trig := trigger71(sig, est, fptr(0), 40*Mi, false, nil, 20); !trig[1] {
		t.Fatal("rootfs trigger must fire with own+cache movement")
	}
}

func TestSanityGateBranches(t *testing.T) {
	warn := 40 * Mi
	base := int64(40 * Mi)
	mkEv := func(own, corr, estMiB, sustained float64) *EvalResult {
		return &EvalResult{Est: fptr(estMiB * Mi), Trig: true, WarnK: float64(warn),
			HasVol: true, Own: fptr(own * Mi), Corr: fptr(corr * Mi),
			OwnSustainedS: sustained}
	}
	// held: own just over, corr low, not sustained, no exact
	if ok, why, _ := sanityGate(mkEv(50, 10, 50, 0), nil, base, 20, "sanity3", 50); ok || why != "held-exact-anchor" {
		t.Fatalf("held case: %v %s", ok, why)
	}
	// sustained-stuck: own warn+10 sustained 60
	if ok, why, _ := sanityGate(mkEv(50, 10, 50, 60), nil, base, 70, "sanity3", 50); !ok || why != "no-exact-sustained-stuck" {
		t.Fatalf("sustained case: %v %s", ok, why)
	}
	// exact-anchor: last exact 30, own grew to 100, corr confirms persist
	le := &lastExactT{T: 0, Total: 30 * Mi}
	ev := mkEv(100, 130, 100, 0)
	ev.OwnAnchor = fptr(30 * Mi)
	if ok, why, eff := sanityGate(ev, le, base, 20, "sanity3", 50); !ok || why != "exact-anchor-own-delta" || eff == nil {
		t.Fatalf("exact-anchor case: %v %s eff=%v", ok, why, mibOrNil(eff))
	}
	// last-exact-85pct
	le2 := &lastExactT{T: 0, Total: 36 * Mi}
	if ok, why, _ := sanityGate(mkEv(45, 45, 45, 0), le2, base, 8, "sanity3", 50); !ok || why != "last-exact-85pct" {
		t.Fatalf("85pct case: %v %s", ok, why)
	}
	// gate off passes
	if ok, why, _ := sanityGate(mkEv(41, 41, 41, 0), nil, base, 8, "off", 50); !ok || why != "off" {
		t.Fatalf("off case: %v %s", ok, why)
	}
}

// Estimator evaluate cost at full rows: 128 names x 600 rows,
// 16 degraded targets evaluated per cycle (scale128 shape).
func TestEstimatorEvaluateScaleCost(t *testing.T) {
	est := newEstimator()
	for n := 0; n < 128; n++ {
		name := "w-" + itoa(n)
		for i := 0; i < 600; i++ {
			r := rowAt(float64(i*2), name, 10)
			r.Node = "node-" + itoa(n)
			est.AddRow(r)
		}
	}
	start := time.Now()
	for n := 0; n < 16; n++ {
		if ev := est.Evaluate("w-"+itoa(n), 40, 1024, nil, "sanity3"); ev == nil {
			t.Fatal("evaluate nil")
		}
	}
	el := time.Since(start)
	t.Logf("16 evaluates at 128 names x 600 rows: %v", el)
	if el > 2*time.Second {
		t.Fatalf("evaluate too slow: %v", el)
	}
}

func itoa(n int) string                   { return strconv.Itoa(n) }
func timeNow() time.Time                  { return time.Now() }
func timeSince(t time.Time) time.Duration { return time.Since(t) }

const timeSecond = time.Second
