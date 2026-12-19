package main

// Estimator fallback: faithful port of p84.py estimator_series /
// trigger71 / Estimator.evaluate / sanity3 gate (phase84 lines
// ~685-956 + gate ~1937-2010). That Python code is itself a
// labelled faithful SUBSET of H38 (see p84 header), not full H38;
// this port keeps exactly that subset, no more, no less.
//
// Simplifications vs p84 controller (honest, labelled):
//   - projection tier (stale-short fallback-projection + proj50
//     shadow) NOT ported: decision here is exact > estimator only,
//     estimator eligible after EST_MIN_DEGRADED_S (default 6).
//   - others-growth lookup is precomputed + binary searched
//     instead of p84's O(rows^2) scan; same values (unit-tested
//     against a direct transcription in estimator_test.go).
//   - EST_NOEXACT late-join: pod_start_t comes from TARGETS config
//     (no Pod watch in this prototype), same arithmetic.

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"sort"
	"sync"
)

// Row is one summary-feed / summary-poll sample for one target pod.
// Pointer fields = signal absent (Python None).
type Row struct {
	Wall         float64  `json:"wall"`
	Name         string   `json:"name"`
	Node         string   `json:"node,omitempty"`
	HasVol       *bool    `json:"has_vol,omitempty"`
	NodeUsed     *float64 `json:"node_used,omitempty"`
	NodeContUsed *float64 `json:"node_cont_used,omitempty"`
	NodeImgUsed  *float64 `json:"node_img_used,omitempty"`
	Eph          *float64 `json:"eph,omitempty"`
	Cache        *float64 `json:"cache,omitempty"`
	Rootfs       *float64 `json:"rootfs,omitempty"`
	Logs         *float64 `json:"logs,omitempty"`
	Vol          *float64 `json:"vol,omitempty"`
	OthersEph    *float64 `json:"others_eph,omitempty"`
}

func fptr(v float64) *float64 { return &v }
func fval(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

// signals71 mirrors p84 _signals71: (node_own, comp).
func signals71(d *Row) (nodeOwn, comp *float64) {
	if d.NodeContUsed != nil {
		nodeOwn = fptr(*d.NodeContUsed - fval(d.OthersEph))
	}
	if d.Rootfs != nil {
		comp = fptr(*d.Rootfs + fval(d.Logs) + fval(d.Vol))
	}
	return
}

func maxPtr(vals ...*float64) *float64 {
	var m *float64
	for _, v := range vals {
		if v != nil && (m == nil || *v > *m) {
			m = fptr(*v)
		}
	}
	return m
}

// estimatorSeries mirrors p84 estimator_series exactly:
// base=max(max-signal, raw resid growth), H38 vol-cap, then for
// rootfs (no vol) H33 anchor reset + flat decay.
func estimatorSeries(sig []*Row, B *float64, hasVol bool, limit float64, othersGrowth []float64) []*float64 {
	base := make([]*float64, 0, len(sig))
	var baseResid *float64
	for i, d := range sig {
		var ms []*float64
		if d.Eph != nil {
			ms = append(ms, d.Eph)
		}
		if _, comp := signals71(d); comp != nil {
			ms = append(ms, comp)
		}
		if d.Cache != nil && B != nil {
			ms = append(ms, fptr(*B+*d.Cache))
		}
		var resid *float64
		if d.NodeUsed != nil {
			resid = fptr(*d.NodeUsed - fval(d.OthersEph))
		}
		if resid != nil && othersGrowth != nil {
			resid = fptr(*resid - othersGrowth[i])
		}
		if baseResid == nil && resid != nil {
			baseResid = resid
		}
		if resid != nil && baseResid != nil && B != nil {
			ms = append(ms, fptr(*B+*resid-*baseResid))
		}
		base = append(base, maxPtr(ms...))
	}
	est := append([]*float64(nil), base...)

	// H38 vol-cap (p84 exact logic).
	capped := make([]*float64, 0, len(sig))
	baseResid = nil
	var baseImg, cachePeak, prevResid, lastMove *float64
	absorbed, earlyImg, correction, stepAbs := 0.0, 0.0, 0.0, 0.0
	var ref [4]*float64
	t0 := 0.0
	if len(sig) > 0 {
		t0 = sig[0].Wall
	}
	for i, d := range sig {
		var resid *float64
		if d.NodeUsed != nil {
			resid = fptr(*d.NodeUsed - fval(d.OthersEph))
		}
		if resid != nil && othersGrowth != nil {
			resid = fptr(*resid - othersGrowth[i])
		}
		img := d.NodeImgUsed
		if baseResid == nil && resid != nil {
			baseResid = resid
		}
		if baseImg == nil && img != nil {
			baseImg = img
		}
		cache := d.Cache
		prePeak := cachePeak
		// p84: max(0, (img or base_img or 0) - (base_img or 0))
		imgOr := fval(baseImg)
		if img != nil && *img != 0 {
			imgOr = *img
		}
		imgGrowth := math.Max(0, imgOr-fval(baseImg))
		if d.Wall-t0 < 30.0 {
			earlyImg = math.Max(earlyImg, imgGrowth)
		}
		if resid != nil && baseResid != nil && fval(prePeak) < 25*Mi &&
			d.Wall-t0 < 40.0 && *resid > *baseResid+absorbed {
			capAmt := 1.5*imgGrowth + 5*Mi
			if capAmt > absorbed {
				absorbed = math.Min(*resid-*baseResid, capAmt)
			}
		}
		if resid != nil && prevResid != nil && d.Wall-t0 < 20.0 &&
			fval(prePeak) < 25*Mi && *resid-*prevResid >= 25*Mi {
			stepAbs = math.Min(100*Mi, stepAbs+(*resid-*prevResid))
		}
		if resid != nil {
			prevResid = resid
		}
		correction = math.Max(correction, math.Max(absorbed, math.Max(1.3*earlyImg, stepAbs)))
		if cache != nil {
			if cachePeak == nil {
				cachePeak = cache
			} else {
				cachePeak = fptr(math.Max(*cachePeak, *cache))
			}
		}
		var msVals []*float64
		if d.Eph != nil {
			msVals = append(msVals, d.Eph)
		}
		if _, comp := signals71(d); comp != nil {
			msVals = append(msVals, comp)
		}
		if cache != nil && B != nil {
			msVals = append(msVals, fptr(*B+*cache))
		}
		var cands []float64
		if m := maxPtr(msVals...); m != nil {
			cands = append(cands, *m)
		}
		if resid != nil && baseResid != nil && B != nil {
			rg := *B + *resid - *baseResid - correction
			trusted := cachePeak != nil && *cachePeak >= 50*Mi && cache != nil &&
				*B+*cache < rg-60*Mi
			if cachePeak != nil && !trusted {
				rg = math.Min(rg, *B+*cachePeak+15*Mi)
			}
			cands = append(cands, rg)
		}
		cur := [4]*float64{d.Eph, d.Vol, cache, resid}
		ths := [4]float64{0.5, 0.5, 2.0, 2.0}
		moved := false
		for j := range cur {
			if cur[j] != nil && ref[j] != nil && math.Abs(*cur[j]-*ref[j]) > ths[j]*Mi {
				moved = true
			}
		}
		if moved || lastMove == nil {
			lastMove = fptr(d.Wall)
			ref = cur
		}
		flat := d.Wall - *lastMove
		slack := 15.0
		if flat > 10.0 {
			slack = 15.0 * math.Exp(-(flat-10.0)/6.0)
		}
		a := est[i]
		if a != nil && len(cands) > 0 {
			mc := cands[0]
			for _, c := range cands[1:] {
				mc = math.Max(mc, c)
			}
			a = fptr(math.Min(*a, mc+slack*Mi))
		}
		if a != nil {
			a = fptr(math.Min(*a, limit))
		}
		capped = append(capped, a)
	}
	est = capped
	if hasVol {
		return est
	}
	// H33 anchor reset.
	capped = capped[:0]
	var lastEph, capBase *float64
	var refs [3]*float64
	for i, d := range sig {
		eph, cache := d.Eph, d.Cache
		nodeOwn, comp := signals71(d)
		if nodeOwn != nil && othersGrowth != nil {
			nodeOwn = fptr(*nodeOwn - othersGrowth[i])
		}
		if eph != nil && lastEph != nil && *eph != *lastEph {
			var prev *float64
			if i > 0 {
				prev = est[i-1]
			}
			if prev != nil && *prev-*eph > 25*Mi {
				capBase = fptr(*eph + 15*Mi)
				refs = [3]*float64{cache, nodeOwn, comp}
			} else {
				capBase = nil
			}
		}
		if eph != nil {
			lastEph = eph
		}
		a := est[i]
		if a != nil && capBase != nil {
			growth := 0.0
			for j, cur := range [3]*float64{cache, nodeOwn, comp} {
				if cur != nil && refs[j] != nil {
					growth = math.Max(growth, *cur-*refs[j])
				}
			}
			a = fptr(math.Min(*a, *capBase+math.Max(0, growth)))
		}
		capped = append(capped, a)
	}
	// H33 flat decay.
	out := make([]*float64, 0, len(sig))
	lastEph = nil
	lastMove = nil
	var ref3 [3]*float64
	for i, d := range sig {
		t, eph, cache := d.Wall, d.Eph, d.Cache
		nodeOwn, comp := signals71(d)
		if nodeOwn != nil && othersGrowth != nil {
			nodeOwn = fptr(*nodeOwn - othersGrowth[i])
		}
		moved := false
		if eph != nil && lastEph != nil && math.Abs(*eph-*lastEph) > 0.5*Mi {
			moved = true
		}
		if cache != nil && ref3[0] != nil && math.Abs(*cache-*ref3[0]) > 3*Mi {
			moved = true
		}
		if nodeOwn != nil && ref3[1] != nil && math.Abs(*nodeOwn-*ref3[1]) > 3*Mi {
			moved = true
		}
		if comp != nil && ref3[2] != nil && math.Abs(*comp-*ref3[2]) > 0.5*Mi {
			moved = true
		}
		if moved || lastMove == nil {
			lastMove = fptr(t)
			ref3 = [3]*float64{cache, nodeOwn, comp}
		}
		if eph != nil {
			lastEph = eph
		}
		a := capped[i]
		if a != nil && lastEph != nil && *a > *lastEph {
			flat := t - *lastMove
			if flat > 10.0 {
				a = fptr(*lastEph + (*a-*lastEph)*math.Exp(-(flat-10.0)/6.0))
			}
		}
		if a != nil {
			a = fptr(math.Min(*a, limit))
		}
		out = append(out, a)
	}
	return out
}

// trigger71 mirrors p84 trigger71 (H34 trigger exact port).
func trigger71(sig []*Row, est []*float64, B *float64, warn float64, hasVol bool, othersGrowth []float64, volMargin float64) []bool {
	trig := make([]bool, 0, len(sig))
	var last, anch, anchO, anchC *float64
	anchG := 0.0
	for i, d := range sig {
		if d.Eph != nil && (last == nil || *d.Eph != *last) {
			last, anch, anchO, anchC = d.Eph, d.NodeContUsed, d.OthersEph, d.Cache
			if othersGrowth != nil {
				anchG = othersGrowth[i]
			} else {
				anchG = 0
			}
		}
		if est[i] == nil {
			trig = append(trig, false)
			continue
		}
		dc := 0.0
		if anch != nil {
			dc = fval(d.NodeContUsed) - *anch
		}
		dO := 0.0
		if anchO != nil {
			dO = math.Max(0, fval(d.OthersEph)-*anchO)
		}
		ownDC := dc - dO
		if othersGrowth != nil {
			ownDC -= othersGrowth[i] - anchG
		}
		dcache := 0.0
		if anchC != nil {
			dcache = fval(d.Cache) - *anchC
		}
		excess := *est[i] - fval(last)
		var ok bool
		if hasVol {
			ok = fval(last) >= warn || excess <= 0 || *est[i] >= warn+volMargin*Mi
		} else {
			ok = (ownDC > 2*Mi && dcache > 2*Mi) || fval(last) >= warn ||
				*est[i] >= warn+60*Mi || excess <= 0 ||
				(d.Cache != nil && B != nil && *B+*d.Cache >= warn)
		}
		trig = append(trig, *est[i] >= warn && ok)
	}
	return trig
}

type Estimator struct {
	mu      sync.Mutex
	sig     map[string][]*Row
	B       map[string]float64
	hasVol  map[string]bool
	feedOff int64
	feedBuf []byte
	rows    int
}

func newEstimator() *Estimator {
	return &Estimator{sig: map[string][]*Row{}, B: map[string]float64{}, hasVol: map[string]bool{}}
}

func (e *Estimator) Rows() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rows
}

func (e *Estimator) BOf(name string) (float64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.B[name]
	return v, ok
}

// Forget drops all estimator state for a name (phase86: dynamic
// target deleted; a recreated Pod with same name starts clean).
func (e *Estimator) Forget(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.sig, name)
	delete(e.B, name)
	delete(e.hasVol, name)
}

func (e *Estimator) SetB(name string, v float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.B[name] = v
}

// AddRow mirrors p84 Estimator.add_row (cap 600 rows/name).
func (e *Estimator) AddRow(r *Row) bool {
	if r == nil || r.Name == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := append(e.sig[r.Name], r)
	if len(s) > 600 {
		s = s[len(s)-600:]
	}
	e.sig[r.Name] = s
	if _, ok := e.B[r.Name]; !ok && r.Eph != nil {
		e.B[r.Name] = *r.Eph
	}
	if r.HasVol != nil {
		e.hasVol[r.Name] = *r.HasVol
	}
	e.rows++
	return true
}

// PollFeed mirrors p84 poll_feed: incremental JSONL read.
func (e *Estimator) PollFeed(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	e.mu.Lock()
	off := e.feedOff
	e.mu.Unlock()
	if st, err := f.Stat(); err == nil && st.Size() < off {
		// Feed truncated/rotated: restart from 0 (p84 sticks here).
		off = 0
		e.mu.Lock()
		e.feedBuf = nil
		e.mu.Unlock()
	}
	if _, err := f.Seek(off, 0); err != nil {
		return 0
	}
	data, err := readAllLimit(f, 16<<20)
	if err != nil {
		return 0
	}
	e.mu.Lock()
	e.feedOff = off + int64(len(data))
	buf := append(e.feedBuf, data...)
	e.mu.Unlock()
	n := 0
	start := 0
	for i, c := range buf {
		if c != '\n' {
			continue
		}
		line := buf[start:i]
		start = i + 1
		if len(line) == 0 {
			continue
		}
		var r Row
		if err := json.Unmarshal(line, &r); err != nil {
			continue
		}
		if e.AddRow(&r) {
			n++
		}
	}
	e.mu.Lock()
	e.feedBuf = append([]byte(nil), buf[start:]...)
	e.mu.Unlock()
	return n
}

func readAllLimit(f *os.File, limit int64) ([]byte, error) {
	var out []byte
	br := bufio.NewReader(f)
	tmp := make([]byte, 65536)
	for int64(len(out)) < limit {
		n, err := br.Read(tmp)
		out = append(out, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return out, nil
}

type EvalResult struct {
	Est           *float64
	Trig          bool
	WarnK         float64
	B             float64
	Corr          *float64
	OwnSustainedS float64
	FirstWall     float64
	FirstOwn      *float64
	Rows          int
	LastWall      float64
	HasVol        bool
	Eph           *float64
	Cache         *float64
	Own           *float64
	OwnAnchor     *float64
	CachePeak     *float64
	OthersGrowth  float64
	OthersRecent  float64
	OthersAnchor  *float64
}

// othersGrowthSeries computes p84 evaluate's others[] (same-node
// neighbour growth, monotonic). Precomputed per neighbour, binary
// searched per row: same values as the O(rows^2) transcription.
func (e *Estimator) othersGrowthSeries(name string, sig []*Row) []float64 {
	myNode := ""
	if len(sig) > 0 {
		myNode = sig[len(sig)-1].Node
	}
	type neigh struct {
		walls  []float64
		growth []float64 // growth of row i vs row 0, max(0,.) applied at sum time like p84
	}
	var neighs []neigh
	for other, osig := range e.sig {
		if other == name || len(osig) == 0 {
			continue
		}
		oNode := osig[len(osig)-1].Node
		if myNode != "" && oNode != "" && myNode != oNode {
			continue
		}
		r0 := osig[0]
		_, c0 := signals71(r0)
		nb := neigh{walls: make([]float64, len(osig)), growth: make([]float64, len(osig))}
		for i, r1 := range osig {
			nb.walls[i] = r1.Wall
			g := 0.0
			if r1.Cache != nil && r0.Cache != nil {
				g = math.Max(g, *r1.Cache-*r0.Cache)
			}
			_, c1 := signals71(r1)
			if c0 != nil && c1 != nil {
				g = math.Max(g, *c1-*c0)
			}
			nb.growth[i] = math.Max(0, g)
		}
		neighs = append(neighs, nb)
	}
	others := make([]float64, len(sig))
	for i, d := range sig {
		tot := 0.0
		for _, nb := range neighs {
			// last row with wall <= d.wall+1.0 (p84 cand[-1]);
			// none if even row0 is later (cand empty).
			j := sort.Search(len(nb.walls), func(k int) bool { return nb.walls[k] > d.Wall+1.0 }) - 1
			if j >= 0 {
				tot += nb.growth[j]
			}
		}
		others[i] = tot
	}
	for i := 1; i < len(others); i++ {
		others[i] = math.Max(others[i], others[i-1])
	}
	return others
}

// Evaluate mirrors p84 Estimator.evaluate. gate selects own-cap +
// vol_margin behaviour exactly as p84 (sanity|sanity2|sanity3|off).
func (e *Estimator) Evaluate(name string, warnGrowthMiB, limitMiB float64, anchorT *float64, gate string) *EvalResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	sig := e.sig[name]
	Bv, ok := e.B[name]
	if len(sig) == 0 || !ok {
		return nil
	}
	B := fptr(Bv)
	warn := Bv + warnGrowthMiB*Mi
	hv, hvOk := e.hasVol[name]
	if !hvOk {
		hv = true
	}
	others := e.othersGrowthSeries(name, sig)
	est := estimatorSeries(sig, B, hv, limitMiB*Mi, others)
	ownOf := func(d *Row) *float64 {
		var vals []*float64
		if d.Eph != nil {
			vals = append(vals, d.Eph)
		}
		if _, comp := signals71(d); comp != nil {
			vals = append(vals, comp)
		}
		if d.Cache != nil {
			vals = append(vals, fptr(Bv+*d.Cache))
		}
		return maxPtr(vals...)
	}
	if gate == "sanity" || gate == "sanity2" || gate == "sanity3" {
		for i, d := range sig {
			if est[i] != nil {
				if own := ownOf(d); own != nil {
					est[i] = fptr(math.Min(*est[i], *own+15*Mi))
				}
			}
		}
	}
	volMargin := 20.0
	if gate == "sanity2" || gate == "sanity3" {
		volMargin = 0
	}
	trig := trigger71(sig, est, B, warn, hv, others, volMargin)
	own := ownOf(sig[len(sig)-1])
	var cachePeak *float64
	for _, d := range sig {
		if d.Cache != nil && (cachePeak == nil || *d.Cache > *cachePeak) {
			cachePeak = d.Cache
		}
	}
	var ownAnchor *float64
	if anchorT != nil {
		for _, d := range sig {
			if d.Wall <= *anchorT+2.0 {
				if o := ownOf(d); o != nil {
					ownAnchor = o
				}
			}
		}
	}
	oi := len(others) - 6
	if oi < 0 {
		oi = 0
	}
	othersRecent := 0.0
	if len(others) > 0 {
		othersRecent = others[len(others)-1] - others[oi]
	}
	var othersAnchor *float64
	if anchorT != nil && len(others) > 0 {
		v := others[0]
		for i, d := range sig {
			if d.Wall <= *anchorT+2.0 {
				v = others[i]
			}
		}
		othersAnchor = fptr(v)
	}
	_, compLast := signals71(sig[len(sig)-1])
	corr := maxPtr(sig[len(sig)-1].Eph, compLast)
	ownSustained := 0.0
	if own != nil && *own >= warn {
		j := len(sig) - 1
		for j > 0 {
			oPrev := ownOf(sig[j-1])
			if oPrev == nil || *oPrev < warn || sig[j].Wall-sig[j-1].Wall > 8.0 {
				break
			}
			j--
		}
		ownSustained = sig[len(sig)-1].Wall - sig[j].Wall
	}
	firstOwnOf := func(d *Row) *float64 {
		_, comp := signals71(d)
		return maxPtr(d.Eph, comp, d.Cache)
	}
	res := &EvalResult{
		Est: est[len(est)-1], Trig: trig[len(trig)-1], WarnK: warn, B: Bv,
		Corr: corr, OwnSustainedS: math.Round(ownSustained*100) / 100,
		FirstWall: sig[0].Wall, FirstOwn: firstOwnOf(sig[0]),
		Rows: len(sig), LastWall: sig[len(sig)-1].Wall, HasVol: hv,
		Eph: sig[len(sig)-1].Eph, Cache: sig[len(sig)-1].Cache,
		Own: own, OwnAnchor: ownAnchor, CachePeak: cachePeak,
		OthersRecent: othersRecent, OthersAnchor: othersAnchor,
	}
	if len(others) > 0 {
		res.OthersGrowth = others[len(others)-1]
	}
	return res
}

type lastExactT struct {
	T       float64
	Total   int64
	TChange float64
}

// sanityGate mirrors the p84 controller sanity gate branches
// (exact-anchor-own-delta / others-quiet-resid / last-exact-85pct /
// long-degraded-escape / no-exact-corrbig / no-exact-sustained-stuck
// / held-exact-anchor). Returns (ok, why, eff).
func sanityGate(ev *EvalResult, le *lastExactT, base int64, degradedAge float64, gate string, sustainedS float64) (bool, string, *float64) {
	if gate != "sanity" && gate != "sanity2" && gate != "sanity3" {
		return true, "off", nil
	}
	margin := 0.0
	if ev.HasVol || gate == "sanity3" {
		margin = 20 * Mi
	}
	var eff *float64
	if le != nil && ev.Own != nil {
		anchor := math.Max(fval(ev.OwnAnchor), float64(le.Total)-15*Mi)
		eff = fptr(float64(le.Total) + math.Max(0, *ev.Own-anchor) + 15*Mi)
	}
	othersSince := ev.OthersRecent
	if ev.OthersAnchor != nil {
		othersSince = ev.OthersGrowth - *ev.OthersAnchor
	}
	othersQuiet := othersSince < 5*Mi
	persistOk := ev.OwnSustainedS >= sustainedS || fval(ev.Corr) >= ev.WarnK+80*Mi
	s23 := gate == "sanity2" || gate == "sanity3"
	switch {
	case eff != nil && *eff >= ev.WarnK+margin && persistOk &&
		(degradedAge >= 12.0 || fval(ev.Own) >= ev.WarnK+40*Mi):
		return true, "exact-anchor-own-delta", eff
	case othersQuiet && persistOk && degradedAge >= 10.0 && (le != nil || !s23):
		return true, "others-quiet-resid", eff
	case le != nil && float64(le.Total) >= 0.85*float64(base):
		return true, "last-exact-85pct", eff
	case persistOk && degradedAge >= 45.0 && ev.Est != nil &&
		*ev.Est >= ev.WarnK+40*Mi && (le != nil || !s23):
		return true, "long-degraded-escape", eff
	case le == nil && ev.Own != nil && *ev.Own >= ev.WarnK+margin &&
		(!s23 ||
			(ev.Corr != nil && *ev.Corr >= ev.WarnK-15*Mi &&
				(fval(ev.Corr) >= ev.WarnK+50*Mi || ev.OwnSustainedS >= sustainedS)) ||
			// p84 operator precedence kept: (own>=warn+60 AND sustained)
			(*ev.Own >= ev.WarnK+60*Mi && ev.OwnSustainedS >= sustainedS)):
		if s23 {
			return true, "no-exact-corrbig", eff
		}
		return true, "no-exact-own", eff
	case gate == "sanity3" && le == nil && ev.Own != nil &&
		*ev.Own >= ev.WarnK+5*Mi && ev.OwnSustainedS >= sustainedS:
		return true, "no-exact-sustained-stuck", eff
	default:
		return false, "held-exact-anchor", eff
	}
}
