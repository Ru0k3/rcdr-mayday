package main

import "testing"

const mi = 1048576

func TestPhase62ConsumerFusion(t *testing.T) {
	// exact: warn on total
	r := fuseEmit(emitSample{Total: 80 * mi, Comps: map[string]int64{"rootfs": 40 * mi, "volumes": 40 * mi},
		RootfsExact: true, T0RootfsEst: -1, WarnBytes: 56 * mi})
	if !r.Warn || r.Source != "exact" || r.FusedBytes != 80*mi {
		t.Fatalf("exact: %+v", r)
	}
	// partial + T0 rootfs: vol40 exact + T0 rootfs40 = 80, warn (partial 40 alone would miss)
	r = fuseEmit(emitSample{Total: 40 * mi, Comps: map[string]int64{"volumes": 40 * mi},
		RootfsExact: false, T0RootfsEst: 40 * mi, WarnBytes: 56 * mi})
	if !r.Warn || r.Source != "fused-t0" || r.FusedBytes != 80*mi || !r.Degraded {
		t.Fatalf("fused: %+v", r)
	}
	// partial alone above warn, no T0: never warn, degraded
	r = fuseEmit(emitSample{Total: 90 * mi, Comps: map[string]int64{"volumes": 90 * mi},
		RootfsExact: false, T0RootfsEst: -1, WarnBytes: 56 * mi})
	if r.Warn || r.Source != "degraded-no-t0" || !r.Degraded {
		t.Fatalf("partial-alone must not warn: %+v", r)
	}
	// T0 below known rootfs floor: known wins, fused >= partial
	r = fuseEmit(emitSample{Total: 50 * mi, Comps: map[string]int64{"rootfs": 30 * mi, "volumes": 20 * mi},
		RootfsExact: false, T0RootfsEst: 10 * mi, WarnBytes: 56 * mi})
	if r.FusedBytes != 50*mi || r.Warn {
		t.Fatalf("floor: %+v", r)
	}
	// fused below warn: no warn
	r = fuseEmit(emitSample{Total: 20 * mi, Comps: map[string]int64{"volumes": 20 * mi},
		RootfsExact: false, T0RootfsEst: 20 * mi, WarnBytes: 56 * mi})
	if r.Warn || r.FusedBytes != 40*mi {
		t.Fatalf("below warn: %+v", r)
	}
}
