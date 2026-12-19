package main

// Phase62: reference controller-side consumer for agent emit.
// Contract: when rootfs_exact=false, agent total is a lower bound
// (volumes+logs+known rootfs). Never warn on the partial total alone:
// warn only on the fused total = exact non-rootfs comps + T0 rootfs
// estimate. If no T0 estimate is available, do not warn; report
// degraded so the controller can surface it instead of guessing.
// Fused is never below the partial lower bound.

type emitSample struct {
	Total       int64            // agent total (lower bound if !RootfsExact)
	Comps       map[string]int64 // rootfs/volumes/logs/deleted_open
	RootfsExact bool
	// T0RootfsEst is the T0 estimator's absolute rootfs bytes for this
	// Pod (same baseline as comps). Negative means unavailable.
	T0RootfsEst int64
	WarnBytes   int64
}

type fusedResult struct {
	FusedBytes int64
	Warn       bool
	Source     string // exact | fused-t0 | degraded-no-t0
	Degraded   bool
}

func fuseEmit(s emitSample) fusedResult {
	if s.RootfsExact {
		return fusedResult{FusedBytes: s.Total, Warn: s.Total >= s.WarnBytes, Source: "exact"}
	}
	if s.T0RootfsEst < 0 {
		// Never warn on partial alone, even if partial >= warn:
		// without T0 we cannot tell a format break from real growth
		// attribution; surface degraded instead.
		return fusedResult{FusedBytes: s.Total, Warn: false, Source: "degraded-no-t0", Degraded: true}
	}
	knownRootfs := s.Comps["rootfs"]
	nonRootfs := s.Total - knownRootfs
	if nonRootfs < 0 {
		nonRootfs = 0
	}
	rootfs := s.T0RootfsEst
	if knownRootfs > rootfs {
		rootfs = knownRootfs // known bytes are a hard floor
	}
	fused := nonRootfs + rootfs
	if fused < s.Total {
		fused = s.Total // never below partial lower bound
	}
	return fusedResult{FusedBytes: fused, Warn: fused >= s.WarnBytes, Source: "fused-t0", Degraded: true}
}
