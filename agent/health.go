package main

// Phase60: containerd/CRI-O format health + T4-full -> T4-partial
// fallback. Principle: a changed/broken on-disk format must look like
// "rootfs unknown, use estimator", never like "rootfs = 0, exact".
// Volumes/logs stay exact in partial. Controller contract: when
// rootfs_exact=false, total is a lower bound (volumes+logs+known
// rootfs); add T0 estimator rootfs, do not treat rootfs comp as exact.
// Daemon version is not readable without the runtime socket (root-
// equivalent privilege, rejected); schema/format detection below is
// the version signal: metadata/snapshotter plugin dir names + bolt
// bucket schema + CRI JSON match rate + attribution miss rate.

import (
	"os"
	"sort"
	"strings"
	"time"
)

// Parse states (explicit, emitted in heartbeat).
const (
	stateOK      = "ok"             // parsed, entries found
	stateEmpty   = "empty"          // parsed/readable, zero entries
	stateMissing = "missing"        // file/dir absent
	stateCorrupt = "corrupt"        // unreadable / bolt checksum / torn
	stateSchema  = "schema-unknown" // parsed but schema not recognised
	stateStale   = "stale"          // serving last-good cache (<=60s)
)

const staleCapS = 60.0

type healthSample struct {
	MetaState, SnapState, CrioState string
	Format                          string
	UnsupportedSnapshotter          string // e.g. "erofs", "" if overlayfs/none
	Discovered, Attributed          int
	CacheAgeS                       float64
}

type attribHealth struct {
	Tier        string // T4-full | T4-partial
	State       string // ok | bad reason
	Format      string
	RootfsExact bool
	MissRate    float64
	Reason      string
}

type healthTracker struct {
	tier       string
	badStreak  int
	goodStreak int
	last       attribHealth
}

func newHealthTracker() *healthTracker {
	return &healthTracker{tier: "T4-full",
		last: attribHealth{Tier: "T4-full", State: "unknown", RootfsExact: false}}
}

// assess: bad + reason. Empty attribution with zero Pods is normal
// (fresh node); empty with Pods discovered is a format break signal.
func assess(s healthSample) (bool, string) {
	if s.CacheAgeS > staleCapS {
		return true, "attribution cache stale"
	}
	if s.CrioState == stateOK || s.CrioState == stateStale {
		// CRI-O mode: containerd files legitimately absent.
	} else if s.UnsupportedSnapshotter != "" {
		return true, "snapshotter unsupported: " + s.UnsupportedSnapshotter
	} else {
		for _, src := range []struct{ name, state string }{
			{"meta.db", s.MetaState}, {"snapshotter metadata.db", s.SnapState}} {
			switch src.state {
			case stateOK, stateStale:
			case stateEmpty:
				if s.Discovered > 0 {
					return true, src.name + " empty with pods discovered (schema change?)"
				}
			default:
				return true, src.name + " " + src.state
			}
		}
	}
	if s.Discovered >= 3 {
		miss := 1 - float64(s.Attributed)/float64(s.Discovered)
		if miss > 0.20 {
			return true, "attribution miss rate high"
		}
	}
	return false, ""
}

// Observe one discover tick (2s). Downgrade after 3 bad ticks (churn
// grace), upgrade after 5 good ticks (hysteresis, no flapping).
// RootfsExact is false on the first bad tick, before tier flips:
// the exact flag, not the tier label, is the safety authority.
// Returns (health, transitioned).
func (h *healthTracker) Observe(s healthSample) (attribHealth, bool) {
	bad, reason := assess(s)
	transitioned := false
	if bad {
		h.badStreak++
		h.goodStreak = 0
		if h.tier == "T4-full" && h.badStreak >= 3 {
			h.tier = "T4-partial"
			transitioned = true
		}
	} else {
		h.goodStreak++
		h.badStreak = 0
		if h.tier == "T4-partial" && h.goodStreak >= 5 {
			h.tier = "T4-full"
			transitioned = true
		}
	}
	miss := 0.0
	if s.Discovered > 0 {
		miss = 1 - float64(s.Attributed)/float64(s.Discovered)
	}
	state := "ok"
	if bad {
		state = "bad"
	}
	h.last = attribHealth{Tier: h.tier, State: state, Format: s.Format,
		RootfsExact: !bad && h.tier == "T4-full", MissRate: miss, Reason: reason}
	return h.last, transitioned
}

var tracker = newHealthTracker()

func healthFields() map[string]any {
	h := tracker.last
	return map[string]any{"tier": h.Tier, "rootfs_exact": h.RootfsExact,
		"total_is_lower_bound": !h.RootfsExact, "format": h.Format,
		"health_state": h.State, "health_reason": h.Reason,
		"miss_rate": h.MissRate, "meta_state": metaState,
		"snap_state": snapState, "crio_state": crioState}
}

func mergeHealth(kw map[string]any) map[string]any {
	for k, v := range healthFields() {
		kw[k] = v
	}
	return kw
}

// detectFormat: schema/version signal from plugin dir names.
// e.g. "containerd-meta-v1+overlayfs-v1", "crio-overlay-containers-json",
// "containerd-meta-v1+snapshotter-erofs", "unknown".
func detectFormat() (format, unsupported string) {
	var metaVer string
	var snapshotters []string
	if ents, err := os.ReadDir(containerdDir); err == nil {
		for _, e := range ents {
			name := e.Name()
			if strings.HasPrefix(name, "io.containerd.metadata.") {
				metaVer = strings.TrimPrefix(name, "io.containerd.metadata.")
			}
			if strings.HasPrefix(name, "io.containerd.snapshotter.") {
				snapshotters = append(snapshotters,
					strings.TrimPrefix(name, "io.containerd.snapshotter."))
			}
		}
	}
	sort.Strings(snapshotters)
	if crioPresent(storageDir) {
		return "crio-overlay-containers-json", ""
	}
	if metaVer == "" && len(snapshotters) == 0 {
		return "unknown", ""
	}
	parts := []string{"containerd-meta-" + metaVer}
	for _, s := range snapshotters {
		parts = append(parts, "snapshotter-"+s)
		if s != "v1.overlayfs" && unsupported == "" {
			// Only unsupported if overlayfs absent (checked below).
			unsupported = strings.TrimPrefix(s, "v1.")
		}
	}
	for _, s := range snapshotters {
		if s == "v1.overlayfs" {
			unsupported = ""
		}
	}
	return strings.Join(parts, "+"), unsupported
}

func cacheAgeS(at time.Time) float64 {
	if at.IsZero() {
		return 0
	}
	return time.Since(at).Seconds()
}

// staleOK: last-good cache may be served for <=60s (torn read grace),
// never forever (Phase57 audit finding).
func staleOK(at time.Time) bool {
	return !at.IsZero() && time.Since(at).Seconds() <= staleCapS
}
