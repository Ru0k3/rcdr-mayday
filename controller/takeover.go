package main

// Phase86 final: takeover duplicate fix (leg B bug).
// Standby never marked warned[uid], so a new leader re-warned
// every already-warned pod still over the line.
// Fix, smallest safe shape: standby SHADOW-marks warned (no WARN
// emitted) only after it has seen the pod over the line for a
// full grace period WHILE another holder's lease renew stayed
// fresh the whole time. A live leader polls every POLL_S (0.5s)
// and warns within ~1 cycle, so grace (default 3s) of fresh-
// holder over-line time means the leader almost surely warned.
// Safety (missed WARN is worse than duplicate):
//   - Crossing during the takeover gap: holder renew goes stale,
//     shadow timer resets, new leader warns. Missed 0.
//   - Leader killed before it could warn (crossing younger than
//     grace, or renew stale): not shadow-marked, takeover warns.
//   - Bounded residual duplicate window: leader warned, then died
//     inside the grace window before standby shadow-marked.
//     Takeover re-warns once. Only shared warned state (Pod
//     annotation persist, not built) closes that window fully.
// Shadow state is persisted to the standby's own state file, so
// its own restart does not resurrect the duplicate either.

type shadowTracker struct {
	grace float64 // seconds of fresh-holder over-line time needed
	since map[string]float64
}

func newShadowTracker(grace float64) *shadowTracker {
	if grace <= 0 {
		grace = 3
	}
	return &shadowTracker{grace: grace, since: map[string]float64{}}
}

// observe is called each cycle a pod is over the line (exact) or
// would warn (estimator gate passed) while this controller cannot
// warn. holderFresh must mean: another holder, lease renew age
// small (leader provably alive recently). Returns true once, when
// the caller should shadow-mark warned[uid] without emitting WARN.
func (s *shadowTracker) observe(uid string, holderFresh bool, now float64) bool {
	if !holderFresh {
		delete(s.since, uid)
		return false
	}
	start, ok := s.since[uid]
	if !ok {
		s.since[uid] = now
		return false
	}
	if now-start >= s.grace {
		delete(s.since, uid)
		return true
	}
	return false
}

// forget resets the timer (pod back under line, target removed,
// or this controller can warn itself so the real WARN path owns it).
func (s *shadowTracker) forget(uid string) { delete(s.since, uid) }
