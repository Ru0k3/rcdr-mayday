package main

// Leader election via coordination.k8s.io/v1 Lease. Port of
// p84.py Leader: acquire on 404-create / expired / empty holder,
// renew preserving acquireTime, takeover bumps leaseTransitions,
// standby while another holder is fresh, fencing window
// duration-renew-1s (step down BEFORE expiry so a paused leader
// cannot split-brain), 409 = normal contention (not degraded),
// degraded after >=2 consecutive errors, api-degraded/recovered
// state events never throttled, leader-error logs rate-limited
// 1/10s with suppressed count. No voluntary lease release on
// shutdown (matches p84: takeover is by expiry); stepdown here is
// the fencing stepdown when renew fails past the window.

import (
	"os"
	"sync"
	"time"
)

type leaseAPI interface {
	leaseGet(name string) (*leaseObj, error)
	leaseWrite(name string, body *leaseObj, create bool) error
}

type Leader struct {
	api       leaseAPI
	ns        string
	identity  string
	lease     string
	duration  int     // seconds
	renewS    float64 // seconds
	nowFn     func() float64
	emitFn    func(map[string]any)
	mu        sync.Mutex
	isLeader    bool
	lastOk      float64
	holder      string
	holderRenew float64 // renewTime of last lease seen (standby shadow)
	steps     int
	stepErrs  int
	transSeen int

	consecutiveErrors int
	firstErrorT       float64
	degraded          bool
	degradedSince     float64
	errLastEmit       float64
	errSuppressed     int
	errSuppressedTot  int
	errEmitted        int
}

// leaderIdentityFor (phase86 final audit, leg B split-brain):
// two replicas with the same hardcoded POD_NAME both thought
// they held the lease. If POD_NAME != hostname, suffix the
// hostname so replicas get distinct identities and election
// works. fieldRef POD_NAME == hostname (default k8s) keeps the
// plain pod name. Tradeoff: a deliberate hostname override also
// gets the suffix; identity is still unique and stable per pod.
func leaderIdentityFor(podName, hostname string) string {
	if podName == "" {
		return hostname
	}
	if hostname == "" || hostname == podName {
		return podName
	}
	return podName + "@" + hostname
}

func newLeader(api leaseAPI, ns string) *Leader {
	hostname, _ := os.Hostname()
	identity := leaderIdentityFor(os.Getenv("POD_NAME"), hostname)
	lease := os.Getenv("LEASE_NAME")
	if lease == "" {
		lease = "p81-ctrl-lease"
	}
	return &Leader{
		api: api, ns: ns, identity: identity, lease: lease,
		duration: int(envf("LEASE_DURATION_S", 5)),
		renewS:   envf("LEASE_RENEW_S", 1),
		nowFn:    func() float64 { return float64(time.Now().UnixNano()) / 1e9 },
		emitFn:   emit,
	}
}

func leaseTS(t float64) string {
	return time.Unix(0, int64(t*1e9)).UTC().Format("2006-01-02T15:04:05.000000Z")
}

func parseLeaseTS(s string) (float64, bool) {
	for _, layout := range []string{"2006-01-02T15:04:05.000000Z", time.RFC3339Nano, "2006-01-02T15:04:05Z"} {
		if tm, err := time.Parse(layout, s); err == nil {
			return float64(tm.UnixNano()) / 1e9, true
		}
	}
	return 0, false
}

// body builds the Lease PUT. Phase91: preserve existing labels and
// annotations (cur, nil on create) -- the chart-owned Lease carries
// Helm ownership annotations (meta.helm.sh/*); stripping them made
// helm uninstall skip the Lease as "not owned by this release"
// (found live run6, lease leftover=1).
func (l *Leader) body(holder string, acquire, renew float64, trans int, rv string, cur *leaseObj) *leaseObj {
	o := &leaseObj{APIVersion: "coordination.k8s.io/v1", Kind: "Lease"}
	o.Metadata.Name = l.lease
	o.Metadata.Namespace = l.ns
	o.Metadata.ResourceVersion = rv
	o.Metadata.Labels = map[string]string{"app": "rcdr-ctrl"}
	if cur != nil {
		for k, v := range cur.Metadata.Labels {
			o.Metadata.Labels[k] = v
		}
		if _, ok := o.Metadata.Labels["app"]; !ok {
			o.Metadata.Labels["app"] = "rcdr-ctrl"
		}
		if len(cur.Metadata.Annotations) > 0 {
			o.Metadata.Annotations = map[string]string{}
			for k, v := range cur.Metadata.Annotations {
				o.Metadata.Annotations[k] = v
			}
		}
	}
	o.Spec.HolderIdentity = holder
	o.Spec.LeaseDurationSeconds = l.duration
	o.Spec.AcquireTime = leaseTS(acquire)
	o.Spec.RenewTime = leaseTS(renew)
	o.Spec.LeaseTransitions = trans
	return o
}

// Step is one acquire/renew/standby attempt (p84 Leader.step).
func (l *Leader) Step() error {
	l.mu.Lock()
	l.steps++
	l.mu.Unlock()
	now := l.nowFn()
	cur, err := l.api.leaseGet(l.lease)
	if err != nil {
		if he, ok := err.(*httpError); ok && he.Code == 404 {
			if werr := l.api.leaseWrite(l.lease, l.body(l.identity, now, now, 0, "", nil), true); werr != nil {
				return werr
			}
			l.set(true, now, l.identity, 0, "created", now)
			return nil
		}
		return err
	}
	holder := cur.Spec.HolderIdentity
	renew, renewOk := parseLeaseTS(cur.Spec.RenewTime)
	trans := cur.Spec.LeaseTransitions
	expired := !renewOk || now-renew > float64(l.duration)
	if holder == l.identity || expired || holder == "" {
		newTrans := trans
		if holder != "" && holder != l.identity {
			newTrans++
		}
		acquire := now
		if holder == l.identity {
			if at, ok := parseLeaseTS(cur.Spec.AcquireTime); ok {
				acquire = at
			}
		}
		body := l.body(l.identity, acquire, now, newTrans, cur.Metadata.ResourceVersion, cur)
		if err := l.api.leaseWrite(l.lease, body, false); err != nil {
			return err
		}
		why := "takeover-expired"
		if holder == l.identity {
			why = "renew"
		}
		l.set(true, now, l.identity, newTrans, why, now)
		return nil
	}
	l.set(false, now, holder, trans, "standby", renew)
	return nil
}

func (l *Leader) set(leader bool, now float64, holder string, trans int, why string, holderRenew float64) {
	l.mu.Lock()
	if leader {
		l.lastOk = now
	}
	changed := leader != l.isLeader || holder != l.holder
	l.isLeader = leader
	l.holder = holder
	l.holderRenew = holderRenew
	l.transSeen = trans
	l.mu.Unlock()
	if changed {
		l.emitFn(map[string]any{"event": "leader-state", "identity": l.identity,
			"is_leader": leader, "holder": holder, "transitions": trans, "why": why})
	}
}

// Active is the fencing check: leader AND last successful renew
// inside duration-renew-1s window.
func (l *Leader) Active() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	window := float64(l.duration) - l.renewS - 1.0
	if window < 0.5 {
		window = 0.5
	}
	return l.isLeader && l.nowFn()-l.lastOk <= window
}

// StandbyHolderFresh: another holder whose lease renew is
// recent (age <= renewS+1.5s), i.e. the leader is provably
// alive and renewing. Used by the standby shadow-warned fix:
// only then may standby assume the leader already warned.
// A dead leader's renew ages past this quickly, long before
// lease expiry/takeover, so gap crossings are never shadowed.
func (l *Leader) StandbyHolderFresh() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isLeader || l.holder == "" || l.holder == l.identity {
		return false
	}
	age := l.nowFn() - l.holderRenew
	return age >= -1.0 && age <= l.renewS+1.5
}

func (l *Leader) snapshot() (isLeader bool, holder string, steps, stepErrs int, degraded bool, lastOk float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.isLeader, l.holder, l.steps, l.stepErrs, l.degraded, l.lastOk
}

// handleError mirrors p84 Leader.run error path. Returns true if
// the error was 409 contention (caller just retries next step).
func (l *Leader) handleError(err error) bool {
	now := l.nowFn()
	l.mu.Lock()
	l.stepErrs++
	if he, ok := err.(*httpError); ok && he.Code == 409 {
		l.mu.Unlock()
		return true
	}
	l.consecutiveErrors++
	if l.firstErrorT == 0 {
		l.firstErrorT = now
	}
	var events []map[string]any
	if !l.degraded && l.consecutiveErrors >= 2 {
		l.degraded = true
		l.degradedSince = l.firstErrorT
		events = append(events, map[string]any{"event": "api-degraded",
			"identity": l.identity, "consecutive_errors": l.consecutiveErrors,
			"err": trunc(err.Error(), 120), "was_leader": l.isLeader,
			"lease_age_s": round2(now - l.lastOk),
			"note":        "fencing kept: no warn while apiserver unreachable"})
	}
	if now-l.errLastEmit >= 10 {
		events = append(events, map[string]any{"event": "leader-error",
			"identity": l.identity, "err": trunc(err.Error(), 120),
			"consecutive_errors":    l.consecutiveErrors,
			"suppressed_since_last": l.errSuppressed, "degraded": l.degraded})
		l.errLastEmit = now
		l.errEmitted++
		l.errSuppressed = 0
	} else {
		l.errSuppressed++
		l.errSuppressedTot++
	}
	l.mu.Unlock()
	for _, e := range events {
		l.emitFn(e)
	}
	if !l.Active() {
		l.mu.Lock()
		was := l.isLeader
		age := now - l.lastOk
		l.isLeader = false
		l.mu.Unlock()
		if was {
			l.emitFn(map[string]any{"event": "leader-stepdown",
				"identity": l.identity, "why": "renew-failed-past-fencing-window",
				"lease_age_s": round2(age)})
		}
	}
	return false
}

func (l *Leader) handleSuccess() {
	now := l.nowFn()
	l.mu.Lock()
	if l.consecutiveErrors == 0 {
		l.mu.Unlock()
		return
	}
	var ev map[string]any
	if l.degraded {
		ev = map[string]any{"event": "api-recovered", "identity": l.identity,
			"degraded_duration_s":   round2(now - l.degradedSince),
			"errors_in_episode":     l.consecutiveErrors,
			"suppressed_error_logs": l.errSuppressed,
			"is_leader":             l.isLeader, "holder": l.holder}
	}
	l.consecutiveErrors = 0
	l.firstErrorT = 0
	l.degraded = false
	l.degradedSince = 0
	l.errSuppressed = 0
	l.mu.Unlock()
	if ev != nil {
		l.emitFn(ev)
	}
}

// Run loops Step every renewS until stop closes.
func (l *Leader) Run(stop <-chan struct{}) {
	for {
		if err := l.Step(); err != nil {
			l.handleError(err)
		} else {
			l.handleSuccess()
		}
		select {
		case <-stop:
			return
		case <-time.After(time.Duration(l.renewS * float64(time.Second))):
		}
	}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
