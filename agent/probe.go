package main

// Phase 54 universal tier selection. Least privilege first.
// Port of capability_probe.py (logic + 17 profiles in probe_test.go).
//
// T0 estimator: no privilege, zero install, always on as fallback.
// T1 quotas: admin node setup pre-existing, kubelet exact+fresh.
// T2 app-endpoint: app opt-in, bounded trust.
// T3 sidecar: webhook injection, per-Pod cost.
// T4 agent: DaemonSet last resort (this binary, A2-lite spec).
// Selection: least-privilege tier meeting the accuracy bar
// (T1>T2>T3>T4), else T0. Tier is per node; T2/T3 per-Pod overrides.
// Probe inputs come from SSAR + server dry-run DaemonSet create +
// quota cadence + agent heartbeat (controller side, not this binary);
// probe failure => all false => T0, protection never blocks.

type Caps struct {
	QuotaFresh       bool
	AppEndpoint      bool
	SidecarInjection bool
	DaemonSet        bool
	AgentPrivileges  bool
}

func SelectTier(c Caps) (tier, reason string) {
	switch {
	case c.QuotaFresh:
		return "T1-quotas", "kubelet number exact+fresh, no runtime privilege"
	case c.AppEndpoint:
		return "T2-app-endpoint", "app opt-in, bounded trust, low privilege"
	case c.SidecarInjection:
		return "T3-sidecar", "webhook injection allowed, per-Pod cost"
	case c.DaemonSet && c.AgentPrivileges:
		return "T4-agent", "last resort, best accuracy, least-priv variant"
	default:
		return "T0-estimator", "works everywhere, burst p95 minimax-bound"
	}
}
