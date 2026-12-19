package main

import "testing"

// 17 profiles ported 1:1 from capability_probe.py PROFILES.
func TestTierProfiles(t *testing.T) {
	profiles := []struct {
		name string
		caps Caps
		want string
	}{
		{"eks-ec2", Caps{DaemonSet: true, AgentPrivileges: true, SidecarInjection: true}, "T3-sidecar"},
		{"eks-ec2-no-webhook", Caps{DaemonSet: true, AgentPrivileges: true}, "T4-agent"},
		{"eks-fargate", Caps{}, "T0-estimator"},
		{"eks-fargate-app", Caps{AppEndpoint: true}, "T2-app-endpoint"},
		{"gke-standard", Caps{DaemonSet: true, AgentPrivileges: true, SidecarInjection: true}, "T3-sidecar"},
		{"gke-autopilot", Caps{SidecarInjection: true}, "T3-sidecar"},
		{"gke-autopilot-no-inject", Caps{}, "T0-estimator"},
		{"aks", Caps{DaemonSet: true, AgentPrivileges: true, SidecarInjection: true}, "T3-sidecar"},
		{"aks-virtual-node", Caps{}, "T0-estimator"},
		{"openshift-restricted", Caps{SidecarInjection: true}, "T3-sidecar"},
		{"psa-restricted", Caps{SidecarInjection: true}, "T3-sidecar"},
		{"psa-baseline-agent", Caps{DaemonSet: true, AgentPrivileges: true}, "T4-agent"},
		{"quota-cluster", Caps{QuotaFresh: true, DaemonSet: true, AgentPrivileges: true}, "T1-quotas"},
		{"kind", Caps{DaemonSet: true, AgentPrivileges: true, SidecarInjection: true}, "T3-sidecar"},
		{"k3s", Caps{DaemonSet: true, AgentPrivileges: true}, "T4-agent"},
		{"mixed-eks-fargate-node", Caps{}, "T0-estimator"},
		{"mixed-eks-ec2-node", Caps{DaemonSet: true, AgentPrivileges: true}, "T4-agent"},
	}
	if len(profiles) != 17 {
		t.Fatalf("want 17 profiles, got %d", len(profiles))
	}
	for _, p := range profiles {
		got, why := SelectTier(p.caps)
		if got != p.want || why == "" {
			t.Errorf("%s: got %s (%q), want %s", p.name, got, why, p.want)
		}
	}
	// daemonset without agent privileges must NOT select T4
	if got, _ := SelectTier(Caps{DaemonSet: true}); got != "T0-estimator" {
		t.Errorf("daemonset-only: got %s, want T0-estimator", got)
	}
}
