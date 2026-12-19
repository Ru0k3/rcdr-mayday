package main

import "testing"

// Phase91: apiserver base must not depend on cluster DNS.
func TestDefaultK8SBase91(t *testing.T) {
	t.Setenv("K8S_API_BASE", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	if got := defaultK8SBase(); got != "https://kubernetes.default.svc" {
		t.Fatalf("no env: %q", got)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	if got := defaultK8SBase(); got != "https://10.96.0.1:443" {
		t.Fatalf("host only: %q", got)
	}
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
	if got := defaultK8SBase(); got != "https://10.96.0.1:6443" {
		t.Fatalf("host+port: %q", got)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
	if got := defaultK8SBase(); got != "https://[fd00::1]:6443" {
		t.Fatalf("ipv6: %q", got)
	}
	t.Setenv("K8S_API_BASE", "https://example.invalid:8443")
	if got := defaultK8SBase(); got != "https://example.invalid:8443" {
		t.Fatalf("explicit wins: %q", got)
	}
}
