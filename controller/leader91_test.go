package main

import "testing"

// Phase91: Lease PUT must preserve Helm ownership annotations/labels
// or helm uninstall skips the chart-owned Lease.
func TestLeaderBodyPreservesOwnership91(t *testing.T) {
	l := &Leader{ns: "rcdr-system", lease: "rcdr-lease", duration: 5}
	cur := &leaseObj{}
	cur.Metadata.Labels = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
	cur.Metadata.Annotations = map[string]string{
		"meta.helm.sh/release-name":      "rcdr",
		"meta.helm.sh/release-namespace": "rcdr-system",
	}
	o := l.body("pod-a", 100, 100, 0, "7", cur)
	if o.Metadata.Annotations["meta.helm.sh/release-name"] != "rcdr" {
		t.Fatalf("annotations stripped: %v", o.Metadata.Annotations)
	}
	if o.Metadata.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		o.Metadata.Labels["app"] != "rcdr-ctrl" {
		t.Fatalf("labels wrong: %v", o.Metadata.Labels)
	}
	// mutating the body must not mutate cur
	o.Metadata.Annotations["meta.helm.sh/release-name"] = "x"
	if cur.Metadata.Annotations["meta.helm.sh/release-name"] != "rcdr" {
		t.Fatal("body aliases cur annotations")
	}
	// create path (cur nil) still works
	o = l.body("pod-a", 100, 100, 0, "", nil)
	if o.Metadata.Labels["app"] != "rcdr-ctrl" || o.Spec.HolderIdentity != "pod-a" {
		t.Fatalf("create body wrong: %+v", o)
	}
}
