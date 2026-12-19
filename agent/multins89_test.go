package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Phase89: ALLOW_NS comma list, one agent many namespaces.
func TestNsUIDsMultiNS89(t *testing.T) {
	root := t.TempDir()
	old := logsDir
	logsDir = root
	defer func() { logsDir = old }()
	u1 := "11111111-1111-1111-1111-111111111111"
	u2 := "22222222-2222-2222-2222-222222222222"
	u3 := "33333333-3333-3333-3333-333333333333"
	for _, d := range []string{
		"rcdr-lab_w1_" + u1, "rcdr-lab2_w2_" + u2, "other_w3_" + u3,
		"rcdr-lab_baduid", "noUnderscore",
	} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		env  string
		want map[string]bool // nil = unscoped
	}{
		{"", nil},
		{"rcdr-lab", map[string]bool{u1: true}},
		{"rcdr-lab,rcdr-lab2", map[string]bool{u1: true, u2: true}},
		{" rcdr-lab2 , rcdr-lab ", map[string]bool{u1: true, u2: true}},
		{"rcdr-lab,,", map[string]bool{u1: true}},
		{",,", map[string]bool{}}, // set but empty: fail closed
		{"nope", map[string]bool{}},
	}
	for _, c := range cases {
		t.Setenv("ALLOW_NS", c.env)
		got := nsUIDs()
		if c.want == nil {
			if got != nil {
				t.Fatalf("env %q: want nil unscoped, got %v", c.env, got)
			}
			continue
		}
		if len(got) != len(c.want) {
			t.Fatalf("env %q: got %v want %v", c.env, got, c.want)
		}
		for u := range c.want {
			if !got[u] {
				t.Fatalf("env %q: missing %s in %v", c.env, u, got)
			}
		}
	}
}
