package main

// Phase87 leg A tests: threshold policy clamp/reject, shared
// warned annotation parse/suppress/patch (fake apiserver).

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pol87() thresholdPolicy {
	return thresholdPolicy{DefaultGrowthMiB: 45, MinGrowthMiB: 5,
		MinWarnAbsBytes: minWarnAbsBytes, MaxWarnAbsBytes: 80 * Mi}
}

func TestPolicyGrowthClampLowerReject(t *testing.T) {
	// huge raise attempt clamps to ceiling (=default, no max set)
	p := mkPod("huge", "u1", "Running", map[string]string{annWarnGrowthMiB: "100000"})
	cfg, track, err := targetFromPodPol(&p, pol87())
	if err != nil || !track || cfg.WarnGrowthMiB != 45 || cfg.Clamped == "" {
		t.Fatalf("huge must clamp to 45: %+v track=%v err=%v", cfg, track, err)
	}
	// lowering within bounds works, no clamp note
	p = mkPod("low", "u2", "Running", map[string]string{annWarnGrowthMiB: "20"})
	cfg, track, err = targetFromPodPol(&p, pol87())
	if err != nil || !track || cfg.WarnGrowthMiB != 20 || cfg.Clamped != "" {
		t.Fatalf("lower: %+v %v %v", cfg, track, err)
	}
	// operator max above default: raise allowed only to max
	pol := pol87()
	pol.MaxGrowthMiB = 60
	p = mkPod("raise", "u3", "Running", map[string]string{annWarnGrowthMiB: "100000"})
	cfg, _, _ = targetFromPodPol(&p, pol)
	if cfg.WarnGrowthMiB != 60 {
		t.Fatalf("max ceiling: %v want 60", cfg.WarnGrowthMiB)
	}
	p = mkPod("raise2", "u3", "Running", map[string]string{annWarnGrowthMiB: "55"})
	cfg, _, _ = targetFromPodPol(&p, pol)
	if cfg.WarnGrowthMiB != 55 || cfg.Clamped != "" {
		t.Fatalf("raise within operator max: %+v", cfg)
	}
	// below min / invalid rejected fail-closed
	for _, v := range []string{"4.9", "0", "-1", "abc", "NaN", "+Inf"} {
		p = mkPod("bad", "u4", "Running", map[string]string{annWarnGrowthMiB: v})
		if _, track, err := targetFromPodPol(&p, pol87()); track || err == nil {
			t.Fatalf("growth %q must reject track=%v err=%v", v, track, err)
		}
	}
	// no annotation = policy default
	p = mkPod("def", "u5", "Running", nil)
	cfg, _, _ = targetFromPodPol(&p, pol87())
	if cfg.WarnGrowthMiB != 45 {
		t.Fatalf("default %v", cfg.WarnGrowthMiB)
	}
}

func TestPolicyAbsClampAndNoBoundReject(t *testing.T) {
	// warn-abs huge clamps to operator max bytes
	p := mkPod("abs", "u1", "Running", map[string]string{
		annWarnAbsBytes: "107374182400"}) // 100GiB
	cfg, track, err := targetFromPodPol(&p, pol87())
	if err != nil || !track || cfg.WarnAbsBytes != 80*Mi || cfg.Clamped == "" {
		t.Fatalf("warn-abs clamp: %+v %v %v", cfg, track, err)
	}
	// baseline+growth above ceiling clamps
	p = mkPod("base", "u2", "Running", map[string]string{
		annBaselineBytes: "73400320", annWarnGrowthMiB: "20"}) // 70Mi+20Mi
	cfg, _, _ = targetFromPodPol(&p, pol87())
	if cfg.WarnAbsBytes != 80*Mi || cfg.Clamped == "" {
		t.Fatalf("baseline clamp: %+v", cfg)
	}
	// no operator abs bound: absolute annotation rejected
	pol := pol87()
	pol.MaxWarnAbsBytes = 0
	for _, ann := range []map[string]string{
		{annWarnAbsBytes: "52428800"}, {annBaselineBytes: "10485760"}} {
		p = mkPod("nb", "u3", "Running", ann)
		if _, track, err := targetFromPodPol(&p, pol); track || err == nil {
			t.Fatalf("no-bound %v must reject", ann)
		}
	}
	// growth-only still tracked with no abs bound
	p = mkPod("nb2", "u3", "Running", map[string]string{annWarnGrowthMiB: "20"})
	if _, track, err := targetFromPodPol(&p, pol); !track || err != nil {
		t.Fatalf("growth-only no abs bound: track=%v err=%v", track, err)
	}
	// pct bound: 50% of 256Mi limit = 128Mi ceiling; bytes bound smaller wins
	pol = pol87()
	pol.MaxWarnAbsBytes = 0
	pol.MaxWarnAbsPct = 50
	p = mkPod("pct", "u4", "Running", map[string]string{annWarnAbsBytes: "209715200"})
	p.Spec.Containers = append(p.Spec.Containers, struct {
		Resources struct {
			Limits map[string]string `json:"limits"`
		} `json:"resources"`
	}{})
	p.Spec.Containers[0].Resources.Limits = map[string]string{"ephemeral-storage": "256Mi"}
	cfg, track, err = targetFromPodPol(&p, pol)
	if err != nil || !track || cfg.WarnAbsBytes != 128*Mi || cfg.EphLimitBytes != 256*Mi {
		t.Fatalf("pct clamp: %+v %v %v", cfg, track, err)
	}
	// pct bound but pod has no eph limit: reject fail-closed
	p2 := mkPod("pct2", "u5", "Running", map[string]string{annWarnAbsBytes: "52428800"})
	if _, track, err := targetFromPodPol(&p2, pol); track || err == nil {
		t.Fatalf("pct no limit must reject track=%v err=%v", track, err)
	}
	// tiny warn-abs still rejected (floor)
	p = mkPod("tiny", "u6", "Running", map[string]string{annWarnAbsBytes: "1"})
	if _, track, err := targetFromPodPol(&p, pol87()); track || err == nil {
		t.Fatal("tiny warn-abs must reject")
	}
}

func TestPolicyValidateAndLoad(t *testing.T) {
	for name, pol := range map[string]thresholdPolicy{
		"min-below-floor":       {DefaultGrowthMiB: 45, MinGrowthMiB: 0.5, MinWarnAbsBytes: Mi},
		"default-below-min":     {DefaultGrowthMiB: 3, MinGrowthMiB: 5, MinWarnAbsBytes: Mi},
		"default-above-ceiling": {DefaultGrowthMiB: 90, MinGrowthMiB: 5, MaxGrowthMiB: 60, MinWarnAbsBytes: Mi},
		"max-below-min":         {DefaultGrowthMiB: 45, MinGrowthMiB: 5, MaxGrowthMiB: 4, MinWarnAbsBytes: Mi},
		"pct-over-100":          {DefaultGrowthMiB: 45, MinGrowthMiB: 5, MinWarnAbsBytes: Mi, MaxWarnAbsPct: 101},
		"absmax-below-min":      {DefaultGrowthMiB: 45, MinGrowthMiB: 5, MinWarnAbsBytes: Mi, MaxWarnAbsBytes: 10},
	} {
		if pol.validate() == nil {
			t.Fatalf("%s must be invalid", name)
		}
	}
	// config file + env override (env wins)
	f := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(f, []byte(`{"default_warn_growth_mib":45,"min_warn_growth_mib":5,"max_warn_abs_bytes":83886080}`), 0o644)
	t.Setenv("POLICY_FILE", f)
	t.Setenv("POLICY_MIN_WARN_GROWTH_MIB", "10")
	pol, err := loadPolicy()
	if err != nil || pol.DefaultGrowthMiB != 45 || pol.MinGrowthMiB != 10 || pol.MaxWarnAbsBytes != 80*Mi {
		t.Fatalf("load: %+v err=%v", pol, err)
	}
	t.Setenv("DEFAULT_WARN_GROWTH_MIB", "notanumber")
	if _, err := loadPolicy(); err == nil {
		t.Fatal("bad env must error")
	}
}

func TestSharedWarnedParseSuppress(t *testing.T) {
	v := formatWarnedAnn("uid-1", 45*Mi, float64(time.Now().Unix())) // final audit: ts must be sane (not pre-creation/future)
	if abs, ok := parseWarnedAnn(v, "uid-1"); !ok || abs != 45*Mi {
		t.Fatalf("parse own: %d %v", abs, ok)
	}
	// stale: recreated pod, new uid, copied annotation
	if _, ok := parseWarnedAnn(v, "uid-2"); ok {
		t.Fatal("stale uid must not parse as valid")
	}
	for _, bad := range []string{"", "yes", "v1:uid-1:0:1", "v1:uid-1:abc:1",
		"v2:uid-1:100:1", "v1::100:1", "v1:uid-1:100"} {
		if _, ok := parseWarnedAnn(bad, "uid-1"); ok {
			t.Fatalf("malformed %q accepted", bad)
		}
	}
	// suppress only warned-at >= current line
	if !sharedSuppress(45*Mi, 45*Mi) || !sharedSuppress(60*Mi, 45*Mi) {
		t.Fatal("warned at/above line must suppress")
	}
	if sharedSuppress(20*Mi, 45*Mi) || sharedSuppress(0, 45*Mi) || sharedSuppress(45*Mi, 0) {
		t.Fatal("warned below line / unknown must not suppress")
	}
	// via target parse: matching uid adopted, stale kept raw
	p := mkPod("w", "uid-1", "Running", map[string]string{annWarned: v})
	cfg, _, _ := targetFromPodPol(&p, pol87())
	if cfg.SharedWarnedAbs != 45*Mi || cfg.SharedWarnedRaw != "" {
		t.Fatalf("adopt parse: %+v", cfg)
	}
	p = mkPod("w", "uid-2", "Running", map[string]string{annWarned: v})
	cfg, _, _ = targetFromPodPol(&p, pol87())
	if cfg.SharedWarnedAbs != 0 || cfg.SharedWarnedRaw != v {
		t.Fatalf("stale parse: %+v", cfg)
	}
}

func TestPatchPodWarnedFake(t *testing.T) {
	var gotCT, gotPath string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT, gotPath = r.Header.Get("Content-Type"), r.URL.Path
		gotBody, _ = io.ReadAll(r.Body)
		if r.Method != "PATCH" {
			t.Errorf("method %s", r.Method)
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	k := &k8sClient{base: srv.URL, ns: "rcdr-lab", tokenFile: "/nonexistent",
		hc: srv.Client()}
	if err := k.patchPodWarned("", "writer-1", "uid-1", 45*Mi, 99); err != nil {
		t.Fatal(err)
	}
	if gotCT != "application/merge-patch+json" ||
		gotPath != "/api/v1/namespaces/rcdr-lab/pods/writer-1" {
		t.Fatalf("ct=%q path=%q", gotCT, gotPath)
	}
	var body struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if json.Unmarshal(gotBody, &body) != nil ||
		!strings.HasPrefix(body.Metadata.Annotations[annWarned], "v1:uid-1:") {
		t.Fatalf("body %s", gotBody)
	}
}

func TestParseQuantity(t *testing.T) {
	for s, want := range map[string]int64{
		"256Mi": 256 * Mi, "1Gi": 1024 * Mi, "512M": 512000000,
		"1048576": Mi, "": 0, "abc": 0, "-5Mi": 0, "1.5Gi": 1536 * Mi,
	} {
		if got := parseQuantityBytes(s); got != want {
			t.Fatalf("quantity %q = %d want %d", s, got, want)
		}
	}
}
