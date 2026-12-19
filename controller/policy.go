package main

// Phase87 leg A task1: operator threshold policy.
// Operator config (env, or POLICY_FILE JSON, env wins) is truth.
// Pod annotations are bounded opt-in only:
//   - warn-growth-mib may LOWER the threshold (warn earlier)
//     down to POLICY_MIN_WARN_GROWTH_MIB. It may never raise it
//     above the ceiling: POLICY_MAX_WARN_GROWTH_MIB if set, else
//     the policy default (DEFAULT_WARN_GROWTH_MIB). Above the
//     ceiling = CLAMPED to the ceiling, pod still tracked, event
//     target-clamped. Clamp chosen over reject: reject would
//     leave a huge-threshold pod untracked (missed WARN, worse);
//     clamp warns at the operator ceiling.
//   - warn-abs-bytes / baseline-bytes set an absolute level, so
//     they are only trusted under an operator absolute bound:
//     POLICY_MAX_WARN_ABS_BYTES and/or POLICY_MAX_WARN_ABS_PCT
//     (percent of the pod ephemeral-storage limit; both set =
//     smaller wins). Above bound = clamped. NO bound set =
//     annotation rejected fail-closed (target not tracked,
//     target-rejected event tells operator to set a bound).
//     Breaking vs phase86, deliberate: an unbounded absolute
//     annotation is a self-service missed-WARN hole.
//   - Below the floors (min growth / POLICY_MIN_WARN_ABS_BYTES)
//     or unparseable/NaN/Inf = rejected fail-closed (phase86
//     floors kept: tiny threshold = instant false WARN).
// Residual, labelled: lowering is bounded only by the floors.
// A pod author can warn early on itself; a namespace pod-patcher
// can lower another pod (false WARN). Admission/RBAC product
// choice, same as phase86 audit #4. Raising past ceiling and
// removing the target label: label removal still untracks the
// pod (dynamic discovery); policy cannot fix that.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

type thresholdPolicy struct {
	DefaultGrowthMiB float64 `json:"default_warn_growth_mib"`
	MinGrowthMiB     float64 `json:"min_warn_growth_mib"`
	MaxGrowthMiB     float64 `json:"max_warn_growth_mib"` // 0 = ceiling is default
	MinWarnAbsBytes  int64   `json:"min_warn_abs_bytes"`
	MaxWarnAbsBytes  int64   `json:"max_warn_abs_bytes"` // 0 = unset
	MaxWarnAbsPct    float64 `json:"max_warn_abs_pct"`   // % of eph limit, 0 = unset
}

func (p thresholdPolicy) ceilingGrowthMiB() float64 {
	if p.MaxGrowthMiB > 0 {
		return p.MaxGrowthMiB
	}
	return p.DefaultGrowthMiB
}

func (p thresholdPolicy) validate() error {
	for name, v := range map[string]float64{
		"default_warn_growth_mib": p.DefaultGrowthMiB,
		"min_warn_growth_mib":     p.MinGrowthMiB,
		"max_warn_growth_mib":     p.MaxGrowthMiB,
		"max_warn_abs_pct":        p.MaxWarnAbsPct,
	} {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("policy %s=%v invalid", name, v)
		}
	}
	if p.MinGrowthMiB < minWarnGrowthMiB {
		return fmt.Errorf("policy min_warn_growth_mib %v below hard floor %v", p.MinGrowthMiB, minWarnGrowthMiB)
	}
	if p.DefaultGrowthMiB < p.MinGrowthMiB {
		return fmt.Errorf("policy default %v below min %v", p.DefaultGrowthMiB, p.MinGrowthMiB)
	}
	if p.MaxGrowthMiB > 0 && p.MaxGrowthMiB < p.MinGrowthMiB {
		return fmt.Errorf("policy max %v below min %v", p.MaxGrowthMiB, p.MinGrowthMiB)
	}
	if p.DefaultGrowthMiB > p.ceilingGrowthMiB() {
		return fmt.Errorf("policy default %v above ceiling %v", p.DefaultGrowthMiB, p.ceilingGrowthMiB())
	}
	if p.MinWarnAbsBytes < minWarnAbsBytes {
		return fmt.Errorf("policy min_warn_abs_bytes %d below hard floor %d", p.MinWarnAbsBytes, minWarnAbsBytes)
	}
	if p.MaxWarnAbsBytes < 0 || (p.MaxWarnAbsBytes > 0 && p.MaxWarnAbsBytes < p.MinWarnAbsBytes) {
		return fmt.Errorf("policy max_warn_abs_bytes %d below min %d", p.MaxWarnAbsBytes, p.MinWarnAbsBytes)
	}
	if p.DefaultGrowthMiB > maxWarnGrowthMiB || p.MinGrowthMiB > maxWarnGrowthMiB ||
		p.MaxGrowthMiB > maxWarnGrowthMiB {
		return fmt.Errorf("policy growth MiB above hard max %v (typo? default=%v min=%v max=%v)",
			float64(maxWarnGrowthMiB), p.DefaultGrowthMiB, p.MinGrowthMiB, p.MaxGrowthMiB)
	}
	if p.MinWarnAbsBytes > maxWarnAbsBytes {
		return fmt.Errorf("policy min_warn_abs_bytes %d above hard max %d", p.MinWarnAbsBytes, maxWarnAbsBytes)
	}
	if p.MaxWarnAbsPct > 100 {
		return fmt.Errorf("policy max_warn_abs_pct %v > 100", p.MaxWarnAbsPct)
	}
	return nil
}

// loadPolicy: defaults <- POLICY_FILE JSON <- env (env wins).
func loadPolicy() (thresholdPolicy, error) {
	p := thresholdPolicy{
		DefaultGrowthMiB: 100, MinGrowthMiB: minWarnGrowthMiB,
		MinWarnAbsBytes: minWarnAbsBytes,
	}
	if f := os.Getenv("POLICY_FILE"); f != "" {
		raw, err := os.ReadFile(f)
		if err != nil {
			return p, fmt.Errorf("POLICY_FILE: %w", err)
		}
		// Strict: a typo'd key (max_warn_abs_byte) must fail startup,
		// not silently fall back to defaults (late/missed WARN).
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return p, fmt.Errorf("POLICY_FILE parse: %w", err)
		}
		if dec.More() {
			return p, fmt.Errorf("POLICY_FILE parse: trailing data after JSON object")
		}
	}
	envF := func(k string, dst *float64) error {
		if v := os.Getenv(k); v != "" {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return fmt.Errorf("%s=%q: %w", k, v, err)
			}
			*dst = f
		}
		return nil
	}
	envI := func(k string, dst *int64) error {
		if v := os.Getenv(k); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return fmt.Errorf("%s=%q: %w", k, v, err)
			}
			*dst = n
		}
		return nil
	}
	for _, e := range []error{
		envF("DEFAULT_WARN_GROWTH_MIB", &p.DefaultGrowthMiB),
		envF("POLICY_MIN_WARN_GROWTH_MIB", &p.MinGrowthMiB),
		envF("POLICY_MAX_WARN_GROWTH_MIB", &p.MaxGrowthMiB),
		envI("POLICY_MIN_WARN_ABS_BYTES", &p.MinWarnAbsBytes),
		envI("POLICY_MAX_WARN_ABS_BYTES", &p.MaxWarnAbsBytes),
		envF("POLICY_MAX_WARN_ABS_PCT", &p.MaxWarnAbsPct),
	} {
		if e != nil {
			return p, e
		}
	}
	return p, p.validate()
}

// absCeiling: operator absolute bound for this pod.
// bound=false: no bound configured. err: bound configured but
// not evaluable for this pod (pct set, no eph limit).
func (p thresholdPolicy) absCeiling(ephLimitBytes int64) (ceil int64, bound bool, err error) {
	if p.MaxWarnAbsBytes > 0 {
		ceil, bound = p.MaxWarnAbsBytes, true
	}
	if p.MaxWarnAbsPct > 0 {
		if ephLimitBytes <= 0 {
			return 0, false, fmt.Errorf("POLICY_MAX_WARN_ABS_PCT set but pod has no ephemeral-storage limit")
		}
		pctCeil := int64(p.MaxWarnAbsPct / 100 * float64(ephLimitBytes))
		if !bound || pctCeil < ceil {
			ceil = pctCeil
		}
		bound = true
	}
	if bound && ceil < p.MinWarnAbsBytes {
		return 0, false, fmt.Errorf("operator warn-abs ceiling %d below min %d", ceil, p.MinWarnAbsBytes)
	}
	return ceil, bound, nil
}

// parseQuantityBytes: k8s quantity subset for ephemeral-storage
// limits: plain bytes, Ki/Mi/Gi/Ti, K/M/G/T, m (milli, rounds up
// is wrong for a ceiling: floor). Unknown suffix = 0.
func parseQuantityBytes(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	mult := map[string]float64{
		"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40,
		"K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "m": 0.001,
	}
	for suf, m := range mult {
		if strings.HasSuffix(s, suf) {
			f, err := strconv.ParseFloat(strings.TrimSuffix(s, suf), 64)
			if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
				return 0
			}
			return int64(f * m)
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return int64(f)
}
