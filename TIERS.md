# RCDR tiers (chart 0.7.4, phase97)

Date: 19 Dec 2026. Simple English. Short sentences.
Every number has a phase citation. No number, no claim.
Serverless exact counting is excluded. OpenShift exact tier needs an admin SCC grant, tested below.
MAYDAY v0.1 is unchanged. Code and chart live in this repo.
No social post was made for this storage push.

There are two tier lists. Do not mix them up.

1. **Chart tiers** - what you can install today, chart 0.7.4.
2. **Design tiers T0–T4** - the Phase54 universal design.
   Some parts are proven. Some are not in the chart.

## 1. Chart tiers (chart 0.7.4, phase97)

### Exact tier - default

`agent.enabled=true`. One agent per eligible node.
Agent reads host paths read-only. It runs as uid 0.
It drops ALL caps. No privileged. No hostPID (Phase54 design,
Phase91–94 chart). Metadata only. Never file contents.

Needs a privileged-PSA namespace. Baseline and restricted
deny the agent (Phase92 live). See INSTALL.md.

Speed, burst WARN, exact, count 1, no duplicate:
0.533s Phase92, 0.447s Phase93, 0.342s Phase94,
0.285s Phase96 leg B (Helm v3, DiskPressure node),
0.526s on k8s v1.37.0 and 0.530s guard-off on stock v1.29.14
(Phase96 leg A), 0.378s guard-off on stock v1.28.15
(phase97 leg B). Estimator on stock v1.28.15: 59.671s.
Frozen holdouts: Phase92 0.339s and 0.464s, Phase93 0.561s
and 0.899s, Phase94 0.406s and 0.318s, Phase95 1.062s and
0.096s, Phase96 0.201s and 1.169s (haproxy unseen, mayday
single node, leader-kill takeover 9.01s, forge denied).
False 0, missed 0, duplicate 0 in each of those holdouts.
That is holdout truth. It is not a promise for every cluster.

Identity: per-node CSR cert, SAN = node name (Phase91).
Shared identity is weaker. See INSTALL.md section 5.

Rolling restart never hit zero ready agents in Phase94:
min 2 of 3, burst WARN 0.501s mid-rollout.
That proof covers maxUnavailable 1 only.
`agent.minReadySeconds` defaults to 5 since Phase96.
Controller and agent default to PriorityClass
`system-cluster-critical` since Phase96, so kubelet disk-pressure
eviction does not kill RCDR first (leg B eviction storm at
default priority; 0 evicted with the class). Restricted RBAC
that blocks system classes is UNTESTED; set both values to `""`
or your own class there. See INSTALL.md.

### Estimator tier - fallback

`agent.enabled=false`. No agent at all.
No signer RBAC. No agent CA, client CA, ctrl TLS, or token
Secret. Warned-key only. 10 objects, was 14 (Phase93).
Controller is restricted-safe (Phase92, Phase93).

Speed: estimator WARN 25.814s Phase92, 23.916s Phase93.
Both in restricted-PSA namespaces. Near writer stayed silent.
Delay is proof-bound by the kubelet summary step.
Phase75–78: non-late estimator warns, median 10.7s,
max 70s on a stuck step (UNIVERSAL-DESIGN.md Phase78 summary).
Exact tier is the fix. There is no safe estimator shortcut.
Candidates were tested. None gave a safe gain (Phase78).

False risk is real in this tier. Holdout74 had false 1:
truth 131Mi, estimate 215.7Mi (Phase74).
Phase75 fixed that path. Holdouts 75–78 then passed
false 0, missed 0 (UNIVERSAL-DESIGN.md).
Older count: estimator false crossings 11 of 72 pod-scenarios,
15.3%, Phase57 recount. The old "~0" claim was wrong.
We do not use "~0" for the estimator. Ever.

Use this tier where the agent cannot run.
Do not use it where exact speed matters.

### Projection - automatic, not an install choice

Agent stale, but close to warn: controller projects.
Rule: exact first, then projection, then estimator (Phase72).
Projection warned in 0.22s at 90% of warn (Phase72).
Estimator took 6.59s at 75% in the same combined test.
False 0, missed 0, duplicate 0 in that test.
Standby-warm: double-death warn 5.7s, cold was 12.0s (Phase73).
Takeover: 8.14s in holdout93 and holdout94, 8.82s in
  holdout95, 9.01s in holdout96, no duplicate.

## 2. Design tiers T0–T4 (Phase54, UNIVERSAL-DESIGN.md)

Least privilege first. Exact-fresh on the zero-install tier
is minimax-impossible. That is proven, not a bug
(MINIMAX-BURST512.md, cited Phase54).

| Tier | What it is | Measured cost | Measured result | In chart? |
|---|---|---|---|---|
| T0 estimator | Kubelet summary only, zero install | ~0.5ms per pod-poll, 0 extra calls (Phase54) | Median pass, burst p95 proof-bound, false 11/72 = 15.3% (Phase57) | Yes, as estimator tier |
| T1 quotas | Admin-prepared node quotas | Zero runtime (Phase54) | Kubelet exact and fresh when present; beta gate off by default, no provider states enablement (Phase54) | No |
| T2 app endpoint | App reports its own use, opt-in | App-side, ~zero (Phase54) | Exact if honest; cross-check vs kubelet, warning only, never deletion (Phase54) | No |
| T3 sidecar | Per-Pod sidecar, uid1000, SYS_PTRACE only | 0.7m CPU, 6.2Mi RAM per Pod (Phase54 live) | Exact burst, delay 0.11s, false 0 missed 0 in test (Phase54) | No |
| T4 agent | A2-lite node agent, uid0, hostPath read-only x3, drop ALL | 3–7m CPU, 7–11Mi RAM per node (holdout53) | Exact, ~1s, false 0 missed 0 full scope (holdout53) | Yes, as exact tier |

T3 costs per Pod. T4 costs per node.
Above about 10 Pods per node, T4 is cheaper total (Phase54).
T3 is lower privilege. Pick by privilege first, then cost.

Deleted-but-open files: the default agent misses them.
Kubelet misses them too, so there is no parity loss (Phase56).
The T4b variant sees them exact: 80.004MiB, delay 0.31s,
scan 0.451ms at 32 pids (Phase56). But it needs hostPID plus
SYS_PTRACE plus DAC_READ_SEARCH. Compromise means node
compromise. It is opt-in only, default off (Phase56).
It is not in the chart. Do not claim it ships.
Same-uid sidecar sees deleted-but-open exact without
SYS_PTRACE (Phase57 live, in UNIVERSAL-DESIGN.md).

## 3. Overhead - honest numbers only

"Almost zero" is not a number. Use these instead.

- Agent: 3–7 millicores CPU, 7–11Mi RAM per node (holdout53).
  Go agent live: 4.95m CPU, 9.86Mi RSS (Phase56).
  Kind shape: 4.90m CPU, 8.75Mi RSS (Phase56).
  Budget was 20 millicores, 32Mi (adoption doc, 18 Dec).
- Controller in cluster: CPU 3–6m, RAM 6–11Mi, 1 agent and
  5 writers (Phase85). That is not a scale number.
- Controller scale, local: 64 agents CPU 22.4m, RSS 15.6MiB,
  WARN 0.561s (Phase84). 128 agents CPU 62.8/59.3m,
  RSS 23.1/22.1MiB (Phase85). In-cluster cost at 128 agents
  under cgroup limits is UNTESTED (Phase85).
- Transport: HTTP poll every 0.5s. At 50 Pods, warn delay
  median 0.25s, p95 0.47s (Phase68). Real wired bytes about
  22.8KB/s per node at 50 Pods (Phase68). Small. Not zero.
- Chart defaults: requests 5m CPU, 16Mi memory; limits 200m
  CPU, 96Mi memory (Phase96 values). Requests are below
  measured scale CPU. That is fine for scheduling.
  Do not set limits below the scale numbers above.

## 4. Which tier should a user pick?

1. Privileged-PSA namespace allowed: exact tier, default.
   Fastest. Proven under 1s in Phase92, 93, 94, 96.
   Needs k8s >=1.30 for the full chart; stock 1.28/1.29 is
   guard-off only (`admission.enabled=false`, Phase96 leg A,
   phase97 leg B).
2. Baseline or restricted only: estimator tier.
   Works. Slow. Proof-bound delay. False risk labelled.
3. Agent dead or stale: projection, then estimator.
   Automatic. No user action (Phase72).
4. Serverless: exact tier excluded. OpenShift sandbox: exact tier denied by SCC, estimator tier only without admin grant.
   Do not install and hope. It is not tested.

## OpenShift SCC live verdict (19 Dec 2026)

Tested live in Red Hat Developer Sandbox, project `ru0k3-dev`.
Agent probe Pod was denied by SCC admission.
`runAsUser: 0` was invalid.
hostPath volumes were not allowed.
restricted-v2 and similar SCCs were not usable for this agent shape.
Verdict: exact agent tier does not run in a default sandbox project.
It needs a cluster admin to grant a suitable SCC, for example hostaccess or a custom SCC.
Without that grant, use estimator tier.
Estimator warning is slower and delay is proof-bound in burst shapes.
Serverless exact counting stays excluded and proof-bound.
