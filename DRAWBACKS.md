# RCDR drawbacks (chart 0.7.5, phase99 leg C)

Date: 19 Dec 2026. Simple English. Short sentences.
Ranked by user care. Top = user cares most.
Every number has a phase citation. No number, no claim.
"Minimal drawbacks" means: what is left, users do not care.
It does not mean we hide what is left.
Serverless exact counting is excluded. OpenShift SCC verdict is tested below.
They are not drawbacks. They are out of scope.
MAYDAY v0.1 is unchanged. Code and chart live in this repo.
No social post was made for this storage push.

## A. Solved - was a drawback, now proven fixed

1. **Install friction.** One command, no label step, no secret
   step (Phase91). Upgrade 12.07s, rollback 8.99s, uninstall
   0.87s, all live, secret hashes unchanged (Phase91).
2. **Agent identity.** Per-node CSR cert, SAN = node name,
   fake CSR denied (Phase91). Shared cert is opt-out only.
3. **Private registry.** Auth pull proven (Phase93, 7.58s
   install, WARN 0.447s). HTTPS with CA proven (Phase94,
   7.83s install, WARN 0.342s). Wrong CA rejected x509.
   Digest pinning proven (Phase92, WARN 0.533s).
4. **CA rotation gap.** Dual trust old plus new (Phase93).
   Bursts 0.462s, 0.255s, 0.398s exact during rotation.
   Old cert rejected after prev trust dropped.
5. **CA expiry surprise.** `ca-expiry-warn` under 30 days by
   default. Alert path proven live (Phase93). CAs live 365d.
6. **Estimator tier carried signer power.** Stripped in
   Phase93: 10 objects, was 14. No signer RBAC. No agent CA,
   client CA, ctrl TLS, or token Secret.
7. **Rolling agent restart gap.** maxUnavailable 1: ready
   agents never zero, min 2 of 3, burst WARN 0.501s
   mid-rollout (Phase94).
8. **New node pickup.** Eligible node untainted: agents 3 in
   6.43s, total 9.81s, WARN 0.521s exact, no restart (Phase92).
9. **Duplicate warns on takeover.** Takeover 8.14s, duplicate
   0, in holdout93 and holdout94. Standby-warm double-death
   warn 5.7s vs cold 12.0s (Phase73).
10. **Estimator false warn, holdout74 path.** False 1 there
    (truth 131Mi, estimate 215.7Mi). Fixed Phase75.
    Holdouts 75–78 passed false 0, missed 0.
11. **Multi-arch index.** amd64 ran from index digest, WARN
    0.46s. Arm64 entry verified (Phase93). Arm64 code passed
    full suites under qemu: agent 30, controller 81 (Phase94).
12. **Token-auth registry + OS-store CA.** Both were UNTESTED in
    the Phase95 docs. Phase95 leg A proved them live: token flow
    RS256, expired credential 401, WARN 0.082s; OS-store CA with
    `hosts.toml` deleted, WARN 0.060s. Real GHCR/ECR/GAR token
    services stay UNTESTED (see D).
13. **Disk-pressure eviction killed RCDR first.** Phase96 leg B:
    831-1134 RCDR Pods evicted on a DiskPressure node at default
    priority, despite toleration. Fixed: controller and agent
    `priorityClassName` default to `system-cluster-critical`
    (chart 0.7.2, kept in 0.7.4). Retest: 0 evicted, WARN 0.285s exact.
    Holdout96 installed with no priority set; all 3 Pods carried
    the class by default. Restricted case: phase97 leg A proved
    plain RBAC does not block system classes, admission/quota
    does, and helm without --wait can exit 0 with 0 Pods.
    Fallback sets documented; fallback live install pending.
14. **Old/new Kubernetes + Helm versions.** Phase96 leg A: kind
    v1.37.0 full PASS, WARN 0.526s, forge denied. Stock v1.29.14
    default install now fails loud with the fix (no
    ValidatingAdmissionPolicy API served); guard-off installs
    warns exact, WARN 0.530s. Phase97 leg B, stock v1.28.15:
    default fails loud; guard-off exact WARN 0.378s; estimator
    WARN 59.671s; false 0 / missed 0 / duplicate 0 both.
    Floor: >=1.30 full chart, 1.28/1.29 guard-off only.
    Chart floor is now >=1.28. Leg B: Helm v3.17.3 install, upgrade
    10.34s, rollback 8.44s, uninstall clean. Helm v4.3.3 also
    live (holdout96 install). Frozen holdout96 (haproxy unseen):
    burst 0.201s, post-takeover 1.169s, forge denied, takeover
    9.01s, false 0, missed 0, duplicate 0.

## B. Remaining - proof-bound. No fix exists. User must accept.

1. **Estimator delay.** This is the top remaining drawback.
   Estimator WARN 25.814s (Phase92), 23.916s (Phase93).
   Non-late median 10.7s, max 70s stuck step (Phase75–78).
   Cause: kubelet summary steps are slow. Twin cases look
   the same until the step lands. Proof in Phase72 and
   MINIMAX-BURST512.md. Candidates tested, no safe gain
   (Phase78). Fix is exact tier, under 1s (Phase92–94).
   User care: high if checkpoint needs under-10s warning
   while the agent is dead. Low if exact tier runs.
2. **Estimator false risk.** 11 of 72 pod-scenarios, 15.3%
   (Phase57 recount). Holdout74 false 1 before the fix.
   Exact and projection tiers were false 0 in Phase68–74 legs.
   Never call estimator false rate "~0". That claim was wrong.
   Deletion never uses estimate alone. So a false warn costs
   a warning, not a deleted Pod.
3. **Apiserver outage means no warns.** Fencing is kept on
   purpose. No warn during outage, recovery warn 1.67s after
   unblock in a 28s sim, cross delay 20.24s (Phase74).
   Real apiserver or etcd outage is UNTESTED.
   Tradeoff: no split-brain duplicate warns. User care: low,
   unless they expect warns while the apiserver is down.
   That expectation cannot be met safely.

## C. Remaining - external. Cluster or user must provide it.

1. **Privileged-PSA namespace for exact tier.** Agent needs
   hostPath plus uid 0. Baseline and restricted deny it
   (Phase92 live, agent ready 0). Estimator tier is the
   fallback there. User care: high in locked-down clusters.
   This is the main adoption gate.
2. **Images.** Defaults pull from public GHCR
   (`ghcr.io/ru0k3/rcdr-controller`, `ghcr.io/ru0k3/rcdr-agent`,
   amd64+arm64, built by GitHub Actions in this repo).
   Pin digests for a fixed install. Private registry: pull
   secret must exist in the namespace. Node CA trust for a private registry
   is cluster setup, not chart state (Phase94). Token-auth and
   OS-store CA routes are proven (Phase95); real cloud token
   registries are UNTESTED.
3. **Multi-namespace watching: helper added, opt-in.** Listing
   `targetNamespaces` alone still grants nothing (no silent
   privilege). `rbac.createTargetNamespaceRoles=true` renders
   least-privilege Role+Binding per extra namespace (phase99
   leg C, render-tested + live holdout99 multi-ns exact WARN 0.75s, forge denied both ns;
   Installer needs RBAC-create rights there, and
   `agent.allowNamespace` must list them for exact totals.
   Also plain: controller ClusterRole has `nodes list` plus
   `nodes/proxy get` in every tier (kubelet summary, metadata
   only). CSR get/list cannot be resourceName-scoped
   (Phase96 leg B audit; now in README and INSTALL).
4. **Namespace and annotations stay after uninstall.**
   Namespace stays (Phase91). Writer annotations stay.
   One command removes chart objects. Cleanup command is now
   in INSTALL.md and NOTES (phase99 leg C). No cleanup Job:
   it would need a kubectl image or new code plus patch
   rights after uninstall. User care: low.
5. **`helm template` output holds real secrets.** Output now
   carries a DO-NOT-SHARE warning (phase99 leg C), plus
   INSTALL.md. Still real secrets. User care: low if told.

## D. Remaining - UNTESTED. Do not claim. Test or stay silent.

1. Real arm64 node and kernel. Qemu suites pass (Phase94).
   Real hardware does not exist in this lab yet.
2. Real cloud token registry (GHCR/ECR/GAR). Own-issuer token
   flow passes (Phase95). Cloud token services are UNTESTED.
3. Restricted RBAC that blocks system priority classes.
   Default `system-cluster-critical` is proven on mayday and
   kind. If a cluster blocks it, install should fail loud and
   the user sets `""` or their own class. That path is
   UNTESTED (Phase96 leg B/C).
4. `rollingUpdateMaxUnavailable` above 1. Proof covers 1
   only (Phase94). Above 1 can gap exact tier. Render now
   fails without explicit ack (phase99 leg C), so the risk
   is never silent. Above-1 live behaviour stays UNTESTED.
5. Real cluster node join. Untaint pickup passes (Phase92).
   Manual kind join was blocked by a kind artifact.
   Real join is UNTESTED.
6. Other Kubernetes and Helm versions. Proven: k8s v1.28.15
   and v1.29.14 guard-off, v1.32.2 (Phase95), v1.37.0,
   v1.37.3+k3s1; Helm v3.17.3 and v4.3.3 (Phase96).
   UNTESTED: k8s <1.28, other 1.28 patches,
   gate-enabled 1.28/1.29 v1beta1 admission, 1.30-1.31 and
   1.33-1.36 live, other Helm minors.
7. Shared-identity dual-trust rotation (Phase93 list).
8. Enforcing CNI in the current chart shape. This k3d CNI
   did not enforce NetworkPolicy (Phase71). Token plus mTLS
   is the real gate. Policy is defence in depth only.
9. In-cluster controller cost at 128 agents under cgroup
   limits (Phase85). Local scale numbers exist. See TIERS.md.
10. Deleted-but-open in the chart. T4b is proven exact
    (Phase56, delay 0.31s) but needs node-compromise-grade
    caps. Opt-in design only. Not shipped in chart 0.7.4.

## E. Tradeoffs we chose on purpose

1. **Identity switch is reinstall, not upgrade** (Phase91).
   Warned-key rotates. Old Pods may re-warn once.
   Safer than a silent partial secret set. Render fails loud.
2. **Shared identity stays as opt-out** (Phase91). Weaker:
   stolen key plus token can fake `node_id`. Kept only for
   clusters that ban CSR RBAC. Default is per-node CSR.
3. **HTTP poll, not push** (Phase68). Poll delay median 0.25s,
   p95 0.47s at 50 Pods. Unix push was ~0s but needs the
   controller on every node. Shared file accepted fake lines.
   gRPC is UNTESTED. Poll is the honest winner.
4. **Exact tier overhead is small, not zero.** Agent 3–7m CPU,
   7–11Mi RAM per node (holdout53). Transport about 22.8KB/s
   per node at 50 Pods (Phase68). Users do not care at this
   size. We still print the numbers.

## Simple line

Exact tier warns under 1s and installs in one command.
Estimator tier works anywhere but is slow by proof.
What is left is proof-bound, external, or UNTESTED.
Nothing left is hidden. Nothing UNTESTED is claimed.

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
