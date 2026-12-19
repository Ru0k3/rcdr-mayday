# RCDR install (chart 0.7.4, phase97)

Date: 19 Dec 2026. Simple English. Short sentences.
Every number below has a phase citation. No number, no claim.
Nothing here is true until a test result says so.
MAYDAY v0.1 is unchanged. Code and chart live in this repo.
No social post was made for this storage push.
Serverless exact counting is excluded. OpenShift exact tier needs an admin SCC grant, tested below.

Chart: `rcdr` version **0.7.4**, appVersion `phase96`
(`chart/rcdr/Chart.yaml`; phase97 leg A+B merged).
Default images: `ghcr.io/ru0k3/rcdr-controller:latest` and
`ghcr.io/ru0k3/rcdr-agent:latest` (`chart/rcdr/values.yaml`,
built by `.github/workflows/images.yml`, amd64+arm64).
Kubernetes floor: **>=1.30 for the full chart**. Stock 1.28/1.29
needs `admission.enabled=false` (no warned guard) or the
ValidatingAdmissionPolicy feature gate. See section 9.
Helm v3.17.3 and v4.3.3 are live-proven (Phase96 leg B/C).
Other Helm minors are UNTESTED.

## 1. One-command install

Default images pull from public GHCR. No build step.
For a fixed install, pin digests (see values.yaml).
Offline or private registry: build from `Dockerfile.agent` /
`Dockerfile.controller`, push to your registry, --set images.

```sh
helm install rcdr ./chart/rcdr -n rcdr-system --create-namespace
```

No namespace label step. No secret step. No node name step.
The chart makes the token, warned key, and CAs itself (Phase91).
On upgrade it reuses the same Secrets byte-for-byte (Phase91).
So keys do not rotate under running Pods.

Warning: `helm template` output holds real generated secrets.
Do not share it. Do not commit it (Phase91 chart README).

Check it is ready:

```sh
kubectl -n rcdr-system get deploy,ds,pods -l app=rcdr
kubectl -n rcdr-system logs -l role=ctrl --tail=20
kubectl -n rcdr-system get lease rcdr-lease
```

You want one leader and one standby.
Agents must equal the eligible node count.
If agents are 0, exact tier is off. See PSA below.
That check matters. A denied agent fails quiet-ish (Phase92).

## 2. PSA verdict - read this first

The agent reads host paths. It runs as uid 0.
So the default tier needs a **privileged-PSA namespace**.
Baseline and restricted deny the agent Pods.
Phase92 proved this live: hostPath denied, agent ready 0,
controller still ran.

In a baseline or restricted namespace, use estimator tier:

```sh
helm install rcdr ./chart/rcdr -n rcdr-system --create-namespace \
  --set agent.enabled=false
```

The controller is restricted-safe (Phase92, Phase93).
Estimator WARN took 25.814s in Phase92.
It took 23.916s in Phase93. Exact tier is under 1s.
That delay is proof-bound. See DRAWBACKS.md.
Do not expect exact speed from the estimator tier.

## 3. Tiers in this chart

Full detail is in TIERS.md. Short form:

- **Exact tier** (`agent.enabled=true`, default): one agent per
  node. Burst WARN was 0.342s in Phase94, 0.447s in Phase93,
  0.533s in Phase92, 0.285s Helm-v3 install in Phase96 leg B,
  0.201s in frozen holdout96. All exact, count 1.
- **Estimator tier** (`agent.enabled=false`): no agent.
  No signer RBAC. No agent CA, client CA, ctrl TLS, or token
  Secret. Warned-key only. 10 objects, was 14 (Phase93).
- **Projection** sits between them when an agent goes stale.
  It warned in 0.22s at 90% of warn in Phase72.
  It is not a separate install choice.

Switching full to estimator deletes the stripped Secrets.
Switching back makes a new token and CA group.
The warned-key is reused, so old annotations stay valid (Phase93).

## 4. Registry, digest, TLS, auth

Pin images by digest. Digest wins over tag (Phase92).

```sh
helm install rcdr ./chart/rcdr -n rcdr-system --create-namespace \
  --set controller.image.repository=<registry>/rcdr-go-ctrl \
  --set controller.image.digest=sha256:<64-hex> \
  --set agent.image.repository=<registry>/rcdr-go-agent \
  --set agent.image.digest=sha256:<64-hex> \
  --set imagePullSecrets[0]=<existing-pull-secret-name>
```

A bad digest fails at render time. It does not crash-loop (Phase92).
The pull secret must already exist in the install namespace.
The chart does not create your registry account.

What is proven live:

- Digest install, no local load: imageID matched the pin on all
  Pods, burst WARN 0.533s exact (Phase92).
- Private registry with htpasswd auth: no secret gave
  ImagePullBackOff in 3.0s. With secret and digest, install
  took 7.58s, burst WARN 0.447s exact (Phase93).
- Private registry over HTTPS: wrong CA gave x509 unknown
  authority. Right CA pulled the same digest. Digest install
  took 7.83s, burst WARN 0.342s exact (Phase94).
- Multi-arch index digest: amd64 ran, burst WARN 0.46s.
  The arm64 entry was verified in the index (Phase93).
  Arm64 code passed full suites under qemu in Phase94:
  agent 30 tests, controller 81 tests.
  A real arm64 node is still UNTESTED (Phase94).

Node CA trust is cluster setup, not chart state (Phase94).
Phase94 used containerd `hosts.toml` CA per node.
Phase95 proved both remaining routes live:
- Token-auth registry (bearer flow, RS256 issuer): expired
  credential got 401, digest-pinned WARN 0.082s exact (Phase95).
- OS-store CA: `hosts.toml` deleted, WARN 0.060s exact
  (Phase95 leg A; a containerd restart was used).
Real cloud token registries (GHCR/ECR/GAR) are still UNTESTED.
Do not claim those.

For mixed-arch nodes, pin a multi-arch manifest-list digest
(Phase92 chart README).

## 5. Agent identity and TLS

Default is per-node CSR identity (Phase91).
Each agent makes its key inside its Pod.
The controller signer issues a cert with SAN = node name only.
It checks the Pod really runs on that node first.
No agent cert Secret exists. The agent CA key stays in the
controller Secret only.

`agent.identity=shared` is the weaker opt-out.
One shared cert for all nodes.
A stolen shared key plus token can fake `node_id` (Phase91).
Use it only if CSR RBAC is not allowed in your cluster.
Switching identity on a live release is not an upgrade.
Uninstall and reinstall. The warned-key rotates.
Old annotations may re-warn once (Phase91 values).

Agent to controller traffic uses bearer token plus mTLS.
Wrong CA, no client cert, and plain HTTP were rejected live
(Phase70, summarised in UNIVERSAL-DESIGN.md).

## 6. Upgrade, rollback, uninstall

Upgrade is one command. No manual Pod delete (Phase91).

```sh
helm upgrade rcdr ./chart/rcdr -n rcdr-system --set policy.defaultWarnGrowthMiB=46
```

Phase91 live: policy 45 to 46 rolled out in 12.07s.
Secret hashes did not change. Agents stayed 3.
Phase96 leg B, Helm v3.17.3: upgrade agents back in 10.34s total,
secret hashes unchanged.

Rollback is one command:

```sh
helm rollback rcdr 1 -n rcdr-system
```

Phase91 live: rollback took 8.99s. Hashes did not change.
One leader after. Secrets use the same lookup-reuse.
Phase96 leg B, Helm v3.17.3: rollback agents back in 8.44s total,
secret hashes unchanged.

Agent rolling restart: `agent.rollingUpdateMaxUnavailable`
defaults to 1. `agent.minReadySeconds` defaults to 5 (Phase96
leg B/C merge; was 0, docs already advised 5-10).
Phase94 live, 1 control-plane + 2 workers: 32 samples over
30.32s, ready agents never below 2 of 3, never zero.
Burst WARN mid-rollout was 0.501s exact, no duplicate.
Raising maxUnavailable above 1 is UNTESTED.
On a small cluster it can open a zero-agent gap (Phase94).
Render now fails unless you ack it (phase99 leg C):
`--set agent.allowRollingUpdateMaxUnavailableAbove1=true`.
Raise `minReadySeconds` toward 10 if you want a bad agent to
roll even more slowly (advice, not a measured claim).

Uninstall is one command:

```sh
helm uninstall rcdr -n rcdr-system
```

Phase91 live: uninstall took 0.87s, leftovers 0.
Admission, RBAC, Lease, Secrets, Deployment, DaemonSet go.
The namespace stays. Helm never deletes a `--create-namespace`
namespace. Delete it yourself if it was only for RCDR (Phase91).
Writer Pod annotations also stay. They are on your Pods.
Remove them yourself if you want them gone (per namespace):
`kubectl -n <ns> annotate pods -l rcdr.io/target=true rcdr.io/warned-`
No cleanup Job is shipped: it would need a kubectl image or new
code plus patch rights after uninstall. One command is smaller.

One old-chart note: upgrading from chart 0.3.0 needs the
DaemonSet deleted once. Its selector gained a label (Phase91).

## 7. CA rotation

Generated CAs live 365 days (Phase93).
Controller and agent log `ca-expiry` at startup.
They log loud `ca-expiry-warn` under 30 days left by default.
Phase93 live: warn fired at 365 days left with the threshold
set to 400. So the alert path itself is proven.

Rotate with dual trust. No exact-tier gap (Phase93):

1. Save the old agent CA cert and old client CA cert PEMs.
2. Replace agent-ca, client-ca, and ctrl-tls Secrets with the
   new set.
3. `helm upgrade` with `--set-file rotation.prevAgentCA=...`
   and `--set-file rotation.prevClientCA=...`.
   Old or new CA verifies. Either side can flip first.
   Phase93 live bursts: 0.462s, 0.255s, 0.398s, all exact.
   The old cert was rejected after prev trust dropped.
4. When all agents hold new-CA certs, drop prev trust with
   explicit empty values:
   `--set rotation.prevAgentCA= --set rotation.prevClientCA=`.
   A plain upgrade reuses old values and keeps prev trust.
   Phase93 found that live. Do not skip the explicit empty.

Never delete all agent Pods at once. That gaps exact tier.
Phase93 saw agents hit 0 briefly doing exactly that.
Delete one Pod at a time if you must restart agents by hand.

## 8. Other values that matter

- `agent.hostPaths.containerd`: default `/var/lib/containerd`.
  k3s needs `/var/lib/rancher/k3s/agent/containerd` (Phase91).
  A wrong path fails loud. It does not fail silent.
- `agent.tolerations` and `agent.nodeSelector`: for tainted
  nodes added later (Phase92). A new eligible node was picked
  up with no restart: agents 3 in 6.43s, total 9.81s,
  burst WARN 0.521s exact (Phase92). A real cluster node join
  is still UNTESTED. The kind manual join was blocked by a
  kind artifact, not by RCDR (Phase92).
- `targetNamespaces`: listing other namespaces alone grants no
  RBAC there. Set `rbac.createTargetNamespaceRoles=true` (phase99
  leg C) and the chart renders a least-privilege Role+RoleBinding
  (pods list/watch/patch, +get in CSR mode) for the controller in
  each extra namespace. Default is false: no silent privilege.
  You need RBAC-create rights in those namespaces. Also set
  `agent.allowNamespace` to the same comma list, or those
  namespaces get estimator totals only, not exact.
- Resources default: requests 5m CPU, 16Mi memory. Limits
  200m CPU, 96Mi memory, 256Mi ephemeral-storage, for both
  controller and agent (Phase96 values). Measured use is in
  TIERS.md. Do not lower limits below measured scale numbers.
- Priority: `controller.priorityClassName` and
  `agent.priorityClassName` default to `system-cluster-critical`
  (Phase96). Reason: Phase96 leg B saw 831-1134 RCDR Pods evicted
  on a DiskPressure node at default priority, despite the
  disk-pressure toleration. With this class: 0 evicted, WARN
  0.285s exact on the same node. Holdout96 installed with NO
  priority set and all 3 Pods carried the class by default.
  If your RBAC or admission blocks system priority classes,
  install fails loud (Pod create Forbidden). Then set both to
  `""` (cluster default; eviction risk returns) or to your own
  high-priority class. Restricted-RBAC behaviour is UNTESTED.
  Empty was rejected as the default: most users would never set
  it, and RCDR would keep dying exactly when it must warn.
- Privilege, plain: controller ClusterRole has `nodes list` plus
  `nodes/proxy get` in EVERY tier (kubelet summary, metadata
  only, never file contents). CSR approve/sign is scoped to our
  signerName. CSR get/list and approval/status update cannot be
  resourceName-scoped (Phase96 leg B audit).

## 9. What this install does not do

- It does not delete Pods. RCDR warns. Deletion stays
  Tombstone plus Horizon, never estimate alone (adoption doc).
- It does not run on serverless. Excluded by Krishna.
- OpenShift SCC was tested live in sandbox `ru0k3-dev` on 19 Dec 2026 and denied the agent shape. See below.
- Kubernetes versions: full chart live PASS on kind v1.37.0
  (WARN 0.526s, forge denied, Phase96 leg A) and mayday
  v1.37.3+k3s1 (holdout96). Stock v1.29.14: default install
  fails loud (no ValidatingAdmissionPolicy API served, feature
  gate off); with `admission.enabled=false` it installs and
  warns exact, WARN 0.530s, but `rcdr.io/warned` has no guard.
  Stock v1.28.15 (phase97 leg B): default fails loud the same
  way; guard-off exact WARN 0.378s, estimator WARN 59.671s,
  false 0 / missed 0 / duplicate 0 both. Estimator on stock
  1.28 also needs `admission.enabled=false`.
  Gate-enabled 1.28/1.29 v1beta1 admission is UNTESTED.
  Other 1.28 patches UNTESTED. k8s <1.28 is UNTESTED.
  So: >=1.30 full, 1.28/1.29 guard-off only.
- Restricted priority classes (phase97 leg A): plain RBAC does
  not block system classes; admission/quota does. Helm without
  `--wait` can exit 0 with 0 Pods. Use `--wait`. Fallback sets
  are in chart README; fallback live install is pending.
- Helm versions: v3.17.3 and v4.3.3 live-proven (Phase96).
  Other Helm minors are UNTESTED.

## OpenShift SCC live verdict (19 Dec 2026)

Tested live in Red Hat Developer Sandbox, project `ru0k3-dev`.
Agent probe Pod was denied by SCC admission.
`runAsUser: 0` was invalid.
hostPath volumes were not allowed.
restricted-v2 and similar SCCs were not usable for this agent shape.
Verdict: exact agent tier does not run in a default sandbox project.
It needs a cluster admin to grant a suitable SCC, for example hostaccess or a custom SCC.
Without that grant, use estimator tier.

## OpenShift sandbox / restricted SCC (phase99)

Exact agent does not run there (SCC denied live, see DRAWBACKS).
Estimator-only shape that passes pod-spec checks:

```sh
helm install rcdr ./chart/rcdr -n <project> --wait \
  --set agent.enabled=false --set admission.enabled=false \
  --set controller.priorityClassName="" --set controller.replicas=1 \
  --set controller.runAsUser="" --set rbac.createClusterRole=false
```

Plain limit: without an admin pre-grant of `nodes` list plus
`nodes/proxy` get, the estimator gets no summary data and cannot
warn. Pod runs is not protection. Live sandbox install UNTESTED.
