# RCDR

RCDR warns before a Pod fills the node disk.

Kubernetes only reports Pod ephemeral-storage use about every
90 seconds. A fast writer can fill the disk inside that gap.
RCDR watches the growth itself. When a Pod grows past your
limit, it marks the Pod with the `rcdr.io/warned` annotation.
It does not delete Pods. Deletion is your call.

## Install

You need Helm and a namespace where the agent can run.
The exact tier needs a privileged-PSA namespace, because the
agent reads host paths. Read INSTALL.md first. It is short.

```sh
helm install rcdr ./chart/rcdr -n rcdr-system --create-namespace --wait
```

Default images pull from GHCR, amd64 and arm64:

- `ghcr.io/ru0k3/rcdr-controller`
- `ghcr.io/ru0k3/rcdr-agent`

Pin digests if you want a fixed install. The values file
shows how. No secret step and no label step: the chart makes
its own token, warned key, and CAs, and reuses them on
upgrade.

## What is proven

Numbers come from live tests. Each doc names the phase.

- Burst WARN, exact tier: 0.285s to 0.530s in recent phases.
  Stock k8s v1.28.15 guard-off: 0.378s.
- Estimator tier (no agent): works, but slow. 59.671s on
  stock v1.28.15. That delay is proof-bound, not a bug we
  can tune away.
- Full chart needs k8s >= 1.30. Stock 1.28 and 1.29 have no
  ValidatingAdmissionPolicy API, so the default install
  fails loud and tells you the fix. Guard-off install works
  there, but then `rcdr.io/warned` has no admission guard.
- False 0, missed 0, duplicate 0 in the frozen holdouts.
  That is holdout truth, not a promise for every cluster.

Serverless exact counting is out of scope. OpenShift exact tier needs an admin SCC grant, tested below. MAYDAY v0.1 is unchanged by this repo.

## Layout

- `agent/` - node agent, Go, stdlib only. Reads host paths
  read-only, metadata only, never file contents.
- `controller/` - controller, Go, stdlib only. Two replicas,
  one leader by Lease.
- `chart/rcdr/` - Helm chart, version 0.7.4.
- `INSTALL.md` - install, PSA, identity, upgrade, uninstall.
- `TIERS.md` - exact tier, estimator tier, design tiers.
- `DRAWBACKS.md` - what is solved, what is left, what is
  UNTESTED. Read this before you trust it.

## Build

Images build in GitHub Actions on push to main and on tags.
Local build works too:

```sh
docker build -f Dockerfile.agent -t rcdr-agent .
docker build -f Dockerfile.controller -t rcdr-controller .
cd agent && go test ./...
cd ../controller && go test ./...
```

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

## License

RCDR is under the Apache License 2.0. See the LICENSE file.
You can use it, change it, and ship it, even at work. Keep the
license notice when you pass it on. There is no warranty.
