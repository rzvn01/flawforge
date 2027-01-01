# FlawForge

Open-source vulnerability management for the scanners you already have.

PostgreSQL is not included. You need a database and a Secret with its address and the passwords. See the [installation guide](https://flawforge.org/docs/kubernetes) for all steps.

```sh
helm upgrade --install flawforge oci://ghcr.io/rzvn01/flawforge/charts/flawforge \
  --version 1.0.0-beta.2 \
  -n flawforge --create-namespace -f my-values.yaml --wait --timeout 30m
```

Helm installs pre-releases only when `--version` is set.

Minimal `my-values.yaml` with local accounts and an ingress:

```yaml
host: flawforge.example.com
existingSecret: flawforge-config
auth:
  mode: local
ingress:
  enabled: true
  className: nginx
  tlsSecret: flawforge-tls
```

Without the Wazuh connector, add `wazuh: {enabled: false}`. All values are documented in `values.yaml`; unknown values are rejected.

- `replicaCount` is 2 for high availability. Set it to 1 on a single-node cluster.
- `networkPolicy.enabled` is off by default. To enable it, set your ingress controller in `networkPolicy.appFrom`.
- The chart and the image are signed ([how to verify](https://github.com/rzvn01/flawforge/blob/main/docs/releasing.md#check-a-release)).

[Changelog](https://github.com/rzvn01/flawforge/blob/main/CHANGELOG.md) · [Report a vulnerability](https://github.com/rzvn01/flawforge/blob/main/SECURITY.md)
