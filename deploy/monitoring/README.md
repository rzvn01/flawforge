# Monitoring

A Grafana dashboard and Prometheus alerts for FlawForge. They use the metrics on port 9464, see [technical.md](../../docs/technical.md).

| File | Content |
| --- | --- |
| `rules.yaml` | The alerts, as a Prometheus rule file |
| `rules_test.yaml` | Their tests: `promtool test rules rules_test.yaml` |
| `dashboard.json` | The dashboard |

## Let Prometheus read the metrics

Use the part that fits. Afterwards, the page Status, Target health of Prometheus shows FlawForge as `UP`. The alerts and the dashboard put replicas together by the labels `namespace` and `job`, so every installation needs its own pair.

### Prometheus Operator

It needs a PodMonitor in the namespace of FlawForge. `job` becomes the name of the Helm release:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: flawforge
spec:
  jobLabel: app.kubernetes.io/instance
  selector:
    matchLabels:
      app.kubernetes.io/name: flawforge
  podMetricsEndpoints:
    - port: metrics
```

### Prometheus in Kubernetes without the Operator

Add this to `prometheus.yml`. Prometheus needs the right to list pods. `job` becomes the name of the Helm release:

```yaml
scrape_configs:
  - job_name: flawforge
    kubernetes_sd_configs:
      - role: pod
    relabel_configs:
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name, __meta_kubernetes_pod_container_port_name]
        regex: flawforge;metrics
        action: keep
      - source_labels: [__meta_kubernetes_namespace]
        target_label: namespace
      - source_labels: [__meta_kubernetes_pod_name]
        target_label: pod
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_instance]
        target_label: job
```

Some configurations read every pod with `prometheus.io/*` annotations. They find FlawForge without this. Do not use both, because then every pod counts twice. All pods have the same `job` there, so run only one installation in each namespace.

### Docker Compose

Port 9464 is open only in the network of the Compose file, `flawforge_default`. Connect the container of Prometheus with it: `docker network connect flawforge_default <prometheus container>`. Then add to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: flawforge
    static_configs:
      - targets: ["flawforge:9464"]
```

### Network policy

With `networkPolicy.enabled` in the chart, also let the monitoring in. For a Prometheus in the namespace `monitoring`:

```yaml
networkPolicy:
  metricsFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
```

## Alerts

Put `rules.yaml` next to `prometheus.yml`, name it there, and restart Prometheus or send it `SIGHUP`. To get messages, Prometheus also needs an Alertmanager.

```yaml
rule_files:
  - rules.yaml
```

For the Prometheus Operator, make a PrometheusRule from the same file:

```sh
{ printf 'apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata:\n  name: flawforge\nspec:\n'; sed 's/^/  /' rules.yaml; } | kubectl -n <namespace> apply -f -
```

Many installations of the Operator only take a PodMonitor or PrometheusRule with a certain label, such as `release: <name>`.

| Alert | Severity | Fires when |
| --- | --- | --- |
| `FlawForgeMetricsMissing` | critical | no replica gives metrics for 10 minutes. Load the rules only where FlawForge runs: this one also fires when the metrics never came. After you remove one of several installations, or change its namespace or job, it fires for up to 3 days |
| `FlawForgeWazuhNotRead` | warning | the last look at Wazuh is more than 2 hours old, or Wazuh was never read, for 30 minutes |
| `FlawForgeFullReadMissing` | warning | the last full read of Wazuh is more than 26 hours old, or none ever worked, for an hour. Silent while one of the other two alerts about Wazuh is active |
| `FlawForgeDecisionsPaused` | critical | decisions are paused for 5 minutes, because the data from Wazuh is too old or Wazuh has records that FlawForge does not understand |
| `FlawForgeConnectionFailing` | warning | a connection to another scanner has not worked for an hour, has fetched nothing for 2 days, or has settings that cannot be used |
| `FlawForgeMemoryNearLimit` | warning | a pod uses more than 90% of its memory limit for 5 minutes |

- Without Wazuh, without connections or without a memory limit, their alerts stay silent.
- With `LISTEN_MINUTES` above 60, raise `7200` in `FlawForgeWazuhNotRead` to twice that time in seconds. With `0`, only `FlawForgeDecisionsPaused` watches Wazuh after the first read. With more than 120, also raise `26` in `FlawForgeFullReadMissing` to 24 hours plus that time.
- `FlawForgeWazuhNotRead` can also fire when the very first read takes longer than 30 minutes, and `FlawForgeConnectionFailing` when the very first fetch takes longer than an hour.
- A connection that is paused or removed has no metrics, so no alert fires.
- `FlawForgeMemoryNearLimit` needs the container metrics of the kubelet (cAdvisor), and takes the limit from kube-state-metrics or from cAdvisor. Without them, and with Docker Compose, it never fires.
- FlawForge may use up to 85% of its limit all the time. That is normal. If you set `GOMEMLIMIT` yourself, keep it below 85% of the limit, or `FlawForgeMemoryNearLimit` fires without a reason.
- `FlawForgeFullReadMissing` needs `flawforge_inventory_full_read_timestamp_seconds`, which is not there without Wazuh.

## Dashboard

In Grafana, open Dashboards, New, Import and choose `dashboard.json`. It was made with Grafana 13.4. Choose the data source, the namespace and the job at the top. It shows one installation at a time. Without a namespace, such as with Docker Compose, that list stays empty.
