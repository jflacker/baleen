# baleen SLOs

baleen is a serving-path dependency for package installs, so its objectives
are availability and added latency, measured from its own Prometheus metrics.

## Objectives

| SLO | Target | Measured by |
|-----|--------|-------------|
| Availability: non-5xx responses on `/simple/*` and `/files/*` | 99.9% over 30d | `baleen_http_requests_total` — ratio of `code!~"5.."` to all, per route |
| Index latency: `/simple/{project}/` p99 | < 250ms (warm metadata cache) | `baleen_http_request_duration_seconds{route="GET /simple/{project}/{$}"}` |
| Artifact latency: `/files/*` p99 on cache hit | < 150ms | duration histogram + `baleen_cache_hits_total` |

## Error budget policy

Upstream (pypi.org) outages consume baleen's budget only on cached content:
cached artifacts must keep serving when the upstream is down (readiness stays
green for the serving path; `/readyz` reports upstream reachability for
fill-path alerting, not for load-balancer ejection).

## Key alerts

- `rate(baleen_digest_mismatch_total[5m]) > 0` — page. An upstream artifact
  failed digest verification; this is either upstream corruption or tampering.
- `rate(baleen_policy_denials_total{rule="attestation"}[15m])` spike — investigate:
  a required publisher identity changed, or someone is probing.
- 5xx ratio budget burn (fast: 2% of 30d budget in 1h; slow: 10% in 24h).
