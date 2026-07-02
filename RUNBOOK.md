# baleen runbook

## Upstream (pypi.org) unreachable

Symptoms: `/readyz` 503, `baleen_http_requests_total{code="502"}` rising on
`/simple/*`; cached `/files/*` still serve.

1. Confirm: `curl -sI https://pypi.org/simple/` from the baleen host.
2. Already-cached artifacts keep serving — no action needed for them.
3. Metadata expires per `metadata_ttl`; installs of uncached packages fail
   until upstream returns. This is by design (fail closed); do not bypass
   verification to "fix" it.

## Disk full (cache_dir)

Symptoms: 502s on cache misses; `Put` errors in logs.

1. `du -sh <cache_dir>` — the store is content-addressed; every file is
   immutable and safe to delete.
2. Free space by deleting oldest files: they re-fill (digest-verified) on next
   request. `find <cache_dir>/sha256 -type f -atime +30 -delete` is safe.

## Digest mismatch fired

`baleen_digest_mismatch_total` incremented: an upstream response did not hash
to the digest the upstream's own metadata promised.

1. Nothing corrupt was served or cached — the artifact was rejected before
   publishing into the store.
2. Retry once (transient truncation happens). If it persists for the same
   file, treat as an upstream integrity incident: capture the URL, the
   expected and observed digests from the log line, and check the project's
   PyPI status/discussions.

## Attestation denials spiking

1. `baleen check <project>==<version> --config <cfg> --json` reproduces the
   verdict offline.
2. If the publisher legitimately moved workflows/repos, update the project's
   `identity` in config. Verify the new identity's provenance manually first
   (`curl https://pypi.org/integrity/<p>/<v>/<file>/provenance | jq` and
   inspect the certificate SAN).
