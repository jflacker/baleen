# baleen

[![CI](https://github.com/jflacker/baleen/actions/workflows/ci.yml/badge.svg)](https://github.com/jflacker/baleen/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/jflacker/baleen.svg)](https://pkg.go.dev/github.com/jflacker/baleen)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> A policy-enforcing PyPI proxy — quarantine new releases, block yanked files,
> verify PEP 740 / Sigstore attestations, and cache verified artifacts, all
> from one binary.

baleen sits between `pip` and pypi.org. Everything flows through it; only what
should get in gets in. It is named for the filter-feeding structure in a
whale's mouth.

## Why

Most supply-chain attacks on the Python ecosystem exploit the gap between
"published" and "noticed": malicious versions live on the index for hours to
days before takedown. baleen's quarantine window makes fresh releases
invisible to your resolvers until they've aged; its attestation policy makes
impersonated releases fail verification even when they're first to publish.

What baleen protects against:

- **Fresh-malware windows** — `min_release_age` hides releases younger than your threshold.
- **Yanked-but-still-installable files** — blocked by default.
- **Tampered artifacts** — every file is verified against the upstream digest
  before it is cached or served; mismatches are rejected and counted.
- **Publisher impersonation** (for projects you opt in) — [PEP 740](https://peps.python.org/pep-0740/)
  attestations are verified with [sigstore-go](https://github.com/sigstore/sigstore-go)
  against the Trusted Publisher identity you pin.

What it does not do: it is not a full mirror (no offline sync), it has no
upload API, it trusts pypi.org's metadata for digests (attestations are the
stronger, opt-in binding), and it does not scan for vulnerabilities.

## Quickstart

```
go install github.com/jflacker/baleen/cmd/baleen@latest
cp example.baleen.yaml baleen.yaml
baleen serve &
pip install --index-url http://localhost:8080/simple/ sampleproject
```

Or as a container, built with [`ko`](https://ko.build) on the
`cgr.dev/chainguard/static` base:

```
KO_DOCKER_REPO=ko.local ko build ./cmd/baleen --bare
docker run --rm -p 8080:8080 -v "$PWD/baleen.yaml:/baleen.yaml" \
  ko.local:latest serve --config /baleen.yaml
```

## Policy

```yaml
policy:
  allow: ["*"]          # project globs; empty = allow all
  deny: ["internal-*"]  # deny wins
  block_yanked: true
  min_release_age: 72h  # quarantine window
  attestations:
    sampleproject:
      identity: https://github.com/pypa/sampleproject/.github/workflows/release.yml@refs/heads/main
      issuer: https://token.actions.githubusercontent.com
```

Denials are visible: index pages simply omit quarantined files (so resolvers
fall back to older versions), direct file fetches get a 403 naming the rule,
and every denial increments `baleen_policy_denials_total{rule}`.

`baleen check <project>==<version>` runs the same rules one-shot — useful as
a CI gate or for debugging a denial:

```
$ baleen check sampleproject==4.0.0
ALLOW  sampleproject-4.0.0-py3-none-any.whl
ALLOW  sampleproject-4.0.0.tar.gz
```

## Operations

Prometheus metrics on `/metrics` (RED per route, cache hit ratio, policy
denials by rule, digest mismatches), liveness on `/healthz`, upstream
reachability on `/readyz`. Targets and alerts: [SLOS.md](SLOS.md). Failure
modes: [RUNBOOK.md](RUNBOOK.md).

Architecture: stdlib `net/http`; metadata cached in memory with TTL + ETag
revalidation; artifacts in a content-addressed store keyed by sha256, filled
once per digest (singleflight) and verified before publishing. No database.

## License

[Apache-2.0](LICENSE).
