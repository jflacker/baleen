// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package policy_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
	"github.com/jflacker/baleen/internal/provenance"
)

// Fixture facts — keep in sync with internal/provenance/provenance_test.go.
const (
	fixtureProject  = "sigstore"
	fixtureVersion  = "4.3.0"
	fixtureFilename = "sigstore-4.3.0.tar.gz"
	fixtureSHA256   = "3c4b566bddfcc53e73d3adc06acf4311d72be0d907a167133abdc815a472a59b"
	fixtureSAN      = "https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v4.3.0"
	fixtureIssuer   = "https://token.actions.githubusercontent.com"
)

func fixtureEngine(t *testing.T, identity string) *policy.Engine {
	t.Helper()
	prov, err := os.ReadFile("../provenance/testdata/provenance.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	trustedRoot, err := os.ReadFile("../provenance/testdata/trusted-root-public-good.json")
	if err != nil {
		t.Fatalf("read trusted root: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(prov)
	}))
	t.Cleanup(srv.Close)

	verifier, err := provenance.NewVerifier(srv.URL, provenance.WithTrustedRootJSON(trustedRoot))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	cfg := policy.Config{Attestations: map[string]policy.AttestationPolicy{
		fixtureProject: {Identity: identity, Issuer: fixtureIssuer},
	}}
	e, err := policy.NewEngine(cfg, verifier, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func fixtureFC() policy.FileContext {
	return policy.FileContext{
		Project: fixtureProject,
		Version: fixtureVersion,
		File: index.File{
			Filename: fixtureFilename,
			Hashes:   map[string]string{"sha256": fixtureSHA256},
		},
	}
}

func TestAttestationRuleAllowsVerifiedFile(t *testing.T) {
	e := fixtureEngine(t, fixtureSAN)
	if d := e.File(t.Context(), fixtureFC()); !d.Allow {
		t.Fatalf("verified file should pass: %+v", d)
	}
}

func TestAttestationRuleDeniesWrongIdentity(t *testing.T) {
	e := fixtureEngine(t, "https://github.com/attacker/evil/.github/workflows/x.yml@refs/heads/main")
	d := e.File(t.Context(), fixtureFC())
	if d.Allow || d.Rule != "attestation" {
		t.Fatalf("wrong identity should deny with attestation rule: %+v", d)
	}
}

func TestAttestationRuleIgnoresUnconfiguredProjects(t *testing.T) {
	e := fixtureEngine(t, fixtureSAN)
	fc := policy.FileContext{
		Project: "other-project", Version: "1.0",
		File: index.File{Filename: "other_project-1.0.tar.gz"},
	}
	if d := e.File(t.Context(), fc); !d.Allow {
		t.Fatalf("unconfigured project must not require attestations: %+v", d)
	}
}

func TestAttestationRuleFailsClosedWithoutVersion(t *testing.T) {
	e := fixtureEngine(t, fixtureSAN)
	fc := fixtureFC()
	fc.Version = ""
	if d := e.File(t.Context(), fc); d.Allow {
		t.Fatal("missing version must fail closed for attestation-required projects")
	}
}
