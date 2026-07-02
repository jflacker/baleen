// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package provenance

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

// Captured fixture facts: testdata/provenance.json is the real PEP 740
// provenance PyPI serves for this file, captured from the Integrity API.
const (
	fixtureProject  = "sigstore"
	fixtureVersion  = "4.3.0"
	fixtureFilename = "sigstore-4.3.0.tar.gz"
	fixtureSHA256   = "3c4b566bddfcc53e73d3adc06acf4311d72be0d907a167133abdc815a472a59b"
	fixtureSAN      = "https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v4.3.0"
	fixtureIssuer   = "https://token.actions.githubusercontent.com"
)

func fixtureVerifier(t *testing.T) *Verifier {
	t.Helper()
	prov, err := os.ReadFile("testdata/provenance.json")
	if err != nil {
		t.Fatalf("read provenance fixture: %v", err)
	}
	trustedRoot, err := os.ReadFile("testdata/trusted-root-public-good.json")
	if err != nil {
		t.Fatalf("read trusted root: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "/integrity/" + fixtureProject + "/" + fixtureVersion + "/" + fixtureFilename + "/provenance"
		if r.URL.Path != want {
			t.Errorf("integrity path = %q, want %q", r.URL.Path, want)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.integrity.v1+json")
		_, _ = w.Write(prov)
	}))
	t.Cleanup(srv.Close)
	v, err := NewVerifier(srv.URL, WithTrustedRootJSON(trustedRoot))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func fixtureFileContext() policy.FileContext {
	return policy.FileContext{
		Project: fixtureProject,
		Version: fixtureVersion,
		File: index.File{
			Filename: fixtureFilename,
			Hashes:   map[string]string{"sha256": fixtureSHA256},
		},
	}
}

func TestVerifyRealAttestation(t *testing.T) {
	v := fixtureVerifier(t)
	pol := policy.AttestationPolicy{Identity: fixtureSAN, Issuer: fixtureIssuer}
	if err := v.Verify(t.Context(), fixtureFileContext(), pol); err != nil {
		t.Fatalf("Verify should succeed with the true identity: %v", err)
	}
}

func TestVerifyWrongIdentityFails(t *testing.T) {
	v := fixtureVerifier(t)
	pol := policy.AttestationPolicy{
		Identity: "https://github.com/attacker/evil/.github/workflows/release.yml@refs/heads/main",
		Issuer:   fixtureIssuer,
	}
	if err := v.Verify(t.Context(), fixtureFileContext(), pol); err == nil {
		t.Fatal("Verify must fail for a mismatched identity")
	}
}

func TestVerifyWrongDigestFails(t *testing.T) {
	v := fixtureVerifier(t)
	fc := fixtureFileContext()
	fc.File.Hashes["sha256"] = strings.Repeat("ab", 32) // wrong artifact digest
	pol := policy.AttestationPolicy{Identity: fixtureSAN, Issuer: fixtureIssuer}
	if err := v.Verify(t.Context(), fc, pol); err == nil {
		t.Fatal("Verify must bind the attestation to the artifact digest")
	}
}

func TestVerifyNoAttestations(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	v, _ := NewVerifier(srv.URL)
	pol := policy.AttestationPolicy{Identity: fixtureSAN, Issuer: fixtureIssuer}
	if err := v.Verify(t.Context(), fixtureFileContext(), pol); err == nil {
		t.Fatal("Verify must fail when no provenance is published")
	}
}
