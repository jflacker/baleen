// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package provenance verifies PEP 740 attestations from a package index's
// Integrity API against a required Trusted Publisher identity, using
// sigstore-go for signature, transparency-log, and digest verification.
package provenance

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	sgverify "github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

// Verifier checks PEP 740 provenance for files served from one upstream index.
type Verifier struct {
	base *url.URL
	hc   *http.Client

	pinnedRoot []byte
	rootOnce   sync.Once
	material   root.TrustedMaterial
	rootErr    error
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithHTTPClient replaces the default HTTP client.
func WithHTTPClient(hc *http.Client) Option { return func(v *Verifier) { v.hc = hc } }

// WithTrustedRootJSON pins a trusted root (tests / air-gapped use). Without
// it, the public-good root is fetched over TUF on first use.
func WithTrustedRootJSON(b []byte) Option { return func(v *Verifier) { v.pinnedRoot = b } }

// NewVerifier builds a Verifier for the Integrity API at {upstream}/integrity.
func NewVerifier(upstream string, opts ...Option) (*Verifier, error) {
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, fmt.Errorf("parsing upstream URL %q: %w", upstream, err)
	}
	v := &Verifier{base: u, hc: &http.Client{Timeout: 30 * time.Second}}
	for _, o := range opts {
		o(v)
	}
	return v, nil
}

// Verify implements policy.AttestationVerifier: it fetches the file's PEP 740
// provenance and requires at least one attestation to verify against the
// policy identity and the file's sha256 digest.
func (v *Verifier) Verify(ctx context.Context, fc policy.FileContext, pol policy.AttestationPolicy) error {
	sha := fc.File.SHA256()
	if sha == "" {
		return errors.New("file has no sha256 digest to bind the attestation to")
	}
	digest, err := hex.DecodeString(sha)
	if err != nil {
		return fmt.Errorf("decoding sha256 %q: %w", sha, err)
	}

	doc, err := v.fetch(ctx, fc)
	if err != nil {
		return err
	}

	material, err := v.trustedMaterial()
	if err != nil {
		return fmt.Errorf("loading trusted material: %w", err)
	}
	certID, err := sgverify.NewShortCertificateIdentity(pol.Issuer, "", pol.Identity, pol.IdentityRegexp)
	if err != nil {
		return fmt.Errorf("building identity policy: %w", err)
	}
	verifier, err := sgverify.NewVerifier(material, sgverify.WithObserverTimestamps(1), sgverify.WithTransparencyLog(1))
	if err != nil {
		return fmt.Errorf("building verifier: %w", err)
	}
	vpolicy := sgverify.NewPolicy(sgverify.WithArtifactDigest("sha256", digest), sgverify.WithCertificateIdentity(certID))

	var verifyErrs []error
	for _, ab := range doc.AttestationBundles {
		for _, a := range ab.Attestations {
			b, berr := toBundle(a)
			if berr != nil {
				verifyErrs = append(verifyErrs, berr)
				continue
			}
			if _, verr := verifier.Verify(b, vpolicy); verr == nil {
				return nil
			} else { //nolint:revive // collecting errors from the failure branch
				verifyErrs = append(verifyErrs, verr)
			}
		}
	}
	if len(verifyErrs) == 0 {
		return fmt.Errorf("no attestations published for %s %s", fc.Project, fc.File.Filename)
	}
	return fmt.Errorf("no attestation verified: %w", errors.Join(verifyErrs...))
}

func (v *Verifier) fetch(ctx context.Context, fc policy.FileContext) (*provenanceDoc, error) {
	if fc.Version == "" {
		return nil, errors.New("cannot determine release version for provenance lookup")
	}
	u := v.base.JoinPath("integrity", index.NormalizeName(fc.Project), fc.Version, fc.File.Filename, "provenance")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.pypi.integrity.v1+json")
	resp, err := v.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching provenance: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("no attestations published for %s %s", fc.Project, fc.File.Filename)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("integrity API status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, err
	}
	var doc provenanceDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parsing provenance document: %w", err)
	}
	return &doc, nil
}

// trustedMaterial resolves the pinned or TUF-fetched trusted root once.
func (v *Verifier) trustedMaterial() (root.TrustedMaterial, error) {
	v.rootOnce.Do(func() {
		if len(v.pinnedRoot) > 0 {
			tr, err := root.NewTrustedRootFromJSON(v.pinnedRoot)
			if err != nil {
				v.rootErr = err
				return
			}
			v.material = root.TrustedMaterialCollection{tr}
			return
		}
		client, err := tuf.New(tuf.DefaultOptions())
		if err != nil {
			v.rootErr = fmt.Errorf("initializing TUF client: %w", err)
			return
		}
		trustedRootJSON, err := client.GetTarget("trusted_root.json")
		if err != nil {
			v.rootErr = fmt.Errorf("fetching trusted_root.json over TUF: %w", err)
			return
		}
		tr, err := root.NewTrustedRootFromJSON(trustedRootJSON)
		if err != nil {
			v.rootErr = err
			return
		}
		v.material = root.TrustedMaterialCollection{tr}
	})
	return v.material, v.rootErr
}
