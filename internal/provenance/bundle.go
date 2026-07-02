// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package provenance

import (
	"encoding/json"
	"errors"
	"fmt"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"google.golang.org/protobuf/encoding/protojson"
)

// attestation is the PEP 740 attestation object. encoding/json base64-decodes
// the []byte fields automatically.
type attestation struct {
	Version              int `json:"version"`
	VerificationMaterial struct {
		Certificate         []byte            `json:"certificate"`
		TransparencyEntries []json.RawMessage `json:"transparency_entries"`
	} `json:"verification_material"`
	Envelope struct {
		Statement []byte `json:"statement"`
		Signature []byte `json:"signature"`
	} `json:"envelope"`
}

// provenanceDoc is the PEP 740 provenance object served by the Integrity API.
type provenanceDoc struct {
	AttestationBundles []struct {
		Attestations []attestation `json:"attestations"`
	} `json:"attestation_bundles"`
}

// toBundle reshapes a PEP 740 attestation into a Sigstore bundle: the same
// certificate, transparency entries, and DSSE envelope, in protobuf form.
func toBundle(a attestation) (*bundle.Bundle, error) {
	if len(a.VerificationMaterial.Certificate) == 0 || len(a.Envelope.Statement) == 0 || len(a.Envelope.Signature) == 0 {
		return nil, errors.New("attestation missing certificate, statement, or signature")
	}
	entries := make([]*protorekor.TransparencyLogEntry, 0, len(a.VerificationMaterial.TransparencyEntries))
	for _, raw := range a.VerificationMaterial.TransparencyEntries {
		var e protorekor.TransparencyLogEntry
		if err := protojson.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("parsing transparency entry: %w", err)
		}
		entries = append(entries, &e)
	}

	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: a.VerificationMaterial.Certificate},
			},
			TlogEntries: entries,
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				Payload:     a.Envelope.Statement,
				PayloadType: "application/vnd.in-toto+json",
				Signatures:  []*protodsse.Signature{{Sig: a.Envelope.Signature}},
			},
		},
	}
	return bundle.NewBundle(pb)
}
