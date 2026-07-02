// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package policy decides which projects and files baleen may serve. Rules are
// pure functions evaluated in order; the first denial wins.
package policy

import (
	"context"
	"errors"
	"fmt"
	"path"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jflacker/baleen/internal/index"
)

// FileContext is everything a rule may consult about one candidate file.
type FileContext struct {
	Project string // PEP 503 normalized
	Version string // may be "" when unparseable from the filename
	File    index.File
}

// Decision is a rule verdict. Rule and Reason are set only on denial.
type Decision struct {
	Allow  bool   `json:"allowed"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Allowed is the zero-friction allow decision.
var Allowed = Decision{Allow: true}

func deny(rule, reason string) Decision { return Decision{Rule: rule, Reason: reason} }

// Duration is a time.Duration that unmarshals from YAML strings like "72h".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("parsing duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// AttestationPolicy names the Trusted Publisher identity a project's PEP 740
// attestations must verify against.
type AttestationPolicy struct {
	Identity       string `yaml:"identity"`
	IdentityRegexp string `yaml:"identity_regexp"`
	Issuer         string `yaml:"issuer"`
}

// Config is the policy block of baleen's configuration file.
type Config struct {
	Allow         []string                     `yaml:"allow"`
	Deny          []string                     `yaml:"deny"`
	BlockYanked   *bool                        `yaml:"block_yanked"`
	MinReleaseAge Duration                     `yaml:"min_release_age"`
	Attestations  map[string]AttestationPolicy `yaml:"attestations"`
}

// AttestationVerifier verifies a file's PEP 740 provenance against a policy.
// Implemented by the provenance package; an interface here keeps policy free
// of Sigstore dependencies.
type AttestationVerifier interface {
	Verify(ctx context.Context, fc FileContext, pol AttestationPolicy) error
}

type fileRule interface {
	evaluate(ctx context.Context, fc FileContext) Decision
}

// Engine evaluates project- and file-level policy.
type Engine struct {
	allow, deny []string
	fileRules   []fileRule
}

// NewEngine validates cfg and builds the rule chain. verifier may be nil only
// when no attestation policies are configured. now defaults to time.Now.
func NewEngine(cfg Config, verifier AttestationVerifier, now func() time.Time) (*Engine, error) {
	if now == nil {
		now = time.Now
	}
	for _, pattern := range append(append([]string{}, cfg.Allow...), cfg.Deny...) {
		if _, err := path.Match(pattern, "probe"); err != nil {
			return nil, fmt.Errorf("invalid glob %q: %w", pattern, err)
		}
	}
	e := &Engine{allow: cfg.Allow, deny: cfg.Deny}

	blockYanked := cfg.BlockYanked == nil || *cfg.BlockYanked
	if blockYanked {
		e.fileRules = append(e.fileRules, yankedRule{})
	}
	if cfg.MinReleaseAge > 0 {
		e.fileRules = append(e.fileRules, minAgeRule{minAge: time.Duration(cfg.MinReleaseAge), now: now})
	}
	if len(cfg.Attestations) > 0 {
		if verifier == nil {
			return nil, errors.New("attestation policies configured but no verifier available")
		}
		normalized := make(map[string]AttestationPolicy, len(cfg.Attestations))
		for name, pol := range cfg.Attestations {
			normalized[index.NormalizeName(name)] = pol
		}
		e.fileRules = append(e.fileRules, attestationRule{policies: normalized, verifier: verifier})
	}
	return e, nil
}

// Project applies the deny list, then the allow list (empty = allow all).
func (e *Engine) Project(_ context.Context, project string) Decision {
	p := index.NormalizeName(project)
	for _, pattern := range e.deny {
		if ok, _ := path.Match(pattern, p); ok {
			return deny("denylist", fmt.Sprintf("project %q matches deny pattern %q", p, pattern))
		}
	}
	if len(e.allow) == 0 {
		return Allowed
	}
	for _, pattern := range e.allow {
		if ok, _ := path.Match(pattern, p); ok {
			return Allowed
		}
	}
	return deny("allowlist", fmt.Sprintf("project %q matches no allow pattern", p))
}

// File runs the file rules in order; the first denial wins.
func (e *Engine) File(ctx context.Context, fc FileContext) Decision {
	for _, r := range e.fileRules {
		if d := r.evaluate(ctx, fc); !d.Allow {
			return d
		}
	}
	return Allowed
}
