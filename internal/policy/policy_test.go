// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package policy

import (
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jflacker/baleen/internal/index"
)

func fixedNow() time.Time {
	return time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
}

func engine(t *testing.T, cfg Config) *Engine {
	t.Helper()
	e, err := NewEngine(cfg, nil, fixedNow)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func TestConfigYAMLParsing(t *testing.T) {
	raw := `
allow: ["*"]
deny: ["evil-*"]
block_yanked: true
min_release_age: 72h
attestations:
  sampleproject:
    identity: https://github.com/pypa/sampleproject/.github/workflows/release.yml@refs/heads/main
    issuer: https://token.actions.githubusercontent.com
`
	var cfg Config
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if time.Duration(cfg.MinReleaseAge) != 72*time.Hour {
		t.Errorf("min_release_age = %v", cfg.MinReleaseAge)
	}
	if _, ok := cfg.Attestations["sampleproject"]; !ok {
		t.Error("attestations not parsed")
	}
}

func TestProjectAllowDeny(t *testing.T) {
	e := engine(t, Config{Allow: []string{"good-*", "sampleproject"}, Deny: []string{"good-but-banned"}})
	cases := []struct {
		project string
		allow   bool
		rule    string
	}{
		{"sampleproject", true, ""},
		{"good-thing", true, ""},
		{"good-but-banned", false, "denylist"},
		{"unlisted", false, "allowlist"},
	}
	for _, c := range cases {
		d := e.Project(t.Context(), c.project)
		if d.Allow != c.allow || (!c.allow && d.Rule != c.rule) {
			t.Errorf("Project(%q) = %+v, want allow=%v rule=%q", c.project, d, c.allow, c.rule)
		}
	}
}

func TestProjectEmptyAllowMeansAllowAll(t *testing.T) {
	e := engine(t, Config{Deny: []string{"evil"}})
	if d := e.Project(t.Context(), "anything"); !d.Allow {
		t.Errorf("empty allow list should allow all; got %+v", d)
	}
	if d := e.Project(t.Context(), "evil"); d.Allow {
		t.Error("deny list must still apply")
	}
}

func TestYankedRule(t *testing.T) {
	e := engine(t, Config{})
	fc := FileContext{Project: "p", Version: "1.0", File: index.File{
		Filename:   "p-1.0.tar.gz",
		Yanked:     index.Yanked{Value: true, Reason: "bad build"},
		UploadTime: fixedNow().Add(-100 * time.Hour),
	}}
	d := e.File(t.Context(), fc)
	if d.Allow || d.Rule != "yanked" {
		t.Errorf("yanked file should be denied; got %+v", d)
	}

	off := false
	e2 := engine(t, Config{BlockYanked: &off})
	if d := e2.File(t.Context(), fc); !d.Allow {
		t.Errorf("block_yanked: false should allow; got %+v", d)
	}
}

func TestMinReleaseAgeRule(t *testing.T) {
	e := engine(t, Config{MinReleaseAge: Duration(72 * time.Hour)})
	young := FileContext{Project: "p", Version: "1.0", File: index.File{
		Filename: "p-1.0.tar.gz", UploadTime: fixedNow().Add(-1 * time.Hour),
	}}
	if d := e.File(t.Context(), young); d.Allow || d.Rule != "min_release_age" {
		t.Errorf("young file should be quarantined; got %+v", d)
	}
	old := FileContext{Project: "p", Version: "1.0", File: index.File{
		Filename: "p-1.0.tar.gz", UploadTime: fixedNow().Add(-100 * time.Hour),
	}}
	if d := e.File(t.Context(), old); !d.Allow {
		t.Errorf("old file should pass; got %+v", d)
	}
	noTime := FileContext{Project: "p", Version: "1.0", File: index.File{Filename: "p-1.0.tar.gz"}}
	if d := e.File(t.Context(), noTime); d.Allow {
		t.Errorf("missing upload-time must fail closed when quarantine is on; got %+v", d)
	}
}

func TestNewEngineRejectsBadGlob(t *testing.T) {
	if _, err := NewEngine(Config{Allow: []string{"[unclosed"}}, nil, nil); err == nil {
		t.Fatal("expected error for malformed glob")
	}
}

func TestNewEngineRequiresVerifierWhenAttestationsConfigured(t *testing.T) {
	cfg := Config{Attestations: map[string]AttestationPolicy{"p": {Identity: "x", Issuer: "y"}}}
	if _, err := NewEngine(cfg, nil, nil); err == nil {
		t.Fatal("expected error: attestations configured without a verifier")
	}
}
