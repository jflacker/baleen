// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "baleen.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(write(t, "{}"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upstream != "https://pypi.org" || cfg.Listen != ":8080" {
		t.Errorf("defaults wrong: %+v", cfg)
	}
	if cfg.CacheDir == "" {
		t.Error("cache_dir default empty")
	}
	if time.Duration(cfg.MetadataTTL) != 5*time.Minute {
		t.Errorf("metadata_ttl default = %v", cfg.MetadataTTL)
	}
}

func TestLoadFullConfig(t *testing.T) {
	cfg, err := Load(write(t, `
upstream: https://pypi.example.com
listen: 127.0.0.1:9999
cache_dir: /tmp/baleen-test
metadata_ttl: 30s
policy:
  deny: ["evil-*"]
  min_release_age: 48h
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upstream != "https://pypi.example.com" || len(cfg.Policy.Deny) != 1 {
		t.Errorf("parsed config wrong: %+v", cfg)
	}
	if time.Duration(cfg.Policy.MinReleaseAge) != 48*time.Hour {
		t.Errorf("policy.min_release_age = %v", cfg.Policy.MinReleaseAge)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	if _, err := Load(write(t, "upstraem: typo\n")); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load("/nonexistent/baleen.yaml"); err == nil {
		t.Fatal("expected error for missing file")
	}
}
