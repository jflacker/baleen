// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package config loads and validates baleen's YAML configuration file.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jflacker/baleen/internal/policy"
)

// Config is baleen's full configuration.
type Config struct {
	Upstream    string          `yaml:"upstream"`
	Listen      string          `yaml:"listen"`
	CacheDir    string          `yaml:"cache_dir"`
	MetadataTTL policy.Duration `yaml:"metadata_ttl"`
	Policy      policy.Config   `yaml:"policy"`
}

// Load reads path, rejecting unknown fields, and applies defaults.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // config path is operator-supplied by design
	if err != nil {
		return nil, fmt.Errorf("opening config: %w", err)
	}
	defer func() { _ = f.Close() }()

	var cfg Config
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	if cfg.Upstream == "" {
		cfg.Upstream = "https://pypi.org"
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.CacheDir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("resolving default cache dir: %w", err)
		}
		cfg.CacheDir = filepath.Join(base, "baleen")
	}
	if cfg.MetadataTTL == 0 {
		cfg.MetadataTTL = policy.Duration(5 * time.Minute)
	}
	return &cfg, nil
}
