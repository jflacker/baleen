// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package index models the PyPI Simple API (PEP 503/691/700) and provides an
// upstream client with a TTL + ETag metadata cache.
package index

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var nameSeparators = regexp.MustCompile(`[-_.]+`)

// NormalizeName applies PEP 503 project-name normalization.
func NormalizeName(s string) string {
	return strings.ToLower(nameSeparators.ReplaceAllString(s, "-"))
}

// VersionFromFilename extracts the version from a wheel or sdist filename.
// Wheel names escape separators in the distribution segment (PEP 427), and
// sdists follow {name}-{version}.tar.gz (PEP 625), so the split is unambiguous.
func VersionFromFilename(filename string) (string, error) {
	switch {
	case strings.HasSuffix(filename, ".whl"):
		parts := strings.Split(strings.TrimSuffix(filename, ".whl"), "-")
		if len(parts) < 5 {
			return "", fmt.Errorf("malformed wheel filename %q", filename)
		}
		return parts[1], nil
	case strings.HasSuffix(filename, ".tar.gz"), strings.HasSuffix(filename, ".zip"):
		base := strings.TrimSuffix(strings.TrimSuffix(filename, ".tar.gz"), ".zip")
		i := strings.LastIndex(base, "-")
		if i <= 0 || i == len(base)-1 {
			return "", fmt.Errorf("malformed sdist filename %q", filename)
		}
		return base[i+1:], nil
	}
	return "", fmt.Errorf("unrecognized distribution filename %q", filename)
}

// Yanked models PEP 691's yanked field: false, true, or a reason string.
type Yanked struct {
	Value  bool
	Reason string
}

// UnmarshalJSON accepts a bool or a reason string (which implies yanked).
func (y *Yanked) UnmarshalJSON(b []byte) error {
	var v bool
	if err := json.Unmarshal(b, &v); err == nil {
		*y = Yanked{Value: v}
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*y = Yanked{Value: true, Reason: s}
		return nil
	}
	return fmt.Errorf("yanked: expected bool or string, got %s", b)
}

// MarshalJSON emits the reason string when present, else the bool.
func (y Yanked) MarshalJSON() ([]byte, error) {
	if y.Reason != "" {
		return json.Marshal(y.Reason)
	}
	return json.Marshal(y.Value)
}

// File is one distribution file in a PEP 691 project response.
type File struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython string            `json:"requires-python,omitempty"`
	Yanked         Yanked            `json:"yanked,omitzero"`
	UploadTime     time.Time         `json:"upload-time,omitzero"`
	Size           int64             `json:"size,omitempty"`
}

// SHA256 returns the file's sha256 hex digest, or "" when the upstream
// provided none.
func (f File) SHA256() string { return f.Hashes["sha256"] }

// Meta is the PEP 691 response meta block.
type Meta struct {
	APIVersion string `json:"api-version"`
}

// Project is a PEP 691 project detail response.
type Project struct {
	Meta     Meta     `json:"meta"`
	Name     string   `json:"name"`
	Files    []File   `json:"files"`
	Versions []string `json:"versions,omitempty"`
}
