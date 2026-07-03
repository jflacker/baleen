// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package cache is a content-addressed artifact store: files live under their
// sha256 digest, writes verify the digest before publishing, and concurrent
// fills of the same artifact collapse to one upstream fetch.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"golang.org/x/sync/singleflight"
)

// ErrNotFound reports a cache miss.
var ErrNotFound = errors.New("artifact not in cache")

// ErrDigestMismatch reports that written content did not hash to the expected
// digest; nothing is stored in that case.
var ErrDigestMismatch = errors.New("artifact digest mismatch")

// digestPattern is what path construction trusts. Digests arrive from
// upstream metadata, so they are validated before touching the filesystem.
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validateDigest(sha256hex string) error {
	if !digestPattern.MatchString(sha256hex) {
		return fmt.Errorf("invalid sha256 digest %q", sha256hex)
	}
	return nil
}

// Store is a content-addressed artifact store rooted at a directory.
type Store struct {
	dir   string
	group singleflight.Group
}

// New creates (if needed) and opens a store rooted at dir.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "tmp"), 0o750); err != nil {
		return nil, fmt.Errorf("creating cache dir: %w", err)
	}
	return &Store{dir: dir}, nil
}

func (s *Store) path(sha string) string {
	return filepath.Join(s.dir, "sha256", sha[:2], sha)
}

// Get opens the artifact with the given sha256 hex digest.
func (s *Store) Get(sha256hex string) (io.ReadCloser, int64, error) {
	if err := validateDigest(sha256hex); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(s.path(sha256hex))
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// Put streams r into the store, verifying it hashes to sha256hex before the
// atomic rename that publishes it. On mismatch nothing is stored.
func (s *Store) Put(sha256hex string, r io.Reader) (int64, error) {
	if err := validateDigest(sha256hex); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Join(s.dir, "tmp"), "put-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after successful rename

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("writing artifact: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha256hex {
		return 0, fmt.Errorf("%w: got %s, want %s", ErrDigestMismatch, got, sha256hex)
	}
	dst := s.path(sha256hex)
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return 0, err
	}
	return n, nil
}

// GetOrFill returns the artifact, filling the cache via fill on miss.
// Concurrent callers for the same digest share one fill. hit reports whether
// the artifact was already cached.
func (s *Store) GetOrFill(ctx context.Context, sha256hex string, fill func(context.Context) (io.ReadCloser, error)) (io.ReadCloser, int64, bool, error) {
	if rc, size, err := s.Get(sha256hex); err == nil {
		return rc, size, true, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, 0, false, err
	}

	_, err, _ := s.group.Do(sha256hex, func() (any, error) {
		if _, _, err := s.Get(sha256hex); err == nil {
			return nil, nil
		}
		src, err := fill(ctx)
		if err != nil {
			return nil, err
		}
		defer func() { _ = src.Close() }()
		_, err = s.Put(sha256hex, src)
		return nil, err
	})
	if err != nil {
		return nil, 0, false, err
	}
	rc, size, err := s.Get(sha256hex)
	return rc, size, false, err
}
