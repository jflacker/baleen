// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestPutThenGetRoundTrip(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	body := "hello artifact"
	n, err := s.Put(sum(body), strings.NewReader(body))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if n != int64(len(body)) {
		t.Errorf("Put size = %d, want %d", n, len(body))
	}
	rc, size, err := s.Get(sum(body))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer func() { _ = rc.Close() }()
	got, _ := io.ReadAll(rc)
	if string(got) != body || size != int64(len(body)) {
		t.Errorf("Get = %q (%d bytes), want %q", got, size, body)
	}
}

func TestPutRejectsDigestMismatch(t *testing.T) {
	s, _ := New(t.TempDir())
	_, err := s.Put(sum("expected"), strings.NewReader("tampered"))
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("err = %v, want ErrDigestMismatch", err)
	}
	if _, _, err := s.Get(sum("expected")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mismatched artifact must not be stored; Get err = %v", err)
	}
}

func TestGetMissing(t *testing.T) {
	s, _ := New(t.TempDir())
	if _, _, err := s.Get(sum("nope")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestGetOrFillSingleflight(t *testing.T) {
	s, _ := New(t.TempDir())
	body := "shared artifact"
	var fills atomic.Int32

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rc, _, _, err := s.GetOrFill(t.Context(), sum(body), func(_ context.Context) (io.ReadCloser, error) {
				fills.Add(1)
				return io.NopCloser(strings.NewReader(body)), nil
			})
			if err != nil {
				t.Errorf("GetOrFill: %v", err)
				return
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if string(got) != body {
				t.Errorf("GetOrFill body = %q", got)
			}
		}()
	}
	wg.Wait()
	if got := fills.Load(); got != 1 {
		t.Fatalf("fills = %d, want 1", got)
	}
}

func TestRejectsInvalidDigest(t *testing.T) {
	s, _ := New(t.TempDir())
	for _, bad := range []string{"", "a", "../../../../etc/passwd", strings.Repeat("Z", 64)} {
		if _, _, err := s.Get(bad); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%q) must reject invalid digest, got %v", bad, err)
		}
		if _, err := s.Put(bad, strings.NewReader("x")); err == nil {
			t.Errorf("Put(%q) must reject invalid digest", bad)
		}
	}
}
