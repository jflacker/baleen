// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package index

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func countingFixtureServer(t *testing.T, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	fixture, err := os.ReadFile("testdata/sampleproject.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Type", JSONMediaType)
		_, _ = w.Write(fixture)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMetaCacheServesFreshFromMemory(t *testing.T) {
	var calls atomic.Int32
	srv := countingFixtureServer(t, &calls)
	c, _ := NewClient(srv.URL)
	m := NewMetaCache(c, time.Hour)

	for range 3 {
		if _, err := m.Project(t.Context(), "sampleproject"); err != nil {
			t.Fatalf("Project: %v", err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
}

func TestMetaCacheRevalidatesWithETag(t *testing.T) {
	var calls atomic.Int32
	srv := countingFixtureServer(t, &calls)
	c, _ := NewClient(srv.URL)
	m := NewMetaCache(c, 1*time.Millisecond)

	if _, err := m.Project(t.Context(), "sampleproject"); err != nil {
		t.Fatalf("first: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	p, err := m.Project(t.Context(), "sampleproject")
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if len(p.Files) == 0 {
		t.Fatal("revalidated entry lost its files")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2 (initial + 304 revalidation)", got)
	}
}

func TestMetaCacheSingleflight(t *testing.T) {
	var calls atomic.Int32
	srv := countingFixtureServer(t, &calls)
	c, _ := NewClient(srv.URL)
	m := NewMetaCache(c, time.Hour)

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = m.Project(t.Context(), "sampleproject")
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 (singleflight)", got)
	}
}
