// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jflacker/baleen/internal/cache"
	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

// newTestDeps wires real components against the given upstream handler.
func newTestDeps(t *testing.T, upstream http.Handler, pcfg policy.Config) Deps {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)
	client, err := index.NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	engine, err := policy.NewEngine(pcfg, nil, func() time.Time {
		return time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return Deps{
		Upstream: client,
		Meta:     index.NewMetaCache(client, time.Hour),
		Store:    store,
		Engine:   engine,
		Metrics:  NewMetrics(),
	}
}

func TestHealthz(t *testing.T) {
	h := New(newTestDeps(t, http.NotFoundHandler(), policy.Config{}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}
}

func TestReadyzReflectsUpstream(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := New(newTestDeps(t, up, policy.Config{}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("readyz = %d, want 200", rec.Code)
	}
}

func TestMetricsEndpointExposesRequestCounts(t *testing.T) {
	h := New(newTestDeps(t, http.NotFoundHandler(), policy.Config{}))
	// Generate one instrumented request first.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), "baleen_http_requests_total") {
		t.Fatalf("metrics output missing request counter:\n%s", body)
	}
}
