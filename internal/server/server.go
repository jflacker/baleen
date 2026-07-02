// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package server is baleen's HTTP surface: the proxied Simple API, the
// artifact route, and the operational endpoints (metrics, health, readiness).
package server

import (
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/jflacker/baleen/internal/cache"
	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

// Deps are the wired components the server serves from.
type Deps struct {
	Upstream *index.Client
	Meta     *index.MetaCache
	Store    *cache.Store
	Engine   *policy.Engine
	Metrics  *Metrics
}

type server struct {
	Deps

	readyMu  sync.Mutex
	readyAt  time.Time
	readyErr error
}

// New assembles the baleen handler.
func New(d Deps) http.Handler {
	s := &server{Deps: d}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.Handle("GET /metrics", promhttp.HandlerFor(d.Metrics.Registry, promhttp.HandlerOpts{}))
	s.routes(mux)
	return d.Metrics.instrument(mux)
}

// routes registers the proxy endpoints.
func (s *server) routes(mux *http.ServeMux) {
	_ = mux
}

// handleReadyz reports readiness, memoizing the upstream check for 30s so
// probes don't hammer the upstream.
func (s *server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	s.readyMu.Lock()
	if time.Since(s.readyAt) > 30*time.Second {
		s.readyErr = s.Upstream.Ping(r.Context())
		s.readyAt = time.Now()
	}
	err := s.readyErr
	s.readyMu.Unlock()

	if err != nil {
		http.Error(w, "upstream unreachable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}
