// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package server is baleen's HTTP surface: the proxied Simple API, the
// artifact route, and the operational endpoints (metrics, health, readiness).
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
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
	mux.HandleFunc("GET /simple/{$}", s.handleSimpleRoot)
	mux.HandleFunc("GET /simple/{project}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/simple/"+url.PathEscape(r.PathValue("project"))+"/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /simple/{project}/{$}", s.handleSimpleProject)
	mux.HandleFunc("GET /files/{project}/{filename}", s.handleFile)
}

// deny writes a 403 with a JSON body naming the rule and reason, and counts it.
func (s *server) deny(w http.ResponseWriter, d policy.Decision) {
	s.Metrics.PolicyDenials.WithLabelValues(d.Rule).Inc()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(d) // best-effort error body
}

// handleReadyz reports readiness, memoizing the upstream check for 30s so
// probes don't hammer the upstream.
func (s *server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	s.readyMu.Lock()
	if time.Since(s.readyAt) > 30*time.Second {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		s.readyErr = s.Upstream.Ping(ctx)
		cancel()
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
