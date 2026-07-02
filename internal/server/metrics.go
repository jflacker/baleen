// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Metrics holds baleen's Prometheus instruments on a private registry.
type Metrics struct {
	Registry *prometheus.Registry

	Requests         *prometheus.CounterVec
	Duration         *prometheus.HistogramVec
	CacheHits        prometheus.Counter
	CacheMisses      prometheus.Counter
	PolicyDenials    *prometheus.CounterVec
	DigestMismatches prometheus.Counter
}

// NewMetrics builds the registry and instruments.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	f := promauto.With(reg)
	return &Metrics{
		Registry: reg,
		Requests: f.NewCounterVec(prometheus.CounterOpts{
			Name: "baleen_http_requests_total", Help: "HTTP requests by route pattern, method, and status code.",
		}, []string{"route", "method", "code"}),
		Duration: f.NewHistogramVec(prometheus.HistogramOpts{
			Name: "baleen_http_request_duration_seconds", Help: "HTTP request latency by route pattern.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		CacheHits:   f.NewCounter(prometheus.CounterOpts{Name: "baleen_cache_hits_total", Help: "Artifact cache hits."}),
		CacheMisses: f.NewCounter(prometheus.CounterOpts{Name: "baleen_cache_misses_total", Help: "Artifact cache misses."}),
		PolicyDenials: f.NewCounterVec(prometheus.CounterOpts{
			Name: "baleen_policy_denials_total", Help: "Requests denied by policy, by rule.",
		}, []string{"rule"}),
		DigestMismatches: f.NewCounter(prometheus.CounterOpts{
			Name: "baleen_digest_mismatch_total", Help: "Artifacts whose content did not match the upstream digest.",
		}),
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// instrument records request count and latency labeled by the matched route
// pattern (r.Pattern), keeping label cardinality bounded.
func (m *Metrics) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		m.Requests.WithLabelValues(route, r.Method, strconv.Itoa(rec.status)).Inc()
		m.Duration.WithLabelValues(route).Observe(time.Since(start).Seconds())
	})
}
