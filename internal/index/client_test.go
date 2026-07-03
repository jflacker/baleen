// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package index

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	fixture, err := os.ReadFile("testdata/sampleproject.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /simple/sampleproject/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"abc123"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"abc123"`)
		w.Header().Set("Content-Type", JSONMediaType)
		_, _ = w.Write(fixture)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestProjectParsesRealFixture(t *testing.T) {
	srv := fixtureServer(t)
	c, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	res, err := c.Project(t.Context(), "SampleProject", "")
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if res.NotModified || res.Project == nil {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.ETag != `"abc123"` {
		t.Errorf("ETag = %q", res.ETag)
	}
	if len(res.Project.Files) == 0 {
		t.Fatal("no files parsed from real fixture")
	}
	for _, f := range res.Project.Files {
		if f.SHA256() == "" {
			t.Errorf("file %s missing sha256", f.Filename)
		}
	}
}

func TestProjectNotModified(t *testing.T) {
	srv := fixtureServer(t)
	c, _ := NewClient(srv.URL)
	res, err := c.Project(t.Context(), "sampleproject", `"abc123"`)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if !res.NotModified {
		t.Fatal("expected NotModified")
	}
}

func TestProjectNotFound(t *testing.T) {
	srv := fixtureServer(t)
	c, _ := NewClient(srv.URL)
	_, err := c.Project(t.Context(), "no-such-project", "")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestRetryOn503HonorsRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", JSONMediaType)
		_, _ = io.WriteString(w, `{"meta":{"api-version":"1.1"},"name":"x","files":[]}`)
	}))
	t.Cleanup(srv.Close)
	c, _ := NewClient(srv.URL)
	if _, err := c.Project(t.Context(), "x", ""); err != nil {
		t.Fatalf("Project after retries: %v", err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("upstream calls = %d, want 3", got)
	}
}

func TestRetryDelayCapsRetryAfter(t *testing.T) {
	cases := []struct {
		attempt    int
		retryAfter string
		want       time.Duration
	}{
		{0, "", 200 * time.Millisecond},
		{2, "", 800 * time.Millisecond},
		{0, "2", 2 * time.Second},
		{0, "9999", maxRetryDelay}, // hostile Retry-After must not pin the goroutine
		{0, "junk", 200 * time.Millisecond},
	}
	for _, c := range cases {
		if got := retryDelay(c.attempt, c.retryAfter); got != c.want {
			t.Errorf("retryDelay(%d, %q) = %v, want %v", c.attempt, c.retryAfter, got, c.want)
		}
	}
}
