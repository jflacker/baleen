// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jflacker/baleen/internal/policy"
)

// artifactUpstream serves a one-project index whose file content is content
// (with correct sha256 in metadata) unless tamper is true.
func artifactUpstream(content string, tamper bool) http.Handler {
	sum := sha256.Sum256([]byte(content))
	sha := hex.EncodeToString(sum[:])
	metadata := fmt.Sprintf(`{
	  "meta": {"api-version": "1.1"},
	  "name": "demo",
	  "files": [{
	    "filename": "demo-1.0.0.tar.gz",
	    "url": "%%s/packages/demo-1.0.0.tar.gz",
	    "hashes": {"sha256": "%s"},
	    "upload-time": "2020-01-01T00:00:00.000Z"
	  }]
	}`, sha)

	mux := http.NewServeMux()
	var srvURL string
	mux.HandleFunc("GET /simple/demo/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		_, _ = fmt.Fprintf(w, metadata, srvURL)
	})
	mux.HandleFunc("GET /packages/demo-1.0.0.tar.gz", func(w http.ResponseWriter, _ *http.Request) {
		body := content
		if tamper {
			body = "TAMPERED " + content
		}
		_, _ = w.Write([]byte(body))
	})
	return &urlAware{mux: mux, setURL: func(u string) { srvURL = u }}
}

// urlAware lets the handler learn its own base URL (for absolute file links).
type urlAware struct {
	mux    *http.ServeMux
	setURL func(string)
	done   bool
}

func (u *urlAware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !u.done {
		u.setURL("http://" + r.Host)
		u.done = true
	}
	u.mux.ServeHTTP(w, r)
}

func TestFileServedAndCached(t *testing.T) {
	deps := newTestDeps(t, artifactUpstream("real package bytes", false), policy.Config{})
	h := New(deps)

	for i := range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/files/demo/demo-1.0.0.tar.gz", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status = %d, body %s", i, rec.Code, rec.Body)
		}
		if rec.Body.String() != "real package bytes" {
			t.Fatalf("request %d: wrong body %q", i, rec.Body)
		}
	}
}

func TestFileDigestMismatchIs502(t *testing.T) {
	deps := newTestDeps(t, artifactUpstream("real package bytes", true), policy.Config{})
	h := New(deps)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/files/demo/demo-1.0.0.tar.gz", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestFileUnknown404(t *testing.T) {
	deps := newTestDeps(t, artifactUpstream("x", false), policy.Config{})
	h := New(deps)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/files/demo/absent-9.9.9.tar.gz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestFileDeniedProject403(t *testing.T) {
	deps := newTestDeps(t, artifactUpstream("x", false), policy.Config{Deny: []string{"demo"}})
	h := New(deps)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/files/demo/demo-1.0.0.tar.gz", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}
