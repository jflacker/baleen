// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

// fixtureUpstream serves the committed real PyPI fixture for sampleproject.
func fixtureUpstream(t *testing.T) http.Handler {
	t.Helper()
	fixture, err := os.ReadFile("../index/testdata/sampleproject.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /simple/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="sampleproject/">sampleproject</a>`))
	})
	mux.HandleFunc("GET /simple/sampleproject/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", index.JSONMediaType)
		_, _ = w.Write(fixture)
	})
	return mux
}

func TestSimpleProjectJSONFiltersAndRewrites(t *testing.T) {
	deps := newTestDeps(t, fixtureUpstream(t), policy.Config{})
	h := New(deps)

	req := httptest.NewRequest("GET", "/simple/sampleproject/", nil)
	req.Header.Set("Accept", index.JSONMediaType)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != index.JSONMediaType {
		t.Errorf("Content-Type = %q", ct)
	}
	var p index.Project
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("response not PEP 691 JSON: %v", err)
	}
	if len(p.Files) == 0 {
		t.Fatal("expected files in permissive-policy response")
	}
	for _, f := range p.Files {
		if !strings.HasPrefix(f.URL, "/files/sampleproject/") {
			t.Errorf("URL not rewritten: %q", f.URL)
		}
		if f.SHA256() == "" {
			t.Errorf("hashes dropped for %s", f.Filename)
		}
	}
}

func TestSimpleProjectQuarantineFiltersFiles(t *testing.T) {
	deps := newTestDeps(t, fixtureUpstream(t), policy.Config{
		MinReleaseAge: policy.Duration(1000000 * time.Hour), // everything is too young
	})
	h := New(deps)
	req := httptest.NewRequest("GET", "/simple/sampleproject/", nil)
	req.Header.Set("Accept", index.JSONMediaType)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var p index.Project
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if len(p.Files) != 0 {
		t.Fatalf("expected all files quarantined, got %d", len(p.Files))
	}
}

func TestSimpleProjectHTML(t *testing.T) {
	deps := newTestDeps(t, fixtureUpstream(t), policy.Config{})
	h := New(deps)
	req := httptest.NewRequest("GET", "/simple/sampleproject/", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `href="/files/sampleproject/`) || !strings.Contains(body, "#sha256=") {
		t.Fatalf("HTML missing rewritten hrefs:\n%s", body)
	}
}

func TestSimpleProjectDeniedByPolicy(t *testing.T) {
	deps := newTestDeps(t, fixtureUpstream(t), policy.Config{Deny: []string{"sampleproject"}})
	h := New(deps)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/simple/sampleproject/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	var d policy.Decision
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || d.Rule != "denylist" {
		t.Fatalf("403 body should name the rule; got %s (err %v)", rec.Body, err)
	}
}

func TestSimpleProjectNormalizationRedirect(t *testing.T) {
	deps := newTestDeps(t, fixtureUpstream(t), policy.Config{})
	h := New(deps)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/simple/SampleProject/", nil))
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/simple/sampleproject/" {
		t.Errorf("Location = %q", loc)
	}
}

func TestSimpleProjectUnknown404(t *testing.T) {
	deps := newTestDeps(t, fixtureUpstream(t), policy.Config{})
	h := New(deps)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/simple/no-such-thing/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestSimpleRootPassthrough(t *testing.T) {
	deps := newTestDeps(t, fixtureUpstream(t), policy.Config{})
	h := New(deps)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/simple/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sampleproject") {
		t.Fatalf("root passthrough failed: %d %s", rec.Code, rec.Body)
	}
}
