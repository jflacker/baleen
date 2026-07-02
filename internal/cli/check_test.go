// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func checkUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/simple/demo/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		_, _ = fmt.Fprint(w, `{
		  "meta": {"api-version": "1.1"},
		  "name": "demo",
		  "files": [
		    {"filename": "demo-1.0.0.tar.gz", "url": "http://unused/x.tar.gz",
		     "hashes": {"sha256": "aa"}, "upload-time": "2020-01-01T00:00:00.000Z"},
		    {"filename": "demo-1.0.0-py3-none-any.whl", "url": "http://unused/x.whl",
		     "hashes": {"sha256": "bb"}, "upload-time": "2020-01-01T00:00:00.000Z", "yanked": "oops"},
		    {"filename": "demo-2.0.0.tar.gz", "url": "http://unused/y.tar.gz",
		     "hashes": {"sha256": "cc"}, "upload-time": "2020-01-01T00:00:00.000Z"}
		  ]
		}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeCheckConfig(t *testing.T, upstream string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "baleen.yaml")
	cfg := fmt.Sprintf("upstream: %s\ncache_dir: %s\n", upstream, filepath.Join(dir, "cache"))
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckReportsPerFileVerdicts(t *testing.T) {
	srv := checkUpstream(t)
	cfgPath := writeCheckConfig(t, srv.URL)

	cmd := New()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"check", "demo==1.0.0", "--config", cfgPath, "--json"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected non-nil error: one file is yanked")
	}

	var verdicts []struct {
		Filename string `json:"filename"`
		Allowed  bool   `json:"allowed"`
		Rule     string `json:"rule"`
	}
	if jerr := json.Unmarshal(out.Bytes(), &verdicts); jerr != nil {
		t.Fatalf("output not JSON: %v\n%s", jerr, out.String())
	}
	if len(verdicts) != 2 {
		t.Fatalf("verdicts = %d, want 2 (only the 1.0.0 files)", len(verdicts))
	}
	byName := map[string]bool{}
	for _, v := range verdicts {
		byName[v.Filename] = v.Allowed
	}
	if !byName["demo-1.0.0.tar.gz"] {
		t.Error("sdist should be allowed")
	}
	if byName["demo-1.0.0-py3-none-any.whl"] {
		t.Error("yanked wheel should be denied")
	}
}

func TestCheckAllAllowedExitsClean(t *testing.T) {
	srv := checkUpstream(t)
	cfgPath := writeCheckConfig(t, srv.URL)

	cmd := New()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"check", "demo==2.0.0", "--config", cfgPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("all-allowed check should succeed: %v\n%s", err, out.String())
	}
}

func TestCheckRejectsBadSpec(t *testing.T) {
	cmd := New()
	cmd.SetArgs([]string{"check", "demo-without-version"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for spec without ==")
	}
}
