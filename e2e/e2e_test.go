//go:build e2e

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package e2e drives the compiled baleen binary with a real pip client
// against the live PyPI upstream: an old, policy-clean release must install
// through the proxy, and a quarantine window must block what pip can
// otherwise fetch.
package e2e

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// baleenBin is built once in TestMain so tests exec the real binary directly
// (killing a `go run` wrapper would orphan the server and leak its stderr).
var baleenBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "baleen-e2e-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	baleenBin = filepath.Join(dir, "baleen")
	if out, err := exec.Command("go", "build", "-o", baleenBin, "../cmd/baleen").CombinedOutput(); err != nil { //nolint:gosec // test-only
		fmt.Fprintf(os.Stderr, "building baleen: %v\n%s", err, out)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func startBaleen(t *testing.T, policyBlock string) string {
	t.Helper()
	addr := freePort(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "baleen.yaml")
	cfg := fmt.Sprintf("listen: %s\ncache_dir: %s\n%s", addr, filepath.Join(dir, "cache"), policyBlock)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(baleenBin, "serve", "--config", cfgPath) //nolint:gosec // test-only: controlled args
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			resp.Body.Close()
			return addr
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("baleen never became healthy")
	return ""
}

func TestPipDownloadThroughBaleen(t *testing.T) {
	addr := startBaleen(t, "")
	dest := t.TempDir()
	out, err := exec.Command("python3", "-m", "pip", "download", "--no-deps", //nolint:gosec // test-only: controlled args
		"--index-url", "http://"+addr+"/simple/",
		"--dest", dest, "sampleproject==4.0.0").CombinedOutput()
	if err != nil {
		t.Fatalf("pip download failed: %v\n%s", err, out)
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) == 0 {
		t.Fatalf("pip downloaded nothing; output:\n%s", out)
	}
}

func TestQuarantineBlocksThroughPip(t *testing.T) {
	// A ~120-year window quarantines every release ever published.
	addr := startBaleen(t, "policy:\n  min_release_age: 1051200h\n")
	out, err := exec.Command("python3", "-m", "pip", "download", "--no-deps", //nolint:gosec // test-only: controlled args
		"--index-url", "http://"+addr+"/simple/",
		"--dest", t.TempDir(), "sampleproject==4.0.0").CombinedOutput()
	if err == nil {
		t.Fatalf("pip should find no installable files under total quarantine; output:\n%s", out)
	}
	if !strings.Contains(string(out), "No matching distribution") && !strings.Contains(string(out), "Could not find a version") {
		t.Fatalf("expected pip resolution failure, got:\n%s", out)
	}
}
