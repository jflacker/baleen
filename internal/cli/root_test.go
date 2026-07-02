// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRootHelpListsSubcommands(t *testing.T) {
	cmd := New()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("help should not error: %v", err)
	}
	if !strings.Contains(out.String(), "baleen") {
		t.Fatalf("help output missing tool name; got: %q", out.String())
	}
}

func TestVersionCommand(t *testing.T) {
	cmd := New()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("version should not error: %v", err)
	}
	if !strings.Contains(out.String(), "dev") {
		t.Fatalf("expected default version %q in output, got %q", "dev", out.String())
	}
}
