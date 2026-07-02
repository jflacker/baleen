// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Package cli wires the baleen commands: a policy-enforcing PyPI proxy server
// (serve), a one-shot policy evaluator (check), and version.
package cli

import (
	"log/slog"
	"os"

	"github.com/chainguard-dev/clog"
	"github.com/spf13/cobra"
)

// New builds the root baleen command with all subcommands attached.
func New() *cobra.Command {
	var verbose bool

	cmd := &cobra.Command{
		Use:           "baleen",
		Short:         "A policy-enforcing PyPI package index proxy",
		Long:          "baleen sits between pip and an upstream package index and only serves artifacts that pass policy: quarantine new releases, block yanked files, enforce allow/deny lists, and verify PEP 740 / Sigstore attestations.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			level := slog.LevelInfo
			if verbose {
				level = slog.LevelDebug
			}
			logger := clog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
			cmd.SetContext(clog.WithLogger(cmd.Context(), logger))
			return nil
		},
	}
	cmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
	cmd.AddCommand(newVersionCmd(), newServeCmd(), newCheckCmd())
	return cmd
}
