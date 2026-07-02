// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package cli

import (
	"github.com/spf13/cobra"
)

// Version is stamped by GoReleaser via ldflags.
var Version = "dev"

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the baleen version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.Println(Version)
			return nil
		},
	}
}
