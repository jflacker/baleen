// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jflacker/baleen/internal/config"
	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

type verdict struct {
	Filename string `json:"filename"`
	Allowed  bool   `json:"allowed"`
	Rule     string `json:"rule,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func newCheckCmd() *cobra.Command {
	var configPath string
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "check <project>==<version>",
		Short: "Evaluate policy for one release without serving",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			project, version, ok := strings.Cut(args[0], "==")
			if !ok || project == "" || version == "" {
				return fmt.Errorf("argument must be <project>==<version>, got %q", args[0])
			}
			project = index.NormalizeName(project)

			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			deps, err := buildDeps(cfg)
			if err != nil {
				return err
			}
			ctx := cmd.Context()

			if d := deps.Engine.Project(ctx, project); !d.Allow {
				return fmt.Errorf("project denied by %s: %s", d.Rule, d.Reason)
			}
			proj, err := deps.Meta.Project(ctx, project)
			if err != nil {
				return err
			}

			var verdicts []verdict
			denied := 0
			for _, f := range proj.Files {
				v, verr := index.VersionFromFilename(f.Filename)
				if verr != nil || v != version {
					continue
				}
				d := deps.Engine.File(ctx, policy.FileContext{Project: project, Version: version, File: f})
				verdicts = append(verdicts, verdict{Filename: f.Filename, Allowed: d.Allow, Rule: d.Rule, Reason: d.Reason})
				if !d.Allow {
					denied++
				}
			}
			if len(verdicts) == 0 {
				return fmt.Errorf("no files found for %s==%s", project, version)
			}

			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(verdicts); err != nil {
					return err
				}
			} else {
				for _, v := range verdicts {
					if v.Allowed {
						cmd.Printf("ALLOW  %s\n", v.Filename)
					} else {
						cmd.Printf("DENY   %s  [%s] %s\n", v.Filename, v.Rule, v.Reason)
					}
				}
			}
			if denied > 0 {
				return fmt.Errorf("policy denied %d of %d files", denied, len(verdicts))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "baleen.yaml", "path to config file")
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit JSON verdicts")
	return cmd
}
