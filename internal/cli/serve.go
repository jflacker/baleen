// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package cli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/spf13/cobra"

	"github.com/jflacker/baleen/internal/cache"
	"github.com/jflacker/baleen/internal/config"
	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
	"github.com/jflacker/baleen/internal/provenance"
	"github.com/jflacker/baleen/internal/server"
)

func newServeCmd() *cobra.Command {
	var configPath, listen string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the policy-enforcing proxy server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			log := clog.FromContext(ctx)

			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			if listen != "" {
				cfg.Listen = listen
			}

			deps, err := buildDeps(cfg)
			if err != nil {
				return err
			}

			srv := &http.Server{
				Addr:              cfg.Listen,
				Handler:           server.New(deps),
				ReadHeaderTimeout: 5 * time.Second,
				IdleTimeout:       120 * time.Second,
				// WithoutCancel keeps context values (the clog logger) flowing to
				// handlers without tying in-flight requests to the signal context,
				// which would abort them the instant shutdown begins instead of
				// letting Shutdown drain them.
				BaseContext: func(_ net.Listener) context.Context { return context.WithoutCancel(ctx) },
			}

			errCh := make(chan error, 1)
			go func() { errCh <- srv.ListenAndServe() }()
			log.Infof("baleen serving on %s (upstream %s)", cfg.Listen, cfg.Upstream)

			select {
			case err := <-errCh:
				return err
			case <-ctx.Done():
			}

			log.Info("shutting down")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutdownCtx); err != nil {
				return err
			}
			if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "baleen.yaml", "path to config file")
	cmd.Flags().StringVar(&listen, "listen", "", "listen address (overrides config)")
	return cmd
}

// buildDeps wires the server's components from config. The check command
// reuses it.
func buildDeps(cfg *config.Config) (server.Deps, error) {
	client, err := index.NewClient(cfg.Upstream)
	if err != nil {
		return server.Deps{}, err
	}
	store, err := cache.New(cfg.CacheDir)
	if err != nil {
		return server.Deps{}, err
	}
	verifier, err := provenance.NewVerifier(cfg.Upstream)
	if err != nil {
		return server.Deps{}, err
	}
	engine, err := policy.NewEngine(cfg.Policy, verifier, nil)
	if err != nil {
		return server.Deps{}, err
	}
	return server.Deps{
		Upstream: client,
		Meta:     index.NewMetaCache(client, time.Duration(cfg.MetadataTTL)),
		Store:    store,
		Engine:   engine,
		Metrics:  server.NewMetrics(),
	}, nil
}
