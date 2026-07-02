// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/chainguard-dev/clog"

	"github.com/jflacker/baleen/internal/cache"
	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

func (s *server) handleFile(w http.ResponseWriter, r *http.Request) {
	name := index.NormalizeName(r.PathValue("project"))
	filename := r.PathValue("filename")
	ctx := r.Context()
	log := clog.FromContext(ctx)

	if d := s.Engine.Project(ctx, name); !d.Allow {
		s.deny(w, d)
		return
	}

	proj, err := s.Meta.Project(ctx, name)
	if errors.Is(err, index.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		log.Errorf("project %s: %v", name, err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}

	var file *index.File
	for i := range proj.Files {
		if proj.Files[i].Filename == filename {
			file = &proj.Files[i]
			break
		}
	}
	if file == nil {
		http.NotFound(w, r)
		return
	}

	version, verr := index.VersionFromFilename(filename)
	if verr != nil {
		log.Warnf("file %s: %v", filename, verr)
		http.NotFound(w, r)
		return
	}
	if d := s.Engine.File(ctx, policy.FileContext{Project: name, Version: version, File: *file}); !d.Allow {
		s.deny(w, d)
		return
	}

	sha := file.SHA256()
	if sha == "" {
		// Fail closed: without an upstream digest we cannot verify anything.
		log.Errorf("file %s/%s has no sha256 upstream", name, filename)
		http.Error(w, "upstream provided no digest", http.StatusBadGateway)
		return
	}

	rc, size, hit, err := s.Store.GetOrFill(ctx, sha, func(ctx context.Context) (io.ReadCloser, error) {
		body, _, ferr := s.Upstream.FetchFile(ctx, file.URL)
		return body, ferr
	})
	if errors.Is(err, cache.ErrDigestMismatch) {
		s.Metrics.DigestMismatches.Inc()
		log.Errorf("digest mismatch for %s/%s: %v", name, filename, err)
		http.Error(w, "upstream artifact failed digest verification", http.StatusBadGateway)
		return
	}
	if err != nil {
		log.Errorf("filling %s/%s: %v", name, filename, err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer func() { _ = rc.Close() }()

	if hit {
		s.Metrics.CacheHits.Inc()
	} else {
		s.Metrics.CacheMisses.Inc()
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	_, _ = io.Copy(w, rc) // client disconnects are not server errors
}
