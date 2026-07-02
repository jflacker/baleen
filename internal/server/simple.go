// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package server

import (
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/chainguard-dev/clog"

	"github.com/jflacker/baleen/internal/index"
	"github.com/jflacker/baleen/internal/policy"
)

var projectHTML = template.Must(template.New("project").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="pypi:repository-version" content="1.1"><title>Links for {{.Name}}</title></head>
<body>
<h1>Links for {{.Name}}</h1>
{{range .Files}}<a href="{{.Href}}"{{if .RequiresPython}} data-requires-python="{{.RequiresPython}}"{{end}}{{if .Yanked}} data-yanked="{{.YankedReason}}"{{end}}>{{.Filename}}</a><br>
{{end}}</body>
</html>
`))

type htmlFile struct {
	Href           string
	Filename       string
	RequiresPython string
	Yanked         bool
	YankedReason   string
}

func (s *server) handleSimpleRoot(w http.ResponseWriter, r *http.Request) {
	body, contentType, err := s.Upstream.SimpleRoot(r.Context())
	if err != nil {
		clog.FromContext(r.Context()).Errorf("simple root: %v", err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer func() { _ = body.Close() }()
	w.Header().Set("Content-Type", contentType)
	_, _ = io.Copy(w, body) // client disconnects are not server errors
}

func (s *server) handleSimpleProject(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("project")
	name := index.NormalizeName(raw)
	if name != raw {
		http.Redirect(w, r, "/simple/"+url.PathEscape(name)+"/", http.StatusMovedPermanently)
		return
	}
	ctx := r.Context()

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
		clog.FromContext(ctx).Errorf("project %s: %v", name, err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}

	allowed := make([]index.File, 0, len(proj.Files))
	for _, f := range proj.Files {
		version, verr := index.VersionFromFilename(f.Filename)
		if verr != nil {
			clog.FromContext(ctx).Warnf("skipping %s: %v", f.Filename, verr)
			continue
		}
		d := s.Engine.File(ctx, policy.FileContext{Project: name, Version: version, File: f})
		if !d.Allow {
			s.Metrics.PolicyDenials.WithLabelValues(d.Rule).Inc()
			continue
		}
		f.URL = "/files/" + name + "/" + f.Filename
		allowed = append(allowed, f)
	}

	if strings.Contains(r.Header.Get("Accept"), index.JSONMediaType) {
		w.Header().Set("Content-Type", index.JSONMediaType)
		out := index.Project{
			Meta:     index.Meta{APIVersion: "1.1"},
			Name:     name,
			Files:    allowed,
			Versions: proj.Versions,
		}
		_ = json.NewEncoder(w).Encode(out) // headers already sent
		return
	}

	files := make([]htmlFile, 0, len(allowed))
	for _, f := range allowed {
		href := f.URL
		if sha := f.SHA256(); sha != "" {
			href += "#sha256=" + sha
		}
		files = append(files, htmlFile{
			Href:           href,
			Filename:       f.Filename,
			RequiresPython: f.RequiresPython,
			Yanked:         f.Yanked.Value,
			YankedReason:   f.Yanked.Reason,
		})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := projectHTML.Execute(w, map[string]any{"Name": name, "Files": files}); err != nil {
		clog.FromContext(ctx).Errorf("rendering %s: %v", name, err)
	}
}
