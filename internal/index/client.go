// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package index

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// JSONMediaType is the PEP 691 JSON content type for the Simple API.
const JSONMediaType = "application/vnd.pypi.simple.v1+json"

const (
	// metadataTimeout bounds small-response calls (project pages, pings).
	// Artifact and root-index streams are NOT client-timeout bounded: a
	// whole-request timeout would kill legitimate multi-gigabyte wheel
	// downloads; those are bounded by the caller's context instead.
	metadataTimeout = 30 * time.Second
	pingTimeout     = 5 * time.Second

	// maxRetryDelay caps honored Retry-After values so a misbehaving
	// upstream cannot pin request goroutines for minutes.
	maxRetryDelay = 10 * time.Second
)

// ErrNotFound reports that the upstream index has no such project.
var ErrNotFound = errors.New("project not found")

// Client fetches Simple API metadata and artifacts from one upstream index.
type Client struct {
	base *url.URL
	hc   *http.Client
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient replaces the default retrying HTTP client (tests, custom TLS).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) { c.hc = hc }
}

// NewClient builds a Client for the index rooted at baseURL (e.g.
// "https://pypi.org"). The default HTTP client retries GET/HEAD on 429/5xx
// honoring Retry-After, with a 30s per-request timeout.
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parsing upstream URL %q: %w", baseURL, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("upstream URL %q must be absolute", baseURL)
	}
	c := &Client{
		base: u,
		hc: &http.Client{
			Transport: &retryTransport{next: http.DefaultTransport, retries: 3},
		},
	}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// BaseURL returns a copy of the upstream base URL.
func (c *Client) BaseURL() *url.URL {
	u := *c.base
	return &u
}

// ProjectResult is the outcome of a conditional project fetch.
type ProjectResult struct {
	Project     *Project
	ETag        string
	NotModified bool
}

// Project fetches PEP 691 metadata for name (normalized per PEP 503). When
// ifNoneMatch is non-empty it is sent as If-None-Match; a 304 yields
// NotModified without a body.
func (c *Client) Project(ctx context.Context, name, ifNoneMatch string) (*ProjectResult, error) {
	ctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	u := c.base.JoinPath("simple", NormalizeName(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String()+"/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", JSONMediaType)
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching project %q: %w", name, err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusNotModified:
		return &ProjectResult{NotModified: true, ETag: ifNoneMatch}, nil
	case http.StatusNotFound:
		return nil, fmt.Errorf("project %q: %w", name, ErrNotFound)
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("fetching project %q: upstream status %s", name, resp.Status)
	}

	var p Project
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		return nil, fmt.Errorf("decoding project %q: %w", name, err)
	}
	return &ProjectResult{Project: &p, ETag: resp.Header.Get("ETag")}, nil
}

// FetchFile streams an artifact from its upstream URL. The caller owns the
// ReadCloser. Size is -1 when the upstream sends no Content-Length.
func (c *Client) FetchFile(ctx context.Context, rawURL string) (io.ReadCloser, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("fetching file: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, 0, fmt.Errorf("fetching file: upstream status %s", resp.Status)
	}
	return resp.Body, resp.ContentLength, nil
}

// SimpleRoot streams the upstream root project list unmodified, returning the
// body and its Content-Type. Root links are relative, so no rewriting is needed.
func (c *Client) SimpleRoot(ctx context.Context) (io.ReadCloser, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.JoinPath("simple").String()+"/", nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetching simple root: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, "", fmt.Errorf("fetching simple root: upstream status %s", resp.Status)
	}
	return resp.Body, resp.Header.Get("Content-Type"), nil
}

// Ping cheaply checks upstream reachability for readiness probes.
func (c *Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.base.JoinPath("simple").String()+"/", nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("upstream status %s", resp.Status)
	}
	return nil
}

// retryTransport retries idempotent requests on 429 and 5xx, honoring
// Retry-After (seconds form) and otherwise backing off exponentially.
type retryTransport struct {
	next    http.RoundTripper
	retries int
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return t.next.RoundTrip(req)
	}
	var resp *http.Response
	var err error
	for attempt := 0; ; attempt++ {
		resp, err = t.next.RoundTrip(req)
		retryable := err == nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500)
		if !retryable || attempt >= t.retries {
			return resp, err
		}
		delay := retryDelay(attempt, resp.Header.Get("Retry-After"))
		_, _ = io.Copy(io.Discard, resp.Body) // draining before retry
		_ = resp.Body.Close()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(delay):
		}
	}
}

// retryDelay picks the backoff for a retry attempt, honoring a Retry-After
// seconds header but never sleeping past maxRetryDelay.
func retryDelay(attempt int, retryAfter string) time.Duration {
	delay := time.Duration(math.Pow(2, float64(attempt))) * 200 * time.Millisecond
	if secs, err := strconv.Atoi(retryAfter); err == nil && secs >= 0 {
		delay = time.Duration(secs) * time.Second
	}
	return min(delay, maxRetryDelay)
}
