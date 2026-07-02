// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package index

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// MetaCache memoizes project metadata with a TTL, revalidating expired
// entries against the upstream via ETag so unchanged projects cost a 304.
type MetaCache struct {
	client *Client
	ttl    time.Duration

	mu      sync.Mutex
	entries map[string]*metaEntry
	group   singleflight.Group
}

type metaEntry struct {
	project *Project
	etag    string
	expires time.Time
}

// NewMetaCache wraps client with a ttl-bounded in-memory metadata cache.
func NewMetaCache(client *Client, ttl time.Duration) *MetaCache {
	return &MetaCache{client: client, ttl: ttl, entries: map[string]*metaEntry{}}
}

// Project returns metadata for name, serving fresh entries from memory and
// collapsing concurrent fetches of the same project into one upstream call.
func (m *MetaCache) Project(ctx context.Context, name string) (*Project, error) {
	key := NormalizeName(name)

	m.mu.Lock()
	e, ok := m.entries[key]
	if ok && time.Now().Before(e.expires) {
		p := e.project
		m.mu.Unlock()
		return p, nil
	}
	var etag string
	if ok {
		etag = e.etag
	}
	m.mu.Unlock()

	v, err, _ := m.group.Do(key, func() (any, error) {
		res, err := m.client.Project(ctx, key, etag)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if res.NotModified {
			if cur, ok := m.entries[key]; ok {
				cur.expires = time.Now().Add(m.ttl)
				return cur.project, nil
			}
			// Entry vanished between checks; refetch unconditionally.
			res, err = m.client.Project(ctx, key, "")
			if err != nil {
				return nil, err
			}
		}
		m.entries[key] = &metaEntry{project: res.Project, etag: res.ETag, expires: time.Now().Add(m.ttl)}
		return res.Project, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*Project), nil
}
