// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package index

import (
	"encoding/json"
	"testing"
)

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{
		"Django":            "django",
		"typing_extensions": "typing-extensions",
		"ruamel.yaml":       "ruamel-yaml",
		"a--b__c..d":        "a-b-c-d",
	} {
		if got := NormalizeName(in); got != want {
			t.Errorf("NormalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVersionFromFilename(t *testing.T) {
	cases := []struct {
		filename string
		want     string
		wantErr  bool
	}{
		{"sampleproject-4.0.0-py3-none-any.whl", "4.0.0", false},
		{"sampleproject-4.0.0.tar.gz", "4.0.0", false},
		{"typing_extensions-4.12.2-py3-none-any.whl", "4.12.2", false},
		{"pkg-1.0-2-py3-none-any.whl", "1.0", false}, // build tag present
		{"weird.file.txt", "", true},
	}
	for _, c := range cases {
		got, err := VersionFromFilename(c.filename)
		if c.wantErr != (err != nil) {
			t.Errorf("VersionFromFilename(%q) err = %v, wantErr=%v", c.filename, err, c.wantErr)
			continue
		}
		if got != c.want {
			t.Errorf("VersionFromFilename(%q) = %q, want %q", c.filename, got, c.want)
		}
	}
}

func TestYankedJSONRoundTrip(t *testing.T) {
	cases := []struct {
		raw    string
		value  bool
		reason string
	}{
		{`false`, false, ""},
		{`true`, true, ""},
		{`"broken metadata"`, true, "broken metadata"},
	}
	for _, c := range cases {
		var y Yanked
		if err := json.Unmarshal([]byte(c.raw), &y); err != nil {
			t.Fatalf("unmarshal %s: %v", c.raw, err)
		}
		if y.Value != c.value || y.Reason != c.reason {
			t.Errorf("unmarshal %s = %+v, want value=%v reason=%q", c.raw, y, c.value, c.reason)
		}
		out, err := json.Marshal(y)
		if err != nil {
			t.Fatalf("marshal %+v: %v", y, err)
		}
		if string(out) != c.raw {
			t.Errorf("marshal %+v = %s, want %s", y, out, c.raw)
		}
	}
}

func TestProjectJSONParsesPEP691(t *testing.T) {
	raw := `{
	  "meta": {"api-version": "1.1"},
	  "name": "sampleproject",
	  "files": [{
	    "filename": "sampleproject-4.0.0-py3-none-any.whl",
	    "url": "https://files.pythonhosted.org/packages/aa/bb/sampleproject-4.0.0-py3-none-any.whl",
	    "hashes": {"sha256": "deadbeef"},
	    "requires-python": ">=3.8",
	    "yanked": false,
	    "upload-time": "2024-11-01T12:00:00.000Z",
	    "size": 12345
	  }],
	  "versions": ["4.0.0"]
	}`
	var p Project
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if p.Name != "sampleproject" || len(p.Files) != 1 {
		t.Fatalf("unexpected project: %+v", p)
	}
	f := p.Files[0]
	if f.SHA256() != "deadbeef" {
		t.Errorf("SHA256() = %q, want deadbeef", f.SHA256())
	}
	if f.UploadTime.IsZero() {
		t.Error("upload-time not parsed")
	}
	if f.RequiresPython != ">=3.8" {
		t.Errorf("requires-python = %q", f.RequiresPython)
	}
}
