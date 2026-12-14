package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/audit"
)

func sample(target, grade string) audit.Page {
	return audit.Page{SchemaVersion: "1", ToolVersion: "0.2.0", Target: target, Protocol: "tls", Grade: grade, Time: time.Unix(0, 0).UTC(), Policy: audit.Policy{Name: "baseline", Date: "2026-07"}}
}

func save(t *testing.T, value any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.json")
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestChange(t *testing.T) {
	for _, tc := range []struct{ from, to, want string }{
		{"", "fail", "added"}, {"mixed", "pass", "improved"}, {"fail", "mixed", "improved"},
		{"pass", "mixed", "regressed"}, {"mixed", "fail", "regressed"}, {"mixed", "mixed", "unchanged"},
		{"fail", "inconclusive", "unresolved"}, {"inconclusive", "pass", "unresolved"},
	} {
		if got := change(tc.from, tc.to); got != tc.want {
			t.Errorf("%s to %s: %s", tc.from, tc.to, got)
		}
	}
}

func TestCompareFiles(t *testing.T) {
	old := sample("one:443", "fail")
	revised := sample("two:443", "mixed")
	revised.Policy.Date = "2026-12"
	ssh := sample("one:443", "mixed")
	ssh.Protocol = "ssh"
	baseline := save(t, []audit.Page{old, sample("two:443", "fail")})
	var out bytes.Buffer
	code := run([]string{"--format", "json", "--baseline", baseline, save(t, revised), save(t, []audit.Page{sample("one:443", "pass"), ssh})}, &out, os.Stderr)
	var got report
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if code != 0 || len(got.Policies) != 2 || len(got.Rows) != 3 || len(got.Removed) != 1 ||
		got.Policies[0].Counts["pass"] != 1 || got.Policies[0].Counts["mixed"] != 1 ||
		got.Rows[0].Change != "added" || got.Rows[1].Change != "improved" || got.Rows[2].Change != "added" || got.Removed[0].Target != "two:443" {
		t.Fatalf("code %d: %s", code, out.String())
	}
}

func TestEscapedHTML(t *testing.T) {
	p := sample("<script>", "mixed")
	p.Remediation = []audit.Recipe{{Server: "example", Config: "</pre><script>"}}
	p.Findings = []audit.Finding{{Observation: "<iframe>"}}
	var out bytes.Buffer
	if code := run([]string{save(t, p)}, &out, os.Stderr); code != 0 {
		t.Fatal(code)
	}
	for _, s := range []string{"<script", "<iframe", "<link", "<img", "<style src="} {
		if strings.Contains(out.String(), s) {
			t.Fatal(s)
		}
	}
	if !strings.Contains(out.String(), "&lt;/pre&gt;&lt;script&gt;") {
		t.Fatal("missing recipe")
	}
}

func TestSARIF(t *testing.T) {
	p := sample("one:443", "fail")
	p.Findings = []audit.Finding{{Level: "fail", Observation: "test observation"}}
	var out bytes.Buffer
	if code := run([]string{"--format", "sarif", save(t, p)}, &out, os.Stderr); code != 1 {
		t.Fatal(code)
	}
	if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"level": "error"`) {
		t.Fatal(out.String())
	}
}

func TestActionExample(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"--format", "sarif", "--", "testdata/pass.json"}, &out, os.Stderr); code != 0 {
		t.Fatal(code)
	}
	if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"results": []`) {
		t.Fatal(out.String())
	}
}

func TestBadInput(t *testing.T) {
	p := sample("one:443", "pass")
	path := save(t, p)
	for _, args := range [][]string{nil, {path, path}, {save(t, nil)}, {save(t, []audit.Page{})}, {save(t, sample("one:443", "unknown"))}, {save(t, struct{}{})}, {"--format", "csv", path}, {"--format", "sarif", "--baseline", path, path}} {
		var out bytes.Buffer
		if code := run(args, &out, io.Discard); code != 2 || out.Len() != 0 {
			t.Errorf("%v: code %d, %d bytes", args, code, out.Len())
		}
	}
}

func TestUnknownProtocol(t *testing.T) {
	p := sample("one:443", "inconclusive")
	p.Protocol = ""
	p.Error = "no observation"
	var out bytes.Buffer
	if code := run([]string{save(t, []audit.Page{p, sample("two:22", "fail")})}, &out, os.Stderr); code != 2 || !strings.Contains(out.String(), p.Error) {
		t.Fatalf("code %d", code)
	}
}

func TestFiveHundredRecords(t *testing.T) {
	var pages []audit.Page
	for i := range 500 {
		pages = append(pages, sample(fmt.Sprintf("fixture-%d.test:443", i), "pass"))
	}
	var out bytes.Buffer
	if code := run([]string{save(t, pages)}, &out, os.Stderr); code != 0 || strings.Count(out.String(), "<article ") != 500 {
		t.Fatalf("code %d, %d bytes", code, out.Len())
	}
}
