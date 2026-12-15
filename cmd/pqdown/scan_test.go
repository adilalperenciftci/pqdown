package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/audit"
)

func scanPage(target, grade string) audit.Page {
	return audit.Page{Target: target, Protocol: "tls", Grade: grade, Policy: audit.Policy{Name: "baseline", Date: "2026-07"}}
}

func TestScanAddressScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("127.0.0.1:443\n8.8.8.8:443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanAddresses(path, "", ""); err == nil || !strings.Contains(err.Error(), "outside the allowed CIDRs") {
		t.Fatalf("unexpected scope result: %v", err)
	}
	targets, err := scanAddresses(path, "8.8.8.8/32", "")
	if err != nil || len(targets) != 2 {
		t.Fatalf("targets = %d, error = %v", len(targets), err)
	}
}

func TestScanComparisonAndHTML(t *testing.T) {
	previous := []audit.Page{scanPage("one:443", "fail"), scanPage("removed:443", "pass")}
	current := []audit.Page{scanPage("one:443", "mixed"), scanPage("<script>:443", "fail")}
	current[1].Remediation = []audit.Recipe{{Config: "</pre><script>"}}
	report := scanCompare(current, previous)
	if len(report.Summary) != 1 || report.Summary[0].Mixed != 1 || report.Summary[0].Fail != 1 || len(report.Changes) != 3 {
		t.Fatalf("summary or changes: %#v", report)
	}
	statuses := make(map[string]string)
	for _, change := range report.Changes {
		statuses[change.Target] = change.Status
	}
	if statuses["one:443"] != "improved" || statuses["removed:443"] != "removed" || statuses["<script>:443"] != "added" {
		t.Fatalf("changes: %#v", statuses)
	}
	var html bytes.Buffer
	if err := scanWrite(&html, "html", report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html.String(), "<script>") || !strings.Contains(html.String(), "&lt;/pre&gt;&lt;script&gt;") {
		t.Fatal("unsafe or missing HTML content")
	}
}

func TestScanHTMLShowsTestedCNSAExample(t *testing.T) {
	policy, err := audit.LoadPolicy("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	page := audit.NewPage("0.3.0", "localhost:443", "tls", time.Unix(0, 0), policy,
		audit.Inventory{AcceptedPQ: []string{"X25519MLKEM768"}}, nil)
	var html bytes.Buffer
	if err := scanWrite(&html, "html", scanCompare([]audit.Page{page}, nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "mldsa87-leaf-mldsa87-ca") ||
		!strings.Contains(html.String(), "SecP384r1MLKEM1024") {
		t.Fatal("missing CNSA fixture in scan report")
	}
}

func TestScanLocalTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "https://")
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("unexpected local fixture %q: %v", address, err)
	}
	policy, err := audit.LoadPolicy("baseline")
	if err != nil {
		t.Fatal(err)
	}
	pages := scanOne(scanTarget{name: address, addresses: []string{net.JoinHostPort("::1", port), address}, serverName: host}, scanOptions{
		policies: []audit.Policy{policy}, timeout: time.Second, interval: 0, insecure: true,
	})
	if len(pages) != 1 || pages[0].Protocol != "tls" || pages[0].Grade == "inconclusive" {
		t.Fatalf("scan result: %#v", pages)
	}
}
