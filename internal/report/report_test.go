package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
)

func TestReportAndExitCodes(t *testing.T) {
	r := New("example.test:443", []catalog.Result{{ID: "A1", Status: catalog.Pass, Summary: "supported"}, {ID: "A2", Status: catalog.Fail, Summary: "classical selected", Reproduce: "pqdown tls example.test:443 --tests A2"}}, time.Unix(0, 0))
	if ExitCode(r.Results) != 1 {
		t.Fatal("fail did not set exit code 1")
	}
	var human bytes.Buffer
	if err := WriteHuman(&human, r, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(human.String(), "A2") || !strings.Contains(human.String(), "pqdown tls example.test:443 --tests A2") {
		t.Fatal("missing finding or reproduction command")
	}
	var encoded bytes.Buffer
	if err := WriteJSON(&encoded, r); err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(encoded.Bytes(), &object); err != nil {
		t.Fatal(err)
	}
	if object["schema_version"] != "1" {
		t.Fatal("schema version missing")
	}
}

func TestHumanReportHidesEvidenceUntilVerbose(t *testing.T) {
	hex := strings.Repeat("ab", 70)
	r := New("example.test:443", []catalog.Result{{
		ID: "A2", Status: catalog.Warn, Summary: "classical choice", Reason: "classical group selected",
		Reproduce: "pqdown tls example.test:443 --tests A2",
		Attempts:  []catalog.Attempt{{Events: []catalog.WireEvent{{Direction: "sent", MessageType: 1, Hex: hex}}}},
	}, {ID: "A1", Status: catalog.Pass, Summary: "supported", Reason: "PQ accepted", Reproduce: "pqdown tls example.test:443 --tests A1", Attempts: []catalog.Attempt{{Events: []catalog.WireEvent{{Direction: "received", MessageType: 2, Hex: "abcd"}}}}}}, time.Unix(0, 0))
	var short bytes.Buffer
	if err := WriteHuman(&short, r, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(short.String(), "bytes=") || strings.Contains(short.String(), "Attempt 1") || !strings.Contains(short.String(), "A2: classical group selected") || !strings.Contains(short.String(), "pqdown tls example.test:443 --tests A2") {
		t.Fatalf("unexpected short report: %s", short.String())
	}
	var verbose bytes.Buffer
	if err := WriteHuman(&verbose, r, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(verbose.String(), hex) || !strings.Contains(verbose.String(), strings.Repeat("ab", 64)) || !strings.Contains(verbose.String(), "len=70 bytes, shown=64 bytes") || !strings.Contains(verbose.String(), "bytes=abcd") {
		t.Fatalf("unexpected verbose evidence: %s", verbose.String())
	}
	var encoded bytes.Buffer
	if err := WriteJSON(&encoded, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(encoded.String(), hex) {
		t.Fatal("JSON evidence was truncated")
	}
}

func TestInsecureModeLabelsEveryResultAndGrade(t *testing.T) {
	r := New("example.test:443", []catalog.Result{{ID: "A1", Status: catalog.Pass, Summary: "supported", CertificateNote: "certificate not verified"}, {ID: "B6", Status: catalog.Warn, Summary: "policy", Reason: "classical accepted", Reproduce: "pqdown tls example.test:443 --tests B6", CertificateNote: "certificate not verified"}}, time.Unix(0, 0))
	r.CertificateNote = "certificate not verified"
	var b bytes.Buffer
	if err := WriteHuman(&b, r, false); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "certificate not verified") != 3 {
		t.Fatalf("missing labels: %s", b.String())
	}
	var encoded bytes.Buffer
	if err := WriteJSON(&encoded, r); err != nil {
		t.Fatal(err)
	}
	if strings.Count(encoded.String(), `"certificate_note": "certificate not verified"`) != 3 {
		t.Fatalf("missing JSON labels: %s", encoded.String())
	}
}
