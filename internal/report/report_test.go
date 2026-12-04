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
	if err := WriteHuman(&human, r); err != nil {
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
