package main

import (
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/conformance"
	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/report"
	"github.com/adilalperenciftci/pqdown/internal/target"
)

func runConformance(args []string) int {
	if len(args) > 0 && args[0] == "ssh" {
		return runSSHConformance(args[1:])
	}
	if len(args) < 2 || args[0] != "tls" {
		fmt.Fprintln(os.Stderr, "usage: pqdown conformance tls host[:port] --tests C1,C2,C3,C4,C5,C6,C7 [--groups names] [--ca-file FILE|--insecure] [--json]")
		return 2
	}
	raw := args[1]
	fs := flag.NewFlagSet("conformance tls", flag.ContinueOnError)
	tests := fs.String("tests", "", "explicit comma-separated conformance IDs")
	groupNames := fs.String("groups", "X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,MLKEM768,MLKEM1024", "key share groups")
	serverName := fs.String("server-name", "", "certificate name and SNI")
	caFile := fs.String("ca-file", "", "additional PEM trust root")
	insecure := fs.Bool("insecure", false, "skip certificate chain verification")
	jsonOut := fs.Bool("json", false, "write JSON with wire evidence")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection deadline")
	interval := fs.Duration("interval", 200*time.Millisecond, "minimum spacing between connections")
	if err := fs.Parse(args[2:]); err != nil || len(fs.Args()) != 0 {
		return 2
	}
	if *tests == "" || *timeout <= 0 || *interval < 0 || (*insecure && *caFile != "") {
		fmt.Fprintln(os.Stderr, "--tests is required; check timeout and certificate flags")
		return 2
	}
	selected := strings.Split(*tests, ",")
	for _, id := range selected {
		if id != "C1" && id != "C2" && id != "C3" && id != "C4" && id != "C5" && id != "C6" && id != "C7" {
			fmt.Fprintf(os.Stderr, "conformance check %q is not implemented\n", id)
			return 2
		}
	}
	var chosen []uint16
	for _, name := range strings.Split(*groupNames, ",") {
		found := false
		for _, id := range groups.All {
			if strings.EqualFold(groups.Name(id), name) && groups.IsPQ(id) {
				chosen, found = append(chosen, id), true
				break
			}
		}
		if !found {
			fmt.Fprintf(os.Stderr, "unknown PQ group %q\n", name)
			return 2
		}
	}
	var roots *x509.CertPool
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		roots, err = x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "no PEM certificates in trust file")
			return 2
		}
	}
	address, err := auditAddress(raw, "tls")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	adapter, err := target.New(address, *serverName, roots, *timeout, *interval, *insecure)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	results := conformance.RunTLS(conformance.Config{Address: adapter.Address, ServerName: adapter.ServerName, Roots: roots, Insecure: *insecure, Timeout: *timeout, Interval: *interval, Groups: chosen, Checks: selected})
	if len(results) == 0 {
		fmt.Fprintln(os.Stderr, "no applicable check for the selected groups")
		return 2
	}
	if *jsonOut {
		doc := struct {
			SchemaVersion       string               `json:"schema_version"`
			ToolVersion         string               `json:"tool_version"`
			Target              string               `json:"target"`
			AuthorizationNotice string               `json:"authorization_notice"`
			CertificateNote     string               `json:"certificate_note,omitempty"`
			Results             []conformance.Result `json:"results"`
		}{
			"1", report.ToolVersion, address, "Authorized systems only. These probes send deliberately invalid key shares.", "", results,
		}
		if *insecure {
			doc.CertificateNote = "certificate not verified"
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(doc); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	} else {
		fmt.Println("Authorized systems only. These probes send deliberately invalid key shares.")
		fmt.Printf("Target: %s\nVersion: %s\n", address, report.ToolVersion)
		if *insecure {
			fmt.Println("Certificate: certificate not verified")
		}
		fmt.Println("Check  Group  Variant  Status  Reason")
		for _, r := range results {
			fmt.Printf("%s  %s  %s  %s  %s\n", r.ID, r.Group, r.Variant, r.Status, r.Reason)
		}
	}
	exitCode := 0
	for _, r := range results {
		if r.Status == "fail" {
			return 1
		}
		if r.Status == "inconclusive" {
			exitCode = 2
		}
	}
	return exitCode
}
