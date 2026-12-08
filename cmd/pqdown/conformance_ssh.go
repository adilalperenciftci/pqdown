package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/report"
	"github.com/adilalperenciftci/pqdown/internal/sshprobe"
)

func runSSHConformance(args []string) int {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: pqdown conformance ssh host[:port] --tests C1,C2,C3 [--host-key SHA256:...] [--json] [--timeout 5s] [--interval 200ms]")
		return 2
	}
	address, err := auditAddress(args[0], "ssh")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("conformance ssh", flag.ContinueOnError)
	tests := fs.String("tests", "", "explicit comma-separated checks C1,C2,C3")
	hostKey := fs.String("host-key", "", "expected SHA256 host key fingerprint")
	jsonOut := fs.Bool("json", false, "write JSON with wire evidence")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection deadline")
	interval := fs.Duration("interval", 200*time.Millisecond, "minimum spacing between connections")
	if err := fs.Parse(args[1:]); err != nil || len(fs.Args()) != 0 || *tests == "" || *timeout <= 0 || *interval < 0 {
		fmt.Fprintln(os.Stderr, "invalid SSH conformance flags")
		return 2
	}
	selected := strings.Split(*tests, ",")
	for _, id := range selected {
		if id != "C1" && id != "C2" && id != "C3" {
			fmt.Fprintf(os.Stderr, "SSH conformance check %q is not implemented\n", id)
			return 2
		}
	}
	results := sshprobe.RunConformanceSSH(sshprobe.SSHConformanceConfig{
		Address: address, Timeout: *timeout, Interval: *interval, Checks: selected, HostKey: *hostKey,
	})
	if *jsonOut {
		doc := struct {
			SchemaVersion       string                          `json:"schema_version"`
			ToolVersion         string                          `json:"tool_version"`
			Target              string                          `json:"target"`
			AuthorizationNotice string                          `json:"authorization_notice"`
			Results             []sshprobe.SSHConformanceResult `json:"results"`
		}{"1", report.ToolVersion, address, "Authorized systems only. These probes send deliberately invalid key shares.", results}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(doc); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	} else {
		fmt.Println("Authorized systems only. These probes send deliberately invalid key shares.")
		fmt.Printf("Target: %s\nVersion: %s\n", address, report.ToolVersion)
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
