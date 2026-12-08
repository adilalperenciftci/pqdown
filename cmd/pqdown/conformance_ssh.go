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
		fmt.Fprintln(os.Stderr, "usage: pqdown conformance ssh host[:port] --tests C1,C2,C3,C4 [--group mlkem768x25519-sha256|mlkem1024nistp384-sha384] [--host-key SHA256:...] [--json] [--timeout 5s] [--interval 200ms]")
		return 2
	}
	address, err := auditAddress(args[0], "ssh")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("conformance ssh", flag.ContinueOnError)
	tests := fs.String("tests", "", "explicit comma-separated checks C1,C2,C3,C4")
	group := fs.String("group", sshprobe.KexMLKEM768X25519, "hybrid key exchange method")
	hostKey := fs.String("host-key", "", "expected SHA256 host key fingerprint")
	jsonOut := fs.Bool("json", false, "write JSON with wire evidence")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection deadline")
	interval := fs.Duration("interval", 200*time.Millisecond, "minimum spacing between connections")
	if err := fs.Parse(args[1:]); err != nil || len(fs.Args()) != 0 || *tests == "" || *timeout <= 0 || *interval < 0 {
		fmt.Fprintln(os.Stderr, "invalid SSH conformance flags")
		return 2
	}
	selected := strings.Split(*tests, ",")
	if *group != sshprobe.KexMLKEM768X25519 && *group != sshprobe.KexMLKEM1024P384 {
		fmt.Fprintln(os.Stderr, "unsupported SSH hybrid group")
		return 2
	}
	for _, id := range selected {
		if id != "C1" && id != "C2" && id != "C3" && id != "C4" {
			fmt.Fprintf(os.Stderr, "SSH conformance check %q is not implemented\n", id)
			return 2
		}
		if (id == "C3" && *group != sshprobe.KexMLKEM768X25519) || (id == "C4" && *group != sshprobe.KexMLKEM1024P384) {
			fmt.Fprintf(os.Stderr, "SSH conformance check %s does not apply to %s\n", id, *group)
			return 2
		}
	}
	results := sshprobe.RunConformanceSSH(sshprobe.SSHConformanceConfig{
		Address: address, Timeout: *timeout, Interval: *interval, Group: *group, Checks: selected, HostKey: *hostKey,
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
