package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
	"github.com/adilalperenciftci/pqdown/internal/report"
	"github.com/adilalperenciftci/pqdown/internal/target"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println(report.ToolVersion)
		return 0
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		usage(os.Stdout)
		return 0
	}
	if len(args) > 0 && args[0] == "ssh" {
		return runSSH(args[1:])
	}
	if len(args) > 0 && args[0] == "audit" {
		return runAudit(args[1:])
	}
	if len(args) > 0 && args[0] == "scan" {
		return runScan(args[1:])
	}
	if len(args) > 0 && args[0] == "conformance" {
		return runConformance(args[1:])
	}
	if len(args) > 0 && args[0] == "respond" {
		return runRespond(args[1:])
	}
	if len(args) == 0 || args[0] != "tls" {
		usage(os.Stderr)
		return 2
	}
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { usage(os.Stdout) }
	jsonOut := fs.Bool("json", false, "write JSON")
	verbose := fs.Bool("verbose", false, "show bounded handshake evidence in the human report")
	insecure := fs.Bool("insecure", false, "skip certificate chain verification")
	version := fs.Bool("version", false, "print version")
	requirePQ := fs.Bool("require-pq", false, "fail on a verified classical handshake")
	tests := fs.String("tests", "", "comma-separated stable test IDs")
	explain := fs.String("explain", "", "explain one stable test ID")
	serverName := fs.String("server-name", "", "certificate name and SNI override")
	caFile := fs.String("ca-file", "", "additional PEM trust root file")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection deadline")
	interval := fs.Duration("interval", 200*time.Millisecond, "minimum spacing between connections")
	var targetArg string
	flagArgs := args[1:]
	if len(flagArgs) > 0 && !strings.HasPrefix(flagArgs[0], "-") {
		targetArg = flagArgs[0]
		flagArgs = flagArgs[1:]
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *version {
		fmt.Println(report.ToolVersion)
		return 0
	}
	if *explain != "" {
		if text, ok := catalog.Explain(*explain); ok {
			fmt.Println(text)
			return 0
		}
		fmt.Fprintf(os.Stderr, "unknown test ID %q\n", *explain)
		return 2
	}
	if targetArg == "" || len(fs.Args()) != 0 {
		usage(os.Stderr)
		return 2
	}
	if *insecure && *caFile != "" {
		fmt.Fprintln(os.Stderr, "--insecure and --ca-file cannot be combined")
		return 2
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
	adapter, err := target.New(targetArg, *serverName, roots, *timeout, *interval, *insecure)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var selected []string
	if *tests != "" {
		selected = strings.Split(*tests, ",")
		for _, id := range selected {
			if _, ok := catalog.Explain(id); !ok {
				fmt.Fprintf(os.Stderr, "unknown test ID %q\n", id)
				return 2
			}
		}
	}
	want := func(id string) bool {
		if len(selected) == 0 {
			return true
		}
		for _, s := range selected {
			if s == id {
				return true
			}
		}
		return false
	}
	var aSelected []string
	if len(selected) > 0 {
		for _, id := range selected {
			if strings.HasPrefix(id, "A") {
				aSelected = append(aSelected, id)
			}
		}
		if want("B6") && !want("A1") {
			aSelected = append(aSelected, "A1")
		}
	}
	var aResults []catalog.Result
	if len(selected) == 0 || len(aSelected) > 0 {
		aResults = catalog.RunASelected(adapter.Address, adapter.Probe, *requirePQ, aSelected)
	}
	results := make([]catalog.Result, 0, len(aResults)+7)
	var policyOnly []catalog.Result
	base := handshake.Config{ServerName: adapter.ServerName, RootCAs: adapter.RootCAs, Timeout: adapter.Timeout, SkipCertificateChainVerification: *insecure}
	for _, r := range aResults {
		if len(selected) == 0 || want(r.ID) {
			results = append(results, r)
		}
	}
	if want("B1") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB1(adapter.Address, base))
	}
	if want("B2") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB2(adapter.Address, base))
	}
	if want("B3") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB3(adapter.Address, base, adapter.Probe, *requirePQ))
	}
	if want("B4") || want("B6") {
		time.Sleep(*interval)
		result := catalog.RunB4(adapter.Address, base, *interval, *requirePQ)
		if want("B4") {
			results = append(results, result)
		} else {
			policyOnly = append(policyOnly, result)
		}
	}
	if want("B5") || want("B6") {
		time.Sleep(*interval)
		result := catalog.RunB5(adapter.Address, base, *interval, *requirePQ)
		if want("B5") {
			results = append(results, result)
		} else {
			policyOnly = append(policyOnly, result)
		}
	}
	if want("B6") {
		prior := append(policyInputs(aResults, results), policyOnly...)
		results = append(results, catalog.RunB6(adapter.Address, prior, *requirePQ))
	}
	r := report.New(adapter.Address, results, time.Now())
	if *insecure {
		r.CertificateNote = "certificate not verified"
	}
	for i := range r.Results {
		if *insecure {
			r.Results[i].CertificateNote = "certificate not verified"
			r.Results[i].Reproduce += " --insecure"
		}
		if *serverName != "" {
			r.Results[i].Reproduce += " --server-name " + *serverName
		}
		if *caFile != "" {
			r.Results[i].Reproduce += " --ca-file " + *caFile
		}
		if *timeout != 5*time.Second {
			r.Results[i].Reproduce += " --timeout " + timeout.String()
		}
		if *interval != 200*time.Millisecond {
			r.Results[i].Reproduce += " --interval " + interval.String()
		}
	}
	if *jsonOut {
		err = report.WriteJSON(os.Stdout, r)
	} else {
		err = report.WriteHuman(os.Stdout, r, *verbose)
	}
	if err != nil && !errors.Is(err, os.ErrClosed) {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return report.ExitCode(results)
}

func policyInputs(aResults, results []catalog.Result) []catalog.Result {
	prior := append([]catalog.Result(nil), aResults...)
	for _, result := range results {
		if strings.HasPrefix(result.ID, "B") {
			prior = append(prior, result)
		}
	}
	return prior
}
func usage(w io.Writer) {
	fmt.Fprintln(w, `usage: pqdown tls host:port [flags]
       pqdown ssh host[:port] [flags]
       pqdown audit host[:port] [flags]
       pqdown audit --targets FILE [flags]
       pqdown scan --targets FILE [flags]
       pqdown conformance tls host[:port] --tests IDs [flags]
       pqdown conformance ssh host[:port] --tests C1,C2,C3,C4 [flags]
       pqdown respond ssh --listen 127.0.0.1:PORT --case ID
       pqdown tls --explain ID
       pqdown ssh --explain ID
       pqdown --version

flags:
  --ca-file FILE     additional PEM trust root (tls)
  --server-name NAME certificate name and SNI override (tls)
  --tests IDs        comma-separated test IDs
  --explain ID       explain one test
  --require-pq       fail policy check on a verified path without fresh PQ
  --json             write full JSON evidence
  --verbose          show bounded handshake evidence in the human report
  --insecure         skip certificate chain verification (tls)
  --host-key FP      expected host key fingerprint, SHA256:... (ssh)
  --proto NAME       audit transport: auto, tls, ssh
  --policy NAME      audit policy: baseline, nsa-2026-12, cnsa-2.0
  --targets FILE     audit a file of authorized endpoints
  --sarif            write audit findings as SARIF 2.1.0
  --groups NAMES     conformance TLS key share groups
  --group NAME       conformance SSH hybrid method (default mlkem768x25519-sha256)
  --timeout DURATION per-connection deadline (default 5s)
  --interval DURATION minimum connection spacing (default 200ms)
  --version          print version
  --help             show this help`)
}
