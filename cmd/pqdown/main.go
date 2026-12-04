package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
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
	if len(args) == 0 || args[0] != "tls" {
		usage()
		return 2
	}
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "write JSON")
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
		return 2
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
		usage()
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
	adapter, err := target.New(targetArg, *serverName, roots, *timeout, *interval)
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
	for _, r := range aResults {
		if len(selected) == 0 || want(r.ID) {
			results = append(results, r)
		}
	}
	if want("B1") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB1(adapter.Address, handshake.Config{ServerName: adapter.ServerName, RootCAs: adapter.RootCAs, Timeout: adapter.Timeout}))
	}
	if want("B2") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB2(adapter.Address, handshake.Config{ServerName: adapter.ServerName, RootCAs: adapter.RootCAs, Timeout: adapter.Timeout}))
	}
	if want("B3") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB3(adapter.Address, handshake.Config{ServerName: adapter.ServerName, RootCAs: adapter.RootCAs, Timeout: adapter.Timeout}, adapter.Probe, *requirePQ))
	}
	if want("B4") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB4(adapter.Address, handshake.Config{ServerName: adapter.ServerName, RootCAs: adapter.RootCAs, Timeout: adapter.Timeout}, *interval, *requirePQ))
	}
	if want("B5") {
		time.Sleep(*interval)
		results = append(results, catalog.RunB5(adapter.Address, handshake.Config{ServerName: adapter.ServerName, RootCAs: adapter.RootCAs, Timeout: adapter.Timeout}, *interval, *requirePQ))
	}
	if want("B6") {
		results = append(results, catalog.RunB6(adapter.Address, aResults, *requirePQ))
	}
	r := report.New(adapter.Address, results, time.Now())
	for i := range r.Results {
		if *serverName != "" {
			r.Results[i].Reproduce += " --server-name " + *serverName
		}
		if *caFile != "" {
			r.Results[i].Reproduce += " --ca-file " + *caFile
		}
	}
	if *jsonOut {
		err = report.WriteJSON(os.Stdout, r)
	} else {
		err = report.WriteHuman(os.Stdout, r)
	}
	if err != nil && !errors.Is(err, os.ErrClosed) {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return report.ExitCode(results)
}
func usage() {
	fmt.Fprintln(os.Stderr, "usage: pqdown tls host:port [--require-pq] [--json] [--tests IDs] [--explain ID]")
}
