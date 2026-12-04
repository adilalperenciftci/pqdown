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
	results := catalog.RunASelected(adapter.Address, adapter.Probe, *requirePQ, selected)
	r := report.New(adapter.Address, results, time.Now())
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
