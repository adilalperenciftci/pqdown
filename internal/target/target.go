package target

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/handshake"
)

type Adapter struct {
	Address                          string
	ServerName                       string
	RootCAs                          *x509.CertPool
	Timeout                          time.Duration
	Interval                         time.Duration
	SkipCertificateChainVerification bool
	last                             time.Time
}

func New(address, serverName string, roots *x509.CertPool, timeout, interval time.Duration, skipCertificateChainVerification bool) (*Adapter, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, errors.New("empty target host")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portText)
	}
	if serverName == "" {
		serverName = host
	}
	if timeout <= 0 {
		return nil, errors.New("timeout must be positive")
	}
	if interval < 0 {
		return nil, errors.New("interval cannot be negative")
	}
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if _, err := net.DefaultResolver.LookupIPAddr(ctx, host); err != nil {
			return nil, fmt.Errorf("resolve target %s: %w", host, err)
		}
	}
	return &Adapter{Address: address, ServerName: serverName, RootCAs: roots, Timeout: timeout, Interval: interval, SkipCertificateChainVerification: skipCertificateChainVerification}, nil
}

func (a *Adapter) Probe(offered, shares []uint16) (handshake.Result, error) {
	if !a.last.IsZero() {
		if wait := a.Interval - time.Since(a.last); wait > 0 {
			time.Sleep(wait)
		}
	}
	a.last = time.Now()
	return handshake.Dial(a.Address, handshake.Config{ServerName: a.ServerName, RootCAs: a.RootCAs, Groups: offered, Shares: shares, Timeout: a.Timeout, SkipCertificateChainVerification: a.SkipCertificateChainVerification})
}
