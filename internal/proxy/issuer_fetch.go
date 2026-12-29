package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Resinat/Resin/internal/netutil"
)

const maxIssuerBytes = 64 << 10

var issuerDownloads = make(chan struct{}, 16)

// A cache belongs to one transport (including its outbound routing version).
// Its contents are never trust anchors. Every handshake verifies the full path.
type issuerCache struct {
	dial    transportDial
	mu      sync.Mutex
	entries map[string]*issuerEntry
}

type issuerEntry struct {
	done    chan struct{}
	cert    *x509.Certificate
	expires time.Time
	err     error
}

func (c *issuerCache) get(ctx context.Context, raw string, child *x509.Certificate) (*x509.Certificate, error) {
	if len(raw) > 2048 {
		return nil, errors.New("URI too long")
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*issuerEntry)
	}
	e := c.entries[raw]
	if e != nil && (e.expires.IsZero() || time.Now().Before(e.expires)) {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-e.done:
			if e.err != nil {
				return nil, e.err
			}
			if !issuedBy(child, e.cert) {
				return nil, errors.New("cached CA does not match issuer")
			}
			return e.cert, nil
		}
	}
	if len(c.entries) >= 16 {
		for key, old := range c.entries {
			if !old.expires.IsZero() {
				delete(c.entries, key)
				break
			}
		}
	}
	select {
	case issuerDownloads <- struct{}{}:
		defer func() { <-issuerDownloads }()
	default:
		c.mu.Unlock()
		return nil, errors.New("download limit reached")
	}
	e = &issuerEntry{done: make(chan struct{})}
	c.entries[raw] = e
	c.mu.Unlock()

	e.cert, e.err = c.fetch(ctx, raw)
	if e.err == nil && !issuedBy(child, e.cert) {
		e.cert, e.err = nil, errors.New("CA does not match issuer")
	}
	c.mu.Lock()
	if e.err != nil {
		delete(c.entries, raw)
	} else {
		e.expires = time.Now().Add(time.Hour)
		if e.cert.NotAfter.Before(e.expires) {
			e.expires = e.cert.NotAfter
		}
	}
	close(e.done)
	c.mu.Unlock()
	return e.cert, e.err
}

func (c *issuerCache) fetch(ctx context.Context, raw string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(netutil.WithoutHTTPTrace(ctx), 2500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("invalid issuer URI")
	}
	u := req.URL
	port := u.Port()
	if u.User != nil || u.Fragment != "" || strings.Contains(u.Host, "%") ||
		!(u.Scheme == "http" && (port == "" || port == "80") || u.Scheme == "https" && (port == "" || port == "443")) {
		return nil, errors.New("issuer URI not allowed")
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if net.ParseIP(host) == nil {
		host = strings.ToLower(host)
		if !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
			return nil, errors.New("invalid issuer host")
		}
		host += "." // Never expand an untrusted name using a local DNS search suffix.
	}
	// Resolve once. Give the selected outbound only a checked literal IP;
	// net/http retains the original host for HTTP Host and HTTPS verification.
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("issuer DNS failed")
	}
	for _, ip := range ips {
		if !publicIssuerIP(ip.Unmap()) {
			return nil, errors.New("non-public issuer address")
		}
	}
	tr := &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
		TLSHandshakeTimeout:    2500 * time.Millisecond,
		TLSClientConfig:        &tls.Config{RootCAs: currentSystemRoots()},
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return c.dial(ctx, network, net.JoinHostPort(ips[0].Unmap().String(), port))
		},
	}
	// RoundTrip doesn't follow redirects and uses neither a cookie jar nor
	// the outer TLS recovery hook. Never surface a peer-controlled URL in logs.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxIssuerBytes+1))
	if err != nil || len(data) > maxIssuerBytes {
		return nil, errors.New("unreadable or oversized certificate")
	}
	if block, _ := pem.Decode(data); block != nil && block.Type == "CERTIFICATE" {
		data = block.Bytes
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
		return nil, errors.New("invalid CA certificate")
	}
	return cert, nil
}

var specialIssuerNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

func publicIssuerIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && ip.As16()[0]>>5 != 1 {
		return false
	}
	for _, prefix := range specialIssuerNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
