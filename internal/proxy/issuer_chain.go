package proxy

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Apple Inc. Root (DER), independently verified against Apple PKI. Never add
// a peer-supplied root to the system pool or reuse it for another destination.
const appleRootSHA256 = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"

type http1UpgradeKey struct{}

func (c *issuerCache) clientConfig(ctx context.Context, host string, base *tls.Config) *tls.Config {
	cfg := base.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	if ctx.Value(http1UpgradeKey{}) != nil {
		cfg.NextProtos = nil
	}
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	// Never replace a caller's custom verification policy or strict FIPS checks.
	if fips140.Enforced() || cfg.InsecureSkipVerify || cfg.VerifyPeerCertificate != nil || cfg.VerifyConnection != nil || cfg.EncryptedClientHelloConfigList != nil {
		return cfg
	}
	// crypto/tls has no intermediate pool and skips callbacks on verification
	// failure. Run the same x509 checks inside the handshake, including on resume.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		opts := x509.VerifyOptions{DNSName: cfg.ServerName, Roots: cfg.RootCAs, Intermediates: x509.NewCertPool()}
		if cfg.Time != nil {
			opts.CurrentTime = cfg.Time()
		}
		if err := c.verify(ctx, cs.PeerCertificates, opts); err != nil {
			return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: err}
		}
		return nil
	}
	return cfg
}

func (c *issuerCache) verify(ctx context.Context, peers []*x509.Certificate, opts x509.VerifyOptions) error {
	if len(peers) == 0 || opts.DNSName == "" {
		return errors.New("missing TLS certificate or server name")
	}
	leaf := peers[0]
	for _, cert := range peers[1:] {
		opts.Intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(opts)
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) || len(peers) > 12 {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	seen := make(map[string]bool)
	child := leaf
	for range 8 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if bytes.Equal(child.RawSubject, child.RawIssuer) {
			return err
		}
		var issuer *x509.Certificate
		for _, candidate := range peers[1:] {
			if issuedBy(child, candidate) {
				issuer = candidate
				break
			}
		}
		fromPeer := issuer != nil
		if !fromPeer {
			var reason error
			for _, raw := range child.IssuingCertificateURL {
				if len(seen) >= 4 || ctx.Err() != nil {
					break
				}
				if seen[raw] {
					continue
				}
				seen[raw] = true
				issuer, reason = c.get(ctx, raw, child)
				if reason == nil {
					break
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if issuer == nil {
				if reason != nil {
					return fmt.Errorf("%w (issuer retrieval: %v)", err, reason)
				}
				return err
			}
		}
		if opts.Roots == nil && pinnedIssuer(opts.DNSName, issuer) {
			opts.Roots = x509.NewCertPool()
			opts.Roots.AddCert(issuer)
		} else if fromPeer {
			// The original verification already considered this peer certificate.
			child = issuer
			continue
		} else {
			opts.Intermediates.AddCert(issuer)
		}
		_, err = leaf.Verify(opts)
		if !errors.As(err, &unknown) {
			return err
		}
		child = issuer
	}
	return fmt.Errorf("%w (issuer chain limit)", err)
}

func pinnedIssuer(host string, issuer *x509.Certificate) bool {
	if !strings.EqualFold(strings.TrimSuffix(host, "."), "gsa.apple.com") || !issuer.IsCA {
		return false
	}
	digest := sha256.Sum256(issuer.Raw)
	return hex.EncodeToString(digest[:]) == appleRootSHA256
}

func issuedBy(child, issuer *x509.Certificate) bool {
	return issuer.IsCA && bytes.Equal(child.RawIssuer, issuer.RawSubject) && child.CheckSignatureFrom(issuer) == nil
}
