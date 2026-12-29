package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppleTrustScope(t *testing.T) {
	for host, want := range map[string]bool{
		"static.ess.apple.com": true, "GSA.APPLE.COM.": true, "apple.com": true,
		"unrelatedapple.com": false, "apple.com.example.org": false,
	} {
		if appleHost(host) != want {
			t.Errorf("wrong trust scope for %q", host)
		}
	}
	// Fingerprints published at https://support.apple.com/en-us/121672.
	pins := map[string]bool{
		"63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179": true,
		"c2b9b042dd57830e7d117dac55ac8ae19407d38e41d88f3215bc3a890444a050": true,
		"b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024": true,
	}
	for buf := appleRootsPEM; len(buf) > 0; {
		block, rest := pem.Decode(buf)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatal("invalid embedded root")
		}
		pin := fmt.Sprintf("%x", sha256.Sum256(block.Bytes))
		if !pins[pin] {
			t.Fatalf("unrecognized Apple root %s", pin)
		}
		delete(pins, pin)
		buf = rest
	}
	if len(pins) != 0 {
		t.Fatal("missing Apple root")
	}
}

func TestRootBundleReplacement(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	leaf := srv.Certificate()
	bundle := rootBundle{path: filepath.Join(t.TempDir(), "roots.pem")}
	now := time.Now()
	verify := func(data []byte, trusted bool) {
		t.Helper()
		if err := os.WriteFile(bundle.path, data, 0600); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		opts := x509.VerifyOptions{DNSName: "127.0.0.1", Roots: bundle.load(now), Intermediates: x509.NewCertPool()}
		err := new(issuerCache).verify(t.Context(), []*x509.Certificate{leaf}, opts)
		var unknown x509.UnknownAuthorityError
		if trusted && err != nil || !trusted && !errors.As(err, &unknown) {
			t.Fatalf("trusted=%t, got %v", trusted, err)
		}
	}
	verify(appleRootsPEM, false)
	verify(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), true)
	verify([]byte("incomplete update"), true)
	verify(appleRootsPEM, false)
}

func TestAppleTLSLive(t *testing.T) {
	if os.Getenv("RESIN_TEST_APPLE_TLS") != "1" {
		t.Skip("opt-in external TLS handshake")
	}
	for _, host := range []string{"static.ess.apple.com", "gsa.apple.com"} {
		t.Run(host, func(t *testing.T) {
			dialer := &net.Dialer{Timeout: 8 * time.Second}
			cache := issuerCache{dial: dialer.DialContext}
			cfg := cache.clientConfig(t.Context(), host, nil)
			conn, err := tls.DialWithDialer(dialer, "tcp", host+":443", cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			opts := x509.VerifyOptions{DNSName: host, Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
			if err := cache.verify(t.Context(), conn.ConnectionState().PeerCertificates, opts); err == nil {
				t.Fatal("explicit empty root pool was overridden")
			}
		})
	}
}
