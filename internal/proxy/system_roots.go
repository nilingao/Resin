package proxy

import (
	"crypto/sha256"
	"crypto/x509"
	"log"
	"os"
	"sync"
	"time"
)

// Go caches the Unix system pool. The Docker entrypoint selects the managed
// PEM bundle so a replacement can remove roots as well as add them.
var systemBundle = rootBundle{path: os.Getenv("RESIN_CA_BUNDLE")}

type rootBundle struct {
	path      string
	mu        sync.Mutex
	nextCheck time.Time
	digest    [sha256.Size]byte
	pool      *x509.CertPool
}

func currentSystemRoots() *x509.CertPool {
	if systemBundle.path == "" {
		return nil // Use the platform verifier outside managed bundle deployments.
	}
	return systemBundle.load(time.Now())
}

func (b *rootBundle) load(now time.Time) *x509.CertPool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.nextCheck) {
		return b.pool
	}
	b.nextCheck = now.Add(time.Minute)
	data, err := os.ReadFile(b.path)
	digest := sha256.Sum256(data)
	if err == nil && b.pool != nil && digest == b.digest {
		return b.pool
	}
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(data) {
		log.Print("CA bundle unavailable or invalid; retaining previous roots")
		if b.pool == nil {
			b.pool = pool // Never silently substitute a different trust store.
		}
		return b.pool
	}
	b.pool, b.digest = pool, digest
	return pool
}
