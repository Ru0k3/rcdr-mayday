package main

// Phase93 leg A: dual-trust CA bundles + CA expiry alerts.
//
// Rotation window: TLS_CLIENT_CA_FILE is a comma-separated list of
// paths, and each file may itself contain a concatenated PEM
// bundle. Trust = union of every CA in the bundle, so during
// rotation the agent accepts controller client certs signed by the
// old OR the new client CA (chart: rotation.prevClientCA mounts
// the previous CA cert next to the current one). Single-CA files
// behave exactly as before. Mirror of go-ctrl/ca_bundle93.go. Every bundle entry must be a CA cert;
// a leaf or garbage block fails loud instead of being silently
// trusted/dropped by AppendCertsFromPEM.
//
// Expiry: at startup (and on TLS material reload) every trusted CA
// reports days left (event ca-expiry); under CA_EXPIRY_WARN_DAYS
// (default 30) it also emits a loud ca-expiry-warn. Generated chart
// CAs live 365d and previously expired with no warning at all.

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"time"
)

// parseCertsPEM returns every CERTIFICATE block in b. No blocks or
// an unparsable block is an error (fail loud, never partial trust).
func parseCertsPEM(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := b
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			// Leg C audit: a key/garbage block next to a valid CA
			// must fail loud, not be silently skipped.
			return nil, fmt.Errorf("unexpected PEM block %q, want CERTIFICATE only", blk.Type)
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate block parse: %w", err)
		}
		out = append(out, cert)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no CERTIFICATE PEM block")
	}
	return out, nil
}

// loadCABundle loads a comma-separated list of CA files; each file
// may hold a concatenated bundle. Returns the trust pool and the
// deduped CA certs. Every entry must be a CA certificate.
func loadCABundle(spec string) (*x509.CertPool, []*x509.Certificate, error) {
	pool := x509.NewCertPool()
	var certs []*x509.Certificate
	seen := map[string]bool{}
	for _, path := range strings.Split(spec, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("CA file %s: %w", path, err)
		}
		parsed, err := parseCertsPEM(b)
		if err != nil {
			return nil, nil, fmt.Errorf("CA file %s: %w", path, err)
		}
		for _, cert := range parsed {
			if !cert.IsCA {
				return nil, nil, fmt.Errorf("CA file %s: cert %q is not a CA certificate", path, cert.Subject.CommonName)
			}
			if seen[string(cert.Raw)] {
				continue
			}
			seen[string(cert.Raw)] = true
			pool.AddCert(cert)
			certs = append(certs, cert)
		}
	}
	if len(certs) == 0 {
		return nil, nil, fmt.Errorf("CA bundle %q: no CA certificates", spec)
	}
	return pool, certs, nil
}

func caWarnDays() float64 {
	d := envFloat("CA_EXPIRY_WARN_DAYS", 30)
	if d < 0 || d > 3650 {
		// Once only: emitCAExpiry re-checks per handshake (leg C).
		caWarnOnce.Do(func() {
			emit(map[string]any{"event": "config-warn",
				"note": "CA_EXPIRY_WARN_DAYS out of 0..3650; using 30"})
		})
		return 30
	}
	return d
}

// caExpiryEvents is pure (tests): one ca-expiry per cert, plus a
// loud ca-expiry-warn when days left < warnDays (expired included).
func caExpiryEvents(role string, certs []*x509.Certificate, warnDays float64, now time.Time) []map[string]any {
	var out []map[string]any
	for _, cert := range certs {
		subject := cert.Subject.CommonName
		if subject == "" {
			subject = cert.Subject.String()
		}
		days := math.Round(cert.NotAfter.Sub(now).Hours()/24*10) / 10
		out = append(out, map[string]any{
			"event": "ca-expiry", "role": role, "subject": subject,
			"not_after": cert.NotAfter.Unix(), "days_left": days,
			"warn_days": warnDays})
		if days < warnDays {
			out = append(out, map[string]any{
				"event": "ca-expiry-warn", "level": "WARN", "role": role,
				"subject": subject, "days_left": days,
				"note": "CA expires soon; rotate with dual-trust window (rotation.prevAgentCA/prevClientCA) before expiry"})
		}
	}
	return out
}

var caWarnOnce sync.Once

var caExpirySeenMu sync.Mutex
var caExpirySeen = map[string]bool{}

// emitCAExpiry emits caExpiryEvents once per distinct cert AND
// warn state, so the same CA loaded twice reports once, a rotated-in
// CA reports on reload, and a CA crossing the warn threshold in a
// long-running process re-reports with ca-expiry-warn (leg C audit:
// plain per-cert dedupe never warned if startup was >threshold out;
// callers re-check per poll cycle / handshake, dedupe makes it cheap).
func emitCAExpiry(role string, certs []*x509.Certificate) {
	emitCAExpiryAt(role, certs, time.Now())
}

func emitCAExpiryAt(role string, certs []*x509.Certificate, now time.Time) int {
	warnDays := caWarnDays()
	n := 0
	for _, cert := range certs {
		days := cert.NotAfter.Sub(now).Hours() / 24
		key := string(cert.Raw)
		if days < warnDays {
			key += "|warn"
		}
		caExpirySeenMu.Lock()
		seen := caExpirySeen[key]
		caExpirySeen[key] = true
		caExpirySeenMu.Unlock()
		if seen {
			continue
		}
		for _, ev := range caExpiryEvents(role, []*x509.Certificate{cert}, warnDays, now) {
			emit(ev)
			n++
		}
	}
	return n
}
