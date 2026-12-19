package main

// Phase93 leg A: dual-trust CA bundle + expiry alert tests.
// Cert signed by CA1 or CA2 accepted with bundle CA1+CA2, CA3
// rejected, single-CA unchanged, short-lived CA warns.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var bundle93Serial int64 = 9300

func bundle93CA(t *testing.T, cn string, days float64) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle93Serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(bundle93Serial),
		Subject: pkix.Name{CommonName: cn}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Duration(days * float64(24*time.Hour)))}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func bundle93Leaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle93Serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(bundle93Serial),
		Subject: pkix.Name{CommonName: "node1"}, DNSNames: []string{"node1"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func bundle93Verify(pool *x509.CertPool, leaf *x509.Certificate) error {
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "node1",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func TestBundle93DualTrust(t *testing.T) {
	ca1, k1, pem1 := bundle93CA(t, "agent-ca-old", 365)
	ca2, k2, pem2 := bundle93CA(t, "agent-ca-new", 365)
	ca3, k3, _ := bundle93CA(t, "agent-ca-stranger", 365)
	leaf1, leaf2, leaf3 := bundle93Leaf(t, ca1, k1), bundle93Leaf(t, ca2, k2), bundle93Leaf(t, ca3, k3)
	dir := t.TempDir()
	bundleFile := filepath.Join(dir, "bundle.crt")
	if err := os.WriteFile(bundleFile, append(pem1, pem2...), 0o600); err != nil {
		t.Fatal(err)
	}
	f1, f2 := filepath.Join(dir, "ca1.crt"), filepath.Join(dir, "ca2.crt")
	os.WriteFile(f1, pem1, 0o600)
	os.WriteFile(f2, pem2, 0o600)

	for name, spec := range map[string]string{
		"concatenated bundle": bundleFile,
		"comma list":          f1 + "," + f2,
		"comma with spaces":   f1 + " , " + f2,
	} {
		pool, certs, err := loadCABundle(spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(certs) != 2 {
			t.Fatalf("%s: %d certs, want 2", name, len(certs))
		}
		if err := bundle93Verify(pool, leaf1); err != nil {
			t.Errorf("%s: leaf signed by old CA1 rejected: %v", name, err)
		}
		if err := bundle93Verify(pool, leaf2); err != nil {
			t.Errorf("%s: leaf signed by new CA2 rejected: %v", name, err)
		}
		if err := bundle93Verify(pool, leaf3); err == nil {
			t.Errorf("%s: leaf signed by stranger CA3 ACCEPTED", name)
		}
	}

	// Single CA still works, and only trusts itself.
	pool, certs, err := loadCABundle(f1)
	if err != nil || len(certs) != 1 {
		t.Fatalf("single: certs=%d err=%v", len(certs), err)
	}
	if err := bundle93Verify(pool, leaf1); err != nil {
		t.Errorf("single: leaf1 rejected: %v", err)
	}
	if err := bundle93Verify(pool, leaf2); err == nil {
		t.Errorf("single: leaf2 ACCEPTED under CA1-only trust")
	}

	// Duplicate CA in bundle dedupes.
	dup := filepath.Join(dir, "dup.crt")
	os.WriteFile(dup, append(pem1, pem1...), 0o600)
	if _, certs, err := loadCABundle(dup); err != nil || len(certs) != 1 {
		t.Errorf("dup: certs=%d err=%v, want 1", len(certs), err)
	}

	// Bad inputs fail loud.
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf1.Raw})
	leafFile := filepath.Join(dir, "leaf.crt")
	os.WriteFile(leafFile, leafPEM, 0o600)
	if _, _, err := loadCABundle(leafFile); err == nil {
		t.Errorf("non-CA cert in bundle accepted")
	}
	garbage := filepath.Join(dir, "garbage.crt")
	os.WriteFile(garbage, []byte("not pem"), 0o600)
	if _, _, err := loadCABundle(garbage); err == nil {
		t.Errorf("garbage CA file accepted")
	}
	if _, _, err := loadCABundle(filepath.Join(dir, "missing.crt")); err == nil {
		t.Errorf("missing CA file accepted")
	}
	if _, _, err := loadCABundle(f1 + "," + garbage); err == nil {
		t.Errorf("bundle with one garbage file accepted (partial trust)")
	}
}

func TestBundle93ExpiryEvents(t *testing.T) {
	now := time.Now()
	short, _, _ := bundle93CA(t, "short-ca", 10)
	long, _, _ := bundle93CA(t, "long-ca", 365)
	expired, _, _ := bundle93CA(t, "expired-ca", -1)

	evs := caExpiryEvents("agent-trust-ca", []*x509.Certificate{short}, 30, now)
	if len(evs) != 2 || evs[0]["event"] != "ca-expiry" || evs[1]["event"] != "ca-expiry-warn" {
		t.Fatalf("short CA events = %v, want ca-expiry + ca-expiry-warn", evs)
	}
	if d := evs[0]["days_left"].(float64); d < 9.9 || d > 10.1 {
		t.Errorf("days_left=%v, want ~10", d)
	}
	if evs[1]["level"] != "WARN" {
		t.Errorf("warn level = %v", evs[1]["level"])
	}
	evs = caExpiryEvents("agent-trust-ca", []*x509.Certificate{long}, 30, now)
	if len(evs) != 1 {
		t.Errorf("long CA events = %v, want only ca-expiry", evs)
	}
	// Configurable threshold: 10d left, warn at 5d = no warn.
	evs = caExpiryEvents("agent-trust-ca", []*x509.Certificate{short}, 5, now)
	if len(evs) != 1 {
		t.Errorf("short CA warnDays=5 events = %v, want no warn", evs)
	}
	evs = caExpiryEvents("agent-trust-ca", []*x509.Certificate{expired}, 30, now)
	if len(evs) != 2 {
		t.Errorf("expired CA events = %v, want warn", evs)
	}
}

func TestBundle93SignerPicksKeyMatchingCA(t *testing.T) {
	_, _, pemOld := bundle93CA(t, "agent-ca-old", 365)
	caNew, keyNew, pemNew := bundle93CA(t, "agent-ca-new", 365)
	_, keyStranger, _ := bundle93CA(t, "agent-ca-stranger", 365)
	dir := t.TempDir()
	bundleFile := filepath.Join(dir, "ca.crt")
	// Prev CA first, signing CA second: signer must not just take [0].
	os.WriteFile(bundleFile, append(pemOld, pemNew...), 0o600)
	writeKey := func(k *ecdsa.PrivateKey) string {
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "ca.key")
		os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
		return p
	}
	t.Setenv("CSR_SIGNER", "1")
	t.Setenv("CSR_AGENT_USERNAME", "system:serviceaccount:rcdr-system:rcdr-agent")
	t.Setenv("CSR_CA_CERT_FILE", bundleFile)

	t.Setenv("CSR_CA_KEY_FILE", writeKey(keyNew))
	s, err := loadCSRSigner(nil, "rcdr-system")
	if err != nil {
		t.Fatalf("loadCSRSigner bundle: %v", err)
	}
	if s.caCert.Subject.CommonName != caNew.Subject.CommonName {
		t.Errorf("signing CA = %q, want %q", s.caCert.Subject.CommonName, caNew.Subject.CommonName)
	}

	t.Setenv("CSR_CA_KEY_FILE", writeKey(keyStranger))
	if _, err := loadCSRSigner(nil, "rcdr-system"); err == nil {
		t.Errorf("signer accepted key with no matching CA cert in bundle")
	}
}

func TestBundle93LoadMaterialDualTrustAndFingerprint(t *testing.T) {
	ca1, k1, pem1 := bundle93CA(t, "agent-ca-old", 365)
	ca2, k2, pem2 := bundle93CA(t, "agent-ca-new", 365)
	leaf1, leaf2 := bundle93Leaf(t, ca1, k1), bundle93Leaf(t, ca2, k2)
	dir := t.TempDir()
	f1, f2 := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca-prev.crt")
	os.WriteFile(f1, pem2, 0o600) // current = new CA
	os.WriteFile(f2, pem1, 0o600) // prev = old CA
	cl := &client{caFile: f1 + "," + f2}
	if err := cl.loadMaterial(); err != nil {
		t.Fatalf("loadMaterial: %v", err)
	}
	if err := bundle93Verify(cl.rootCAs, leaf1); err != nil {
		t.Errorf("poll trust rejects old-CA agent cert: %v", err)
	}
	if err := bundle93Verify(cl.rootCAs, leaf2); err != nil {
		t.Errorf("poll trust rejects new-CA agent cert: %v", err)
	}
	before := cl.materialFingerprint()
	os.WriteFile(f2, append(pem1, pem1...), 0o600) // prev mount changes
	if cl.materialFingerprint() == before {
		t.Errorf("fingerprint unchanged after prev-CA file change; reload would not trigger")
	}
}

// Estimator-only tier: no CA/cert/token files configured at all.
func TestBundle93EstimatorNoMaterial(t *testing.T) {
	cl := &client{}
	if err := cl.loadMaterial(); err != nil {
		t.Fatalf("loadMaterial empty: %v", err)
	}
	if cl.rootCAs != nil || cl.certs != nil {
		t.Errorf("empty material should leave rootCAs/certs nil")
	}
	t.Setenv("TOKEN_FILE", "")
	t.Setenv("TOKEN", "")
	if readToken() != "" {
		t.Errorf("readToken with no token env should be empty")
	}
	if s, err := loadCSRSigner(nil, "ns"); s != nil || err != nil {
		t.Errorf("CSR_SIGNER unset: signer=%v err=%v, want nil/nil", s, err)
	}
}

// Leg C audit: expiry warn must fire when the threshold is crossed
// in a long-running process, not only if already inside it at
// startup; and a non-CERTIFICATE PEM block next to a valid CA fails.
func TestBundle93ExpiryCrossingAndKeyBlock(t *testing.T) {
	t.Setenv("CA_EXPIRY_WARN_DAYS", "30")
	ca, _, pemCA := bundle93CA(t, "crossing-ca", 40)
	now := time.Now()
	if n := emitCAExpiryAt("agent-trust-ca", []*x509.Certificate{ca}, now); n != 1 {
		t.Errorf("40d left: emitted %d, want 1 (ca-expiry only)", n)
	}
	if n := emitCAExpiryAt("agent-trust-ca", []*x509.Certificate{ca}, now); n != 0 {
		t.Errorf("repeat same state: emitted %d, want 0 (dedupe)", n)
	}
	if n := emitCAExpiryAt("agent-trust-ca", []*x509.Certificate{ca}, now.Add(20*24*time.Hour)); n != 2 {
		t.Errorf("20d left (crossed 30): emitted %d, want 2 (ca-expiry + warn)", n)
	}
	if n := emitCAExpiryAt("agent-trust-ca", []*x509.Certificate{ca}, now.Add(21*24*time.Hour)); n != 0 {
		t.Errorf("repeat warn state: emitted %d, want 0 (dedupe)", n)
	}
	dir := t.TempDir()
	mixed := filepath.Join(dir, "mixed.crt")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	os.WriteFile(mixed, append(pemCA, keyPEM...), 0o600)
	if _, _, err := loadCABundle(mixed); err == nil {
		t.Errorf("CA bundle with private-key block accepted")
	}
}
