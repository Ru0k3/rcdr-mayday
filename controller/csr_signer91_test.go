package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// Phase91 leg B: per-node CSR signer verification + signing.
func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "test-agent-ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func testCSR(t *testing.T, signer, username, san string, usages []string, extra map[string][]string) *csrObj {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: san},
			DNSNames: []string{san}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	c := &csrObj{}
	c.Metadata.Name = "test-csr"
	c.Spec.Request = base64.StdEncoding.EncodeToString(csrPEM)
	c.Spec.SignerName = signer
	c.Spec.Username = username
	c.Spec.Usages = usages
	c.Spec.Extra = extra
	return c
}

func TestCSRSigner91Verify(t *testing.T) {
	ca, caKey := testCA(t)
	s := &csrSigner{signer: "rcdr.io/agent-p91b",
		username: "system:serviceaccount:rcdr-lab:p91b-agent",
		ns:       "rcdr-lab", svcLabel: "svc=p91b-agent",
		caCert: ca, caKey: caKey, ttl: time.Hour, seen: map[string]bool{}}
	pod := &podInfo{UID: "uid-1", NodeName: "node-a",
		Labels: map[string]string{"svc": "p91b-agent"}}
	lookup := func(name string) (*podInfo, error) { return pod, nil }
	extra := map[string][]string{
		"authentication.kubernetes.io/pod-name":  {"agent-aaa"},
		"authentication.kubernetes.io/pod-uid":   {"uid-1"},
		"authentication.kubernetes.io/node-name": {"node-a"},
	}
	good := testCSR(t, s.signer, s.username, "node-a", []string{"server auth"}, extra)
	san, podName, podNode, deny := s.verifyCSR(good, lookup)
	if deny != "" || san != "node-a" || podName != "agent-aaa" || podNode != "node-a" {
		t.Fatalf("good CSR denied: san=%s pod=%s node=%s deny=%s", san, podName, podNode, deny)
	}
	cases := []struct {
		name string
		csr  *csrObj
		want string
	}{
		{"san-other-node", testCSR(t, s.signer, s.username, "node-b", []string{"server auth"}, extra), "attested-node-ne-san"},
		{"wrong-user", testCSR(t, s.signer, "system:serviceaccount:rcdr-lab:evil", "node-a", []string{"server auth"}, extra), "wrong-username"},
		{"client-auth", testCSR(t, s.signer, s.username, "node-a", []string{"server auth", "client auth"}, extra), "usages-not-server-auth-only"},
		{"no-extra", testCSR(t, s.signer, s.username, "node-a", []string{"server auth"}, nil), "no-attested-pod-binding"},
		{"wrong-signer", testCSR(t, "rcdr.io/other", s.username, "node-a", []string{"server auth"}, extra), "wrong-signer"},
	}
	for _, tc := range cases {
		if _, _, _, deny := s.verifyCSR(tc.csr, lookup); deny != tc.want {
			t.Fatalf("%s: deny=%q want %q", tc.name, deny, tc.want)
		}
	}
	// Pod on other node (extra node-name absent): pod lookup decides.
	extraNoNode := map[string][]string{
		"authentication.kubernetes.io/pod-name": {"agent-aaa"},
		"authentication.kubernetes.io/pod-uid":  {"uid-1"},
	}
	c := testCSR(t, s.signer, s.username, "node-b", []string{"server auth"}, extraNoNode)
	if _, _, _, deny := s.verifyCSR(c, lookup); deny != "pod-node-ne-san" {
		t.Fatalf("pod-node mismatch deny=%q", deny)
	}
	// UID mismatch: attested UID != live Pod UID (recreated Pod).
	extraBadUID := map[string][]string{
		"authentication.kubernetes.io/pod-name": {"agent-aaa"},
		"authentication.kubernetes.io/pod-uid":  {"uid-OLD"},
	}
	c = testCSR(t, s.signer, s.username, "node-a", []string{"server auth"}, extraBadUID)
	if _, _, _, deny := s.verifyCSR(c, lookup); deny != "pod-uid-mismatch" {
		t.Fatalf("uid mismatch deny=%q", deny)
	}
}

func TestCSRSigner91Sign(t *testing.T) {
	ca, caKey := testCA(t)
	s := &csrSigner{signer: "rcdr.io/agent-p91b", caCert: ca, caKey: caKey, ttl: 90 * time.Second}
	c := testCSR(t, s.signer, "u", "node-a", []string{"server auth"}, nil)
	certPEM, serial, err := s.signCert(c, "node-a", time.Now())
	if err != nil || serial == "" {
		t.Fatalf("sign err=%v serial=%q", err, serial)
	}
	blk, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "node-a" || cert.IsCA {
		t.Fatalf("cert SAN/CA wrong: %v isCA=%v", cert.DNSNames, cert.IsCA)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("EKU=%v want serverAuth only", cert.ExtKeyUsage)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "node-a",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("verify node-a: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "node-b",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("cert for node-a verified as node-b (stolen-key fake would pass)")
	}
	if ttl := cert.NotAfter.Sub(cert.NotBefore); ttl < 89*time.Second || ttl > 151*time.Second {
		t.Fatalf("ttl window %v want ~90s+60s backdate", ttl)
	}
}
