package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Phase91 leg B: agent CSR build + obtain flow vs fake apiserver.
func TestCSR91Build(t *testing.T) {
	keyPEM, csrPEM, err := buildCSRPEM("node-a")
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(csrPEM)
	req, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if req.Subject.CommonName != "node-a" || len(req.DNSNames) != 1 || req.DNSNames[0] != "node-a" {
		t.Fatalf("CSR CN/SAN wrong: %s %v", req.Subject.CommonName, req.DNSNames)
	}
	if err := req.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	kblk, _ := pem.Decode(keyPEM)
	if _, err := x509.ParseECPrivateKey(kblk.Bytes); err != nil {
		t.Fatal(err)
	}
}

func TestCSR91ObtainAndDenied(t *testing.T) {
	// Test CA signs whatever CSR arrives (signer checks are ctrl-side).
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	deny := false
	var gotUsages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST":
			var body struct {
				Spec struct {
					Request string   `json:"request"`
					Usages  []string `json:"usages"`
				} `json:"spec"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			gotUsages = body.Spec.Usages
			pemBytes, _ := base64.StdEncoding.DecodeString(body.Spec.Request)
			blk, _ := pem.Decode(pemBytes)
			req, _ := x509.ParseCertificateRequest(blk.Bytes)
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(7),
				Subject: pkix.Name{CommonName: req.DNSNames[0]}, DNSNames: req.DNSNames,
				NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, req.PublicKey, caKey)
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			// stash in a package-level via closure variable file
			os.WriteFile(filepath.Join(os.TempDir(), "csr91-test-cert.pem"), certPEM, 0o600)
			json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"name": "x"}})
		case r.Method == "GET":
			if deny {
				json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{
					"conditions": []map[string]any{{"type": "Denied", "status": "True", "reason": "RCDRNodeMismatch"}}}})
				return
			}
			certPEM, _ := os.ReadFile(filepath.Join(os.TempDir(), "csr91-test-cert.pem"))
			json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{
				"certificate": base64.StdEncoding.EncodeToString(certPEM)}})
		case r.Method == "DELETE":
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tok, []byte("tok"), 0o600)
	c := &csrClient{base: srv.URL, tokenFile: tok, hc: srv.Client(),
		signer: "rcdr.io/agent-p91b", san: "node-a", labelApp: "p91b"}
	certPEM, keyPEM, denied, err := c.obtainCert(10 * time.Second)
	if err != nil || denied {
		t.Fatalf("obtain denied=%v err=%v", denied, err)
	}
	if len(gotUsages) != 1 || gotUsages[0] != "server auth" {
		t.Fatalf("usages=%v", gotUsages)
	}
	serial, notAfter, dns, err := certInfo(certPEM)
	if err != nil || serial == "" || len(dns) != 1 || dns[0] != "node-a" || time.Until(notAfter) <= 0 {
		t.Fatalf("certInfo serial=%s dns=%v err=%v", serial, dns, err)
	}
	// writePair + renewDueIn
	dir := t.TempDir()
	if err := writePair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, "tls.key"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key perm %v want 0600", st.Mode().Perm())
	}
	now := time.Now()
	if d := renewDueIn(now.Add(time.Hour), 10*time.Minute, now); d < 49*time.Minute || d > 51*time.Minute {
		t.Fatalf("renewDueIn=%v want ~50m", d)
	}
	// Denied path
	deny = true
	_, _, denied, err = c.obtainCert(10 * time.Second)
	if err != nil || !denied {
		t.Fatalf("denied path denied=%v err=%v", denied, err)
	}
	if !strings.HasPrefix(csrName(), "rcdr-agent-") {
		t.Fatal("csr name prefix")
	}
}

// Phase91 final audit: CSR client must not need cluster DNS.
func TestK8sAPIBase91h(t *testing.T) {
	t.Setenv("K8S_API_BASE", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	if got := k8sAPIBase(); got != "https://10.96.0.1:443" {
		t.Fatalf("ip base = %q", got)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
	if got := k8sAPIBase(); got != "https://[fd00::1]:443" {
		t.Fatalf("ipv6 base = %q", got)
	}
	t.Setenv("K8S_API_BASE", "https://example.invalid:6443")
	if got := k8sAPIBase(); got != "https://example.invalid:6443" {
		t.Fatalf("explicit base = %q", got)
	}
}
