package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var serial int64 = 1000

func mint(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey,
	cn string, dns []string, usage x509.ExtKeyUsage, isCA bool) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(2 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames: dns, BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	parent, signer := tmpl, key
	if caCert != nil {
		parent, signer = caCert, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ = x509.ParseCertificate(der)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, _ := x509.MarshalECPrivateKey(key)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	return
}

type fixture struct {
	dir        string
	caPEM      []byte
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	cliCertPEM []byte
	cliKeyPEM  []byte
	seenAuth   chan string
	seenSNI    chan string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir(), seenAuth: make(chan string, 64), seenSNI: make(chan string, 64)}
	f.caPEM, _, f.caCert, f.caKey = mint(t, nil, nil, "test-ca", nil, x509.ExtKeyUsageAny, true)
	f.cliCertPEM, f.cliKeyPEM, _, _ = mint(t, f.caCert, f.caKey, "rcdr-controller", nil, x509.ExtKeyUsageClientAuth, false)
	os.WriteFile(filepath.Join(f.dir, "ca.crt"), f.caPEM, 0o600)
	os.WriteFile(filepath.Join(f.dir, "cli.crt"), f.cliCertPEM, 0o600)
	os.WriteFile(filepath.Join(f.dir, "cli.key"), f.cliKeyPEM, 0o600)
	return f
}

func (f *fixture) client(port int) *client {
	c := &client{port: port, timeout: 400 * time.Millisecond,
		recycleBefore: time.Hour, recycleEvery: 10 * time.Second,
		caFile: filepath.Join(f.dir, "ca.crt"), certFile: filepath.Join(f.dir, "cli.crt"),
		keyFile:    filepath.Join(f.dir, "cli.key"),
		transports: map[string]*http.Transport{}, names: map[string]string{}, ports: map[string]int{},
		lastRecycle: map[string]time.Time{}}
	if err := c.loadMaterial(); err != nil {
		panic(err)
	}
	return c
}

// serve one mTLS agent on 127.0.0.1:<port> with cert SAN=nodeName.
func (f *fixture) serve(t *testing.T, nodeName string, totalMiB int64) int {
	t.Helper()
	certPEM, keyPEM, _, _ := mint(t, f.caCert, f.caKey, nodeName, []string{nodeName}, x509.ExtKeyUsageServerAuth, false)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(f.caPEM)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: pool, MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			f.seenSNI <- hi.ServerName
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	mux := http.NewServeMux()
	mux.HandleFunc("/totals", func(w http.ResponseWriter, r *http.Request) {
		f.seenAuth <- r.Header.Get("Authorization")
		json.NewEncoder(w).Encode(map[string]any{
			"agent_last_event_t": float64(time.Now().UnixNano()) / 1e9,
			"node_id":            nodeName, "token_fp": "local",
			"pods": map[string]any{"uid-0": map[string]any{
				"name": "w-0", "total": totalMiB * Mi, "first_total": 0,
				"first_seen_t": float64(time.Now().Unix()) - 100}}})
	})
	go http.Serve(ln, mux)
	return ln.Addr().(*net.TCPAddr).Port
}

func TestPollOKTokenAndSNI(t *testing.T) {
	f := newFixture(t)
	port := f.serve(t, "node-a", 50)
	d, _, err := f.client(port).poll(context.Background(), AgentRef{IP: "127.0.0.1", ServerName: "node-a"}, "tok123")
	if err != nil {
		t.Fatal(err)
	}
	if d.Pods["uid-0"].Total != 50*Mi || d.NodeID != "node-a" {
		t.Fatalf("bad payload %+v", d)
	}
	if auth := <-f.seenAuth; auth != "Bearer tok123" {
		t.Fatalf("auth header %q", auth)
	}
	if sni := <-f.seenSNI; sni != "node-a" {
		t.Fatalf("sni %q", sni)
	}
}

func TestSwappedSNIRejected(t *testing.T) {
	f := newFixture(t)
	portA := f.serve(t, "node-a", 50)
	portB := f.serve(t, "node-b", 50)
	c := f.client(portA)
	// A pinned as node-b, B pinned as node-a: both must fail hostname check.
	if _, _, err := c.poll(context.Background(), AgentRef{IP: "127.0.0.1", ServerName: "node-b"}, "tok"); err == nil ||
		!strings.Contains(err.Error(), "certificate") {
		t.Fatalf("swapped A should reject with cert error, got %v", err)
	}
	c2 := f.client(portB)
	if _, _, err := c2.poll(context.Background(), AgentRef{IP: "127.0.0.1", ServerName: "node-a"}, "tok"); err == nil ||
		!strings.Contains(err.Error(), "certificate") {
		t.Fatalf("swapped B should reject with cert error, got %v", err)
	}
	// Correct pin still works after the rejects.
	if _, _, err := c.poll(context.Background(), AgentRef{IP: "127.0.0.1", ServerName: "node-a"}, "tok"); err != nil {
		t.Fatalf("correct pin after swap: %v", err)
	}
}

func TestUnreachableBoundedByTimeout(t *testing.T) {
	f := newFixture(t)
	// Blackhole: accept TCP, never speak TLS.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(3 * time.Second); conn.Close() }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	t0 := time.Now()
	_, _, err = f.client(port).poll(context.Background(), AgentRef{IP: "127.0.0.1", ServerName: "node-x"}, "tok")
	el := time.Since(t0)
	if err == nil {
		t.Fatal("blackhole must error")
	}
	if el > 900*time.Millisecond {
		t.Fatalf("blackhole poll took %v, want <=~0.4s timeout bound", el)
	}
	// Refused: nothing listening.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	p2 := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	t0 = time.Now()
	if _, _, err := f.client(p2).poll(context.Background(), AgentRef{IP: "127.0.0.1", ServerName: "node-x"}, "tok"); err == nil {
		t.Fatal("refused must error")
	}
	if time.Since(t0) > 900*time.Millisecond {
		t.Fatal("refused poll too slow")
	}
}

func TestParseEndpoints(t *testing.T) {
	refs, err := parseEndpoints([]byte(`{"subsets":[{"addresses":[
		{"ip":"10.0.0.1","nodeName":"node-a","targetRef":{"name":"agent-x"}},
		{"ip":"10.0.0.2","targetRef":{"name":"node-b"}},
		{"ip":"10.0.0.3","nodeName":"node-c"},
		{"ip":"10.0.0.3","nodeName":"node-z"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []AgentRef{{IP: "10.0.0.1", ServerName: "node-a", Node: "node-a"}, {IP: "10.0.0.2", ServerName: "node-b"}, {IP: "10.0.0.3", ServerName: ""}}
	if len(refs) != len(want) {
		t.Fatalf("refs %+v", refs)
	}
	for i := range want {
		if refs[i] != want[i] {
			t.Fatalf("refs[%d]=%+v want %+v", i, refs[i], want[i])
		}
	}
}

// Phase84 final audit: TLS-material reload + cert-expiry recycle
// were code-present but UNTESTED. CA file swapped -> prepare()
// reloads (key change) -> old-CA server rejected; CA restored ->
// prepare() reloads -> poll ok again. Recycle: peer cert inside
// recycleBefore window -> lastRecycle stamped, poll still ok.
func TestTLSMaterialReloadAndRecycle(t *testing.T) {
	f := newFixture(t)
	port := f.serve(t, "node-a", 50)
	c := f.client(port)
	ref := AgentRef{IP: "127.0.0.1", ServerName: "node-a"}
	if _, _, err := c.poll(context.Background(), ref, "tok"); err != nil {
		t.Fatalf("initial poll: %v", err)
	}
	// recycle due: cert NotAfter ~2h, window 3h, every=0
	c.recycleBefore = 3 * time.Hour
	c.recycleEvery = 0
	if _, _, err := c.poll(context.Background(), ref, "tok"); err != nil {
		t.Fatalf("recycle poll: %v", err)
	}
	if c.lastRecycle["127.0.0.1"].IsZero() {
		t.Fatal("cert-expiry recycle not stamped")
	}
	// rotate CA file to a different CA: prepare must reload and
	// the old-CA server must then fail verification (fail closed)
	otherPEM, _, _, _ := mint(t, nil, nil, "other-ca", nil, x509.ExtKeyUsageAny, true)
	caPath := filepath.Join(f.dir, "ca.crt")
	if err := os.WriteFile(caPath, otherPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c.prepare()
	if _, _, err := c.poll(context.Background(), ref, "tok"); err == nil {
		t.Fatal("poll after CA rotation must fail against old-CA server")
	}
	// restore original CA: reload again, poll ok, no restart
	if err := os.WriteFile(caPath, f.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c.prepare()
	if _, _, err := c.poll(context.Background(), ref, "tok"); err != nil {
		t.Fatalf("poll after CA restore: %v", err)
	}
}
