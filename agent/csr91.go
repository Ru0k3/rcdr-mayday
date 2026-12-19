package main

// Phase91 leg B: per-node cert identity, agent side. With
// CSR_MODE=1 the agent generates a fresh ECDSA key inside its own
// Pod (emptyDir at TLS_CERT_FILE/TLS_KEY_FILE, key never leaves the
// Pod, no agent cert Secret at all), submits a k8s CSR for
// SAN=CSR_SAN (default NODE_ID, set from fieldRef spec.nodeName in
// the DaemonSet) to the custom signer in the controller, waits for
// the signed cert, and only then starts the totals TLS server
// (readiness stays false until identity is proven). The signer
// approves only if the apiserver-attested Pod (bound SA token
// extra) runs on the SAN node, so this Pod cannot obtain another
// node's cert by lying in CSR_SAN/NODE_ID: it gets Denied, logs
// csr-denied, retries slowly, and never serves totals.
//
// Renewal: background loop re-CSRs with a NEW key when the current
// cert is within CERT_RENEW_BEFORE_S of expiry, atomically replaces
// key+cert files (totals server reloads per handshake), emits
// csr-cert-renewed. On renewal failure the old cert keeps serving
// until expiry; retry every 10s. Rotation is therefore no-restart.
//
// Env: CSR_MODE, CSR_SIGNER_NAME (rcdr.io/agent), CSR_SAN,
// POD_NAME/POD_UID (downward API, CSR name uniqueness + label app),
// CERT_RENEW_BEFORE_S (3600), K8S_API_BASE / K8S_TOKEN_FILE /
// K8S_CA_FILE (SA defaults).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type csrClient struct {
	base      string
	tokenFile string
	hc        *http.Client
	signer    string
	san       string
	labelApp  string
}

// k8sAPIBase: explicit env wins, else kubelet-injected apiserver
// IP (no cluster DNS: leg A proved CoreDNS can NXDOMAIN everything),
// DNS name only as last fallback. Same rule as controller k8s.go.
func k8sAPIBase() string {
	if v := os.Getenv("K8S_API_BASE"); v != "" {
		return v
	}
	if h := os.Getenv("KUBERNETES_SERVICE_HOST"); h != "" {
		port := os.Getenv("KUBERNETES_SERVICE_PORT")
		if port == "" {
			port = "443"
		}
		if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
			h = "[" + h + "]"
		}
		return "https://" + h + ":" + port
	}
	return "https://kubernetes.default.svc"
}

func newCSRClient() (*csrClient, error) {
	base := k8sAPIBase()
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad K8S_API_BASE %q", base)
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("K8S_API_BASE http non-loopback refused (SA token cleartext)")
		}
	} else if u.Scheme != "https" {
		return nil, fmt.Errorf("K8S_API_BASE scheme must be https")
	}
	tokenFile := os.Getenv("K8S_TOKEN_FILE")
	if tokenFile == "" {
		tokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	}
	tr := &http.Transport{Proxy: nil}
	if u.Scheme == "https" {
		caFile := os.Getenv("K8S_CA_FILE")
		if caFile == "" {
			caFile = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
		}
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("k8s CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("k8s CA file: no certificates parsed")
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}
	signer := os.Getenv("CSR_SIGNER_NAME")
	if signer == "" {
		signer = "rcdr.io/agent"
	}
	san := os.Getenv("CSR_SAN")
	if san == "" {
		san = os.Getenv("NODE_ID")
	}
	if san == "" {
		return nil, fmt.Errorf("CSR_MODE=1 needs CSR_SAN or NODE_ID (node name)")
	}
	labelApp := os.Getenv("CSR_LABEL_APP")
	if labelApp == "" {
		labelApp = "rcdr-agent"
	}
	return &csrClient{base: strings.TrimRight(base, "/"), tokenFile: tokenFile,
		hc:     &http.Client{Transport: tr, Timeout: 10 * time.Second},
		signer: signer, san: san, labelApp: labelApp}, nil
}

func (c *csrClient) do(method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if tok, err := os.ReadFile(c.tokenFile); err == nil {
		if t := strings.TrimSpace(string(tok)); t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, err
}

// buildCSRPEM makes a fresh key + CSR for san. Returns key PEM, CSR PEM.
func buildCSRPEM(san string) (keyPEM, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: san},
			DNSNames: []string{san}}, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func csrName() string {
	uid := os.Getenv("POD_UID")
	uid = strings.ReplaceAll(uid, "-", "")
	if len(uid) > 12 {
		uid = uid[:12]
	}
	if uid == "" {
		uid = "nopoduid"
	}
	var b [3]byte
	rand.Read(b[:])
	return "rcdr-agent-" + uid + "-" + hex.EncodeToString(b[:])
}

// obtainCert runs one CSR attempt. Returns cert PEM + key PEM, or
// denied=true when the signer Denied (identity mismatch), or error.
func (c *csrClient) obtainCert(timeout time.Duration) (certPEM, keyPEM []byte, denied bool, err error) {
	keyPEM, csrPEM, err := buildCSRPEM(c.san)
	if err != nil {
		return nil, nil, false, err
	}
	name := csrName()
	body := map[string]any{
		"apiVersion": "certificates.k8s.io/v1",
		"kind":       "CertificateSigningRequest",
		"metadata":   map[string]any{"name": name, "labels": map[string]any{"app": c.labelApp}},
		"spec": map[string]any{
			"request":    base64.StdEncoding.EncodeToString(csrPEM),
			"signerName": c.signer,
			"usages":     []string{"server auth"},
		},
	}
	code, raw, err := c.do("POST", "/apis/certificates.k8s.io/v1/certificatesigningrequests", body)
	if err != nil {
		return nil, nil, false, err
	}
	if code < 200 || code >= 300 {
		return nil, nil, false, fmt.Errorf("csr create http %d: %s", code, snip(raw))
	}
	emit(map[string]any{"event": "csr-submitted", "csr": name, "san": c.san, "signer": c.signer})
	defer func() { // best-effort cleanup; harness also deletes by label
		c.do("DELETE", "/apis/certificates.k8s.io/v1/certificatesigningrequests/"+url.PathEscape(name), nil)
	}()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		code, raw, err := c.do("GET",
			"/apis/certificates.k8s.io/v1/certificatesigningrequests/"+url.PathEscape(name), nil)
		if err == nil && code >= 200 && code < 300 {
			var o struct {
				Status struct {
					Certificate string `json:"certificate"`
					Conditions  []struct {
						Type   string `json:"type"`
						Status string `json:"status"`
						Reason string `json:"reason"`
					} `json:"conditions"`
				} `json:"status"`
			}
			if json.Unmarshal(raw, &o) == nil {
				if o.Status.Certificate != "" {
					certPEM, err := base64.StdEncoding.DecodeString(o.Status.Certificate)
					if err != nil {
						return nil, nil, false, fmt.Errorf("cert not base64: %w", err)
					}
					return certPEM, keyPEM, false, nil
				}
				for _, cond := range o.Status.Conditions {
					if cond.Type == "Denied" && cond.Status == "True" {
						emit(map[string]any{"event": "csr-denied", "csr": name,
							"san": c.san, "reason": cond.Reason,
							"note": "signer refused: attested Pod node != SAN (or identity check failed); totals NOT served"})
						return nil, nil, true, nil
					}
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil, nil, false, fmt.Errorf("csr %s: no cert within %s", name, timeout)
}

func snip(b []byte) string {
	if len(b) > 200 {
		return string(b[:200])
	}
	return string(b)
}

// writePair atomically replaces key then cert (totals reloads per
// handshake; a handshake between the two renames can fail once and
// the next poll succeeds -- labelled, bounded).
func writePair(certFile, keyFile string, certPEM, keyPEM []byte) error {
	for _, f := range []struct {
		path string
		data []byte
		perm os.FileMode
	}{{keyFile, keyPEM, 0o600}, {certFile, certPEM, 0o644}} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return err
		}
		tmp := f.path + ".tmp"
		if err := os.WriteFile(tmp, f.data, f.perm); err != nil {
			return err
		}
		if err := os.Rename(tmp, f.path); err != nil {
			return err
		}
	}
	return nil
}

func certInfo(certPEM []byte) (serial string, notAfter time.Time, dns []string, err error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return "", time.Time{}, nil, fmt.Errorf("no PEM block")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	return cert.SerialNumber.Text(16), cert.NotAfter, cert.DNSNames, nil
}

// renewDueIn: seconds until renewal should start (<=0 = now).
func renewDueIn(notAfter time.Time, renewBefore time.Duration, now time.Time) time.Duration {
	return notAfter.Add(-renewBefore).Sub(now)
}

// ensureAgentCert blocks until the first per-node cert is installed
// (CSR_MODE only), then starts the renewal goroutine. Denied =
// identity mismatch: retry every 60s, never serve totals meanwhile.
func ensureAgentCert() {
	if os.Getenv("CSR_MODE") != "1" {
		return
	}
	certFile, keyFile := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	if certFile == "" || keyFile == "" {
		emit(map[string]any{"event": "csr-fatal", "reason": "CSR_MODE=1 needs TLS_CERT_FILE+TLS_KEY_FILE (emptyDir paths)"})
		os.Exit(2)
	}
	c, err := newCSRClient()
	if err != nil {
		emit(map[string]any{"event": "csr-fatal", "reason": err.Error()})
		os.Exit(2)
	}
	renewBefore := time.Duration(envFloat("CERT_RENEW_BEFORE_S", 3600)) * time.Second
	for {
		certPEM, keyPEM, denied, err := c.obtainCert(60 * time.Second)
		if err == nil && !denied {
			if werr := writePair(certFile, keyFile, certPEM, keyPEM); werr != nil {
				emit(map[string]any{"event": "csr-error", "stage": "write", "err": werr.Error()})
				time.Sleep(10 * time.Second)
				continue
			}
			serial, notAfter, dns, _ := certInfo(certPEM)
			emit(map[string]any{"event": "csr-cert-installed", "san": c.san,
				"dns": dns, "serial": serial, "not_after": notAfter.Unix(),
				"renew_before_s": renewBefore.Seconds()})
			go renewLoop(c, certFile, keyFile, renewBefore, notAfter)
			return
		}
		if denied {
			time.Sleep(60 * time.Second) // identity mismatch: slow retry, no totals
			continue
		}
		emit(map[string]any{"event": "csr-error", "stage": "obtain", "err": err.Error()})
		time.Sleep(10 * time.Second)
	}
}

func renewLoop(c *csrClient, certFile, keyFile string, renewBefore time.Duration, notAfter time.Time) {
	for {
		wait := time.Until(notAfter.Add(-renewBefore))
		if wait > 0 {
			time.Sleep(wait)
		}
		certPEM, keyPEM, denied, err := c.obtainCert(60 * time.Second)
		if err != nil || denied {
			emit(map[string]any{"event": "csr-renew-error", "denied": denied,
				"err": fmt.Sprint(err), "note": "old cert keeps serving until expiry; retry 10s"})
			time.Sleep(10 * time.Second)
			continue
		}
		if werr := writePair(certFile, keyFile, certPEM, keyPEM); werr != nil {
			emit(map[string]any{"event": "csr-renew-error", "stage": "write", "err": werr.Error()})
			time.Sleep(10 * time.Second)
			continue
		}
		serial, na, dns, _ := certInfo(certPEM)
		notAfter = na
		emit(map[string]any{"event": "csr-cert-renewed", "san": c.san, "dns": dns,
			"serial": serial, "not_after": na.Unix()})
	}
}
