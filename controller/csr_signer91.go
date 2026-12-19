package main

// Phase91 leg B: per-node agent cert identity via k8s CSR API with a
// custom signer (this controller). Why custom: built-in signers
// cannot issue a serverAuth cert with SAN=<node> to an agent
// ServiceAccount (kubelet-serving requires username
// system:node:<node>; kube-apiserver-client is clientAuth only and
// strips SANs). So the agent generates its key inside its own Pod
// (emptyDir, never leaves the Pod), submits a CSR for SAN=<its
// node>, and this signer approves+signs ONLY if the apiserver-
// attested requester identity binds to a Pod on that exact node:
//
//   - spec.username == CSR_AGENT_USERNAME (the agent SA)
//   - spec.extra authentication.kubernetes.io/pod-name + pod-uid
//     (set by the apiserver from the bound SA token, not by the
//     requester) name a Pod in CSR_AGENT_NS with that UID, the
//     agent svc label, and spec.nodeName == requested SAN
//   - extra node-name, when present, == SAN
//   - CSR: CN == single DNS SAN, no other SAN types, signature ok,
//     usages = server auth only (no client auth)
//
// Anything else is Denied via the approval subresource. The CA key
// lives only in the controller Secret (separate agent CA: it cannot
// mint controller client certs, which chain to a different CA the
// agents verify). A stolen agent key+cert for node X presented for
// node Y fails the controller SNI pin (ServerName=Y, cert SAN=X);
// a stolen agent SA token used from a Pod on X to request SAN=Y is
// denied here because the attested Pod is on X. Limit, labelled:
// an attacker who can run a Pod with the agent SA on node Y itself
// can get a Y cert -- that is node placement, not identity forgery.
//
// Both replicas run the signer; approval/status races lose with
// 409 and are ignored (deterministic decision, same checks).
// Renewal: agent re-CSRs with a fresh key before expiry; this
// signer treats it as a new CSR, same checks.

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"time"
)

type csrObj struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Metadata   struct {
		Name            string            `json:"name"`
		ResourceVersion string            `json:"resourceVersion,omitempty"`
		Labels          map[string]string `json:"labels,omitempty"`
	} `json:"metadata"`
	Spec struct {
		Request    string              `json:"request"`
		SignerName string              `json:"signerName"`
		Usages     []string            `json:"usages,omitempty"`
		Username   string              `json:"username,omitempty"`
		Groups     []string            `json:"groups,omitempty"`
		Extra      map[string][]string `json:"extra,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions  []csrCondition `json:"conditions,omitempty"`
		Certificate string         `json:"certificate,omitempty"` // base64 PEM
	} `json:"status,omitempty"`
}

type csrCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason,omitempty"`
	Message            string `json:"message,omitempty"`
	LastUpdateTime     string `json:"lastUpdateTime,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime,omitempty"`
}

type csrSigner struct {
	k8s       *k8sClient
	signer    string // signerName, e.g. rcdr.io/agent-p91b
	username  string // expected agent SA username
	ns        string // agent Pod namespace
	svcLabel  string // "key=value" required on the agent Pod
	caCert    *x509.Certificate
	caKey     crypto.Signer
	ttl       time.Duration
	pollEvery time.Duration
	seen      map[string]bool // csr name -> decision emitted (dedupe)
}

func loadCSRSigner(k8s *k8sClient, ns string) (*csrSigner, error) {
	if !envBool("CSR_SIGNER", false) {
		return nil, nil
	}
	s := &csrSigner{k8s: k8s, ns: ns, seen: map[string]bool{}}
	s.signer = os.Getenv("CSR_SIGNER_NAME")
	if s.signer == "" {
		s.signer = "rcdr.io/agent"
	}
	s.username = os.Getenv("CSR_AGENT_USERNAME")
	if s.username == "" {
		return nil, fmt.Errorf("CSR_SIGNER=1 needs CSR_AGENT_USERNAME (agent SA username)")
	}
	if v := os.Getenv("CSR_AGENT_NS"); v != "" {
		s.ns = v
	}
	s.svcLabel = os.Getenv("CSR_AGENT_SVC_LABEL")
	ttlS := envf("CSR_CERT_TTL_S", 86400)
	if ttlS < 30 || ttlS > 7*86400 {
		return nil, fmt.Errorf("CSR_CERT_TTL_S=%v: want 30..604800", ttlS)
	}
	s.ttl = time.Duration(ttlS) * time.Second
	pollS := envf("CSR_POLL_S", 1)
	if pollS < 0.2 || pollS > 30 {
		return nil, fmt.Errorf("CSR_POLL_S=%v: want 0.2..30", pollS)
	}
	s.pollEvery = time.Duration(pollS * float64(time.Second))
	caFile, keyFile := os.Getenv("CSR_CA_CERT_FILE"), os.Getenv("CSR_CA_KEY_FILE")
	if caFile == "" || keyFile == "" {
		return nil, fmt.Errorf("CSR_SIGNER=1 needs CSR_CA_CERT_FILE + CSR_CA_KEY_FILE (agent CA, controller only)")
	}
	// Phase93: CSR_CA_CERT_FILE may be a comma list / concatenated
	// bundle (dual-trust rotation window). The signing CA is the
	// bundle entry whose public key matches ca.key; other entries
	// are previous CAs kept for trust/expiry reporting only.
	_, caCerts, err := loadCABundle(caFile)
	if err != nil {
		return nil, fmt.Errorf("csr CA cert: %w", err)
	}
	emitCAExpiry("csr-signer-ca", caCerts)
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("csr CA key: %w", err)
	}
	kblk, _ := pem.Decode(keyPEM)
	if kblk == nil {
		return nil, fmt.Errorf("csr CA key: no PEM block")
	}
	var key any
	if k, err := x509.ParsePKCS8PrivateKey(kblk.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParseECPrivateKey(kblk.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS1PrivateKey(kblk.Bytes); err == nil {
		key = k
	} else {
		return nil, fmt.Errorf("csr CA key parse: unsupported key format")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("csr CA key: not a signer key")
	}
	s.caKey = signer
	keyPub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("csr CA key public: %w", err)
	}
	for _, cert := range caCerts {
		certPub, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err == nil && string(certPub) == string(keyPub) {
			s.caCert = cert
			break
		}
	}
	if s.caCert == nil {
		return nil, fmt.Errorf("csr CA cert: no cert in bundle matches ca.key (rotation bundle must contain the signing CA)")
	}
	return s, nil
}

// podInfo is the signer-relevant slice of a Pod (metadata only).
type podInfo struct {
	UID       string
	NodeName  string
	Labels    map[string]string
	Deleting  bool
	Namespace string
}

func (s *csrSigner) lookupPod(name string) (*podInfo, error) {
	var o struct {
		Metadata struct {
			UID               string            `json:"uid"`
			Namespace         string            `json:"namespace"`
			Labels            map[string]string `json:"labels"`
			DeletionTimestamp string            `json:"deletionTimestamp"`
		} `json:"metadata"`
		Spec struct {
			NodeName string `json:"nodeName"`
		} `json:"spec"`
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s",
		url.PathEscape(s.ns), url.PathEscape(name))
	if err := s.k8s.getJSON(path, 10*time.Second, &o); err != nil {
		return nil, err
	}
	return &podInfo{UID: o.Metadata.UID, NodeName: o.Spec.NodeName,
		Labels: o.Metadata.Labels, Deleting: o.Metadata.DeletionTimestamp != "",
		Namespace: o.Metadata.Namespace}, nil
}

// verifyCSR decides one CSR. lookup is injected for tests.
// Returns (san, podName, podNode, denyReason); denyReason "" = approve.
func (s *csrSigner) verifyCSR(c *csrObj, lookup func(string) (*podInfo, error)) (string, string, string, string) {
	if c.Spec.SignerName != s.signer {
		return "", "", "", "wrong-signer"
	}
	if c.Spec.Username != s.username {
		return "", "", "", "wrong-username"
	}
	usages := map[string]bool{}
	for _, u := range c.Spec.Usages {
		usages[u] = true
	}
	if !usages["server auth"] || usages["client auth"] || len(usages) != 1 {
		return "", "", "", "usages-not-server-auth-only"
	}
	pemBytes, err := base64.StdEncoding.DecodeString(c.Spec.Request)
	if err != nil {
		return "", "", "", "request-not-base64"
	}
	blk, _ := pem.Decode(pemBytes)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return "", "", "", "request-not-csr-pem"
	}
	req, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", "", "", "csr-parse-failed"
	}
	if err := req.CheckSignature(); err != nil {
		return "", "", "", "csr-signature-invalid"
	}
	if len(req.DNSNames) != 1 || len(req.IPAddresses) != 0 ||
		len(req.EmailAddresses) != 0 || len(req.URIs) != 0 {
		return "", "", "", "san-not-single-dns"
	}
	san := req.DNSNames[0]
	if req.Subject.CommonName != san {
		return "", "", "", "cn-ne-san"
	}
	if san != strings.ToLower(san) || strings.ContainsAny(san, " */\\") || san == "" {
		return "", "", "", "san-not-node-name"
	}
	extra := c.Spec.Extra
	podNames := extra["authentication.kubernetes.io/pod-name"]
	podUIDs := extra["authentication.kubernetes.io/pod-uid"]
	if len(podNames) != 1 || len(podUIDs) != 1 || podNames[0] == "" || podUIDs[0] == "" {
		// No apiserver-attested Pod binding: cannot prove which
		// node the requester runs on. Fail closed.
		return san, "", "", "no-attested-pod-binding"
	}
	podName := podNames[0]
	if nn := extra["authentication.kubernetes.io/node-name"]; len(nn) > 0 && nn[0] != san {
		return san, podName, nn[0], "attested-node-ne-san"
	}
	pod, err := lookup(podName)
	if err != nil {
		return san, podName, "", "pod-lookup-failed"
	}
	if pod.UID != podUIDs[0] {
		return san, podName, pod.NodeName, "pod-uid-mismatch"
	}
	if pod.Deleting {
		return san, podName, pod.NodeName, "pod-deleting"
	}
	if s.svcLabel != "" {
		k, v, ok := strings.Cut(s.svcLabel, "=")
		if !ok || pod.Labels[k] != v {
			return san, podName, pod.NodeName, "pod-missing-agent-label"
		}
	}
	if pod.NodeName != san {
		return san, podName, pod.NodeName, "pod-node-ne-san"
	}
	return san, podName, pod.NodeName, ""
}

func csrTerminal(c *csrObj) bool {
	if c.Status.Certificate != "" {
		return true
	}
	for _, cond := range c.Status.Conditions {
		if cond.Status == "True" &&
			(cond.Type == "Denied" || cond.Type == "Failed") {
			return true
		}
	}
	// Approved but no certificate yet is NOT terminal: the status
	// write may have failed (RBAC/transient); decide() retries the
	// signing step without re-approving.
	return false
}

func csrApproved(c *csrObj) bool {
	for _, cond := range c.Status.Conditions {
		if cond.Type == "Approved" && cond.Status == "True" {
			return true
		}
	}
	return false
}

// signCert mints the per-node server cert for an approved CSR.
func (s *csrSigner) signCert(c *csrObj, san string, now time.Time) ([]byte, string, error) {
	pemBytes, err := base64.StdEncoding.DecodeString(c.Spec.Request)
	if err != nil {
		return nil, "", err
	}
	blk, _ := pem.Decode(pemBytes)
	req, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: san},
		DNSNames:              []string{san},
		NotBefore:             now.Add(-60 * time.Second),
		NotAfter:              now.Add(s.ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, req.PublicKey, s.caKey)
	if err != nil {
		return nil, "", err
	}
	pemOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return pemOut, serial.Text(16), nil
}

func (s *csrSigner) decide(c *csrObj) {
	san, podName, podNode, deny := s.verifyCSR(c, s.lookupPod)
	decision := "approved"
	if deny != "" {
		decision = "denied"
	}
	if !s.seen[c.Metadata.Name] {
		s.seen[c.Metadata.Name] = true
		emit(map[string]any{"event": "csr-signer-decision", "csr": c.Metadata.Name,
			"decision": decision, "reason": deny, "san": san, "pod": podName,
			"pod_node": podNode, "username": c.Spec.Username,
			"extra_keys": extraKeys(c.Spec.Extra),
			"note":       "per-node CSR: approve only if apiserver-attested Pod runs on SAN node"})
	}
	now := time.Now().UTC().Format(time.RFC3339)
	condType, reason := "Approved", "RCDRNodeBound"
	msg := "attested Pod node == SAN"
	if deny != "" {
		condType, reason, msg = "Denied", "RCDRNodeMismatch", deny
	}
	if !csrApproved(c) {
		approval := *c
		approval.Status.Conditions = append(append([]csrCondition{}, c.Status.Conditions...),
			csrCondition{Type: condType, Status: "True", Reason: reason, Message: msg,
				LastUpdateTime: now, LastTransitionTime: now})
		path := "/apis/certificates.k8s.io/v1/certificatesigningrequests/" +
			url.PathEscape(c.Metadata.Name) + "/approval"
		if _, err := s.k8s.do("PUT", path, &approval, 10*time.Second); err != nil {
			if he, ok := err.(*httpError); ok && he.Code == 409 {
				return // other replica decided first
			}
			emit(map[string]any{"event": "csr-signer-error", "csr": c.Metadata.Name,
				"stage": "approval", "err": err.Error()})
			return
		}
	}
	if deny != "" {
		return
	}
	// Approved: re-read for fresh resourceVersion, then write cert.
	var fresh csrObj
	getPath := "/apis/certificates.k8s.io/v1/certificatesigningrequests/" +
		url.PathEscape(c.Metadata.Name)
	if err := s.k8s.getJSON(getPath, 10*time.Second, &fresh); err != nil {
		emit(map[string]any{"event": "csr-signer-error", "csr": c.Metadata.Name,
			"stage": "reread", "err": err.Error()})
		return
	}
	if fresh.Status.Certificate != "" {
		return // other replica signed
	}
	certPEM, serial, err := s.signCert(&fresh, san, time.Now())
	if err != nil {
		emit(map[string]any{"event": "csr-signer-error", "csr": c.Metadata.Name,
			"stage": "sign", "err": err.Error()})
		return
	}
	fresh.Status.Certificate = base64.StdEncoding.EncodeToString(certPEM)
	if _, err := s.k8s.do("PUT", getPath+"/status", &fresh, 10*time.Second); err != nil {
		if he, ok := err.(*httpError); ok && he.Code == 409 {
			return
		}
		emit(map[string]any{"event": "csr-signer-error", "csr": c.Metadata.Name,
			"stage": "status", "err": err.Error()})
		return
	}
	emit(map[string]any{"event": "csr-signer-issued", "csr": c.Metadata.Name,
		"san": san, "serial": serial, "ttl_s": s.ttl.Seconds()})
}

func extraKeys(extra map[string][]string) []string {
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	return keys
}

func (s *csrSigner) run(stop <-chan struct{}) {
	emit(map[string]any{"event": "csr-signer-config", "signer": s.signer,
		"username": s.username, "ns": s.ns, "svc_label": s.svcLabel,
		"ttl_s": s.ttl.Seconds(),
		"note":  "per-node agent certs; CA key controller-only; approve iff attested Pod node == SAN"})
	tick := time.NewTicker(s.pollEvery)
	defer tick.Stop()
	for {
		var list struct {
			Items []csrObj `json:"items"`
		}
		path := "/apis/certificates.k8s.io/v1/certificatesigningrequests?fieldSelector=" +
			url.QueryEscape("spec.signerName="+s.signer)
		if err := s.k8s.getJSON(path, 10*time.Second, &list); err != nil {
			// fieldSelector unsupported on some version: fall back to
			// unfiltered list; signerName filter below is authoritative.
			if err2 := s.k8s.getJSON("/apis/certificates.k8s.io/v1/certificatesigningrequests",
				10*time.Second, &list); err2 != nil {
				emit(map[string]any{"event": "csr-signer-error", "stage": "list", "err": err2.Error()})
				list.Items = nil
			}
		}
		for i := range list.Items {
			c := &list.Items[i]
			if c.Spec.SignerName != s.signer || csrTerminal(c) {
				continue
			}
			s.decide(c)
		}
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}
