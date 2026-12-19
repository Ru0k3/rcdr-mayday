package main

// Phase70: /totals with (1) token rotation, (2) TLS/mTLS.
// Rotation design (smallest, zero-gap): Secret volume mounted as files
// TOKEN_FILE + TOKEN_PREV_FILE (same dir, keys token/token_prev).
// Files are re-read on every request (poll is ~0.5s, file is tiny), so a
// kubelet Secret-volume update is picked up with no restart and no API
// privilege. Agent accepts current OR prev token (constant-time each).
// Safe 3-step rotation, each step waits for fingerprint pickup:
//   1. token=old, token_prev=new   (agent learns new, controller still old)
//   2. token=new, token_prev=old   (controller flips whenever its mount
//      updates; agent accepts both, so asymmetric propagation cannot 401)
//   3. token=new, no prev          (old token now rejected)
// Snapshot carries token_fp/token_prev_fp (sha256[:8], never the token)
// so the operator/controller can prove pickup before the next step.
// Env TOKEN still works when TOKEN_FILE is unset (Phase69 compat).
// If TOKEN_FILE is set but missing/empty: fail closed, 401 for all
// (healthz still ok), so a bad rotation recovers by fixing the Secret
// instead of needing a Pod restart.
// TLS: TLS_CERT_FILE+TLS_KEY_FILE => HTTPS, min TLS1.2. Optional
// TLS_CLIENT_CA_FILE => mTLS (RequireAndVerifyClientCert).
// Cert/key + client CA are reloaded from file on every handshake
// (GetCertificate/GetConfigForClient), so Secret-volume cert rotation
// needs no restart. Keep-alive conns keep the old cert until they
// reconnect. Phase93: TLS_CLIENT_CA_FILE accepts a comma list /
// concatenated bundle (dual trust old OR new client CA during
// rotation; live rotation window UNTESTED until phase93 leg C).

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type podTotal struct {
	Total       int64            `json:"total"`
	Comps       map[string]int64 `json:"comps,omitempty"`
	RootfsExact bool             `json:"rootfs_exact"`
	T           float64          `json:"t"`
	FirstTotal  int64            `json:"first_total"`
	FirstSeenT  float64          `json:"first_seen_t"`
}

type totalsStore struct {
	mu        sync.Mutex
	pods      map[string]*podTotal
	first     map[string]podTotal
	lastEvent float64
	self      map[string]any
	req       int64
	unauth    int64
	bytesOut  int64
}

var store = &totalsStore{pods: map[string]*podTotal{}, first: map[string]podTotal{}}

func (s *totalsStore) observe(kw map[string]any) {
	now := float64(time.Now().UnixMilli()) / 1000
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastEvent = now
	ev, _ := kw["event"].(string)
	switch ev {
	case "ready", "total", "reconcile":
		uid, _ := kw["uid"].(string)
		total, _ := kw["total"].(int64)
		if uid == "" {
			return
		}
		p := s.pods[uid]
		if p == nil {
			p = &podTotal{}
			s.pods[uid] = p
		}
		if f, ok := s.first[uid]; ok {
			p.FirstTotal, p.FirstSeenT = f.FirstTotal, f.FirstSeenT
		} else {
			p.FirstTotal, p.FirstSeenT = total, now
			if len(s.first) < 10000 {
				s.first[uid] = podTotal{FirstTotal: total, FirstSeenT: now}
			}
		}
		p.Total = total
		if c, ok := kw["comps"].(map[string]int64); ok {
			p.Comps = c
		}
		if v, ok := kw["rootfs_exact"].(bool); ok {
			p.RootfsExact = v
		}
		p.T = now
	case "self":
		self := map[string]any{}
		for _, k := range []string{"cpu_s", "rss_kib", "rss_hwm_kib", "watches", "overflow", "watch_failures", "t"} {
			self[k] = kw[k]
		}
		s.self = self
		if pods, ok := kw["pods"].(map[string]int64); ok {
			for uid := range s.pods {
				if _, ok := pods[uid]; !ok {
					delete(s.pods, uid)
				}
			}
			for uid, tot := range pods {
				if p := s.pods[uid]; p != nil {
					p.Total = tot
				}
			}
		}
	}
}

func tokenFP(tok string) string {
	if tok == "" {
		return ""
	}
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])[:8]
}

// acceptedTokens returns (current, prev). File mode wins over env.
func acceptedTokens() (string, string) {
	if f := os.Getenv("TOKEN_FILE"); f != "" {
		cur, _ := os.ReadFile(f)
		prev := []byte{}
		if pf := os.Getenv("TOKEN_PREV_FILE"); pf != "" {
			prev, _ = os.ReadFile(pf)
		}
		return strings.TrimSpace(string(cur)), strings.TrimSpace(string(prev))
	}
	return os.Getenv("TOKEN"), ""
}

func (s *totalsStore) snapshot() map[string]any {
	cur, prev := acceptedTokens()
	s.mu.Lock()
	defer s.mu.Unlock()
	pods := make(map[string]podTotal, len(s.pods))
	for uid, p := range s.pods {
		pods[uid] = *p
	}
	return map[string]any{
		"t":                  float64(time.Now().UnixMilli()) / 1000,
		"agent_last_event_t": s.lastEvent,
		"agent_dead":         false,
		"node_id":            os.Getenv("NODE_ID"),
		"token_fp":           tokenFP(cur),
		"token_prev_fp":      tokenFP(prev),
		"pods":               pods,
		"self":               s.self,
		"req":                s.req, "unauth": s.unauth, "bytes_out": s.bytesOut,
	}
}

// totalsHandler kept for Phase69 test shape: fixed token via env-like arg.
// token=="" means file mode (acceptedTokens decides per request).
func totalsHandler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/totals", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			w.Write([]byte(`{"error":"method not allowed"}`))
			return
		}
		cur, prev := token, ""
		if token == "" {
			cur, prev = acceptedTokens()
		}
		got := r.Header.Get("Authorization")
		ok := false
		for _, tok := range []string{cur, prev} {
			if tok != "" && subtle.ConstantTimeCompare([]byte(got), []byte("Bearer "+tok)) == 1 {
				ok = true
			}
		}
		if !ok {
			store.mu.Lock()
			store.unauth++
			store.mu.Unlock()
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		body, _ := json.Marshal(store.snapshot())
		store.mu.Lock()
		store.req++
		store.bytesOut += int64(len(body))
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	})
	return mux
}

func startTotalsServer() {
	port := os.Getenv("TOTALS_PORT")
	if port == "" {
		return
	}
	if os.Getenv("TOKEN") == "" && os.Getenv("TOKEN_FILE") == "" {
		emit(map[string]any{"event": "totals-disabled", "reason": "no TOKEN/TOKEN_FILE"})
		return
	}
	srv := &http.Server{
		Addr:         "0.0.0.0:" + port,
		Handler:      totalsHandler(""), // file/env decided per request
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	certFile, keyFile := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	if certFile == "" && keyFile == "" {
		emit(map[string]any{"event": "totals-listening", "tls": false, "mtls": false})
		go srv.ListenAndServe()
		return
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		emit(map[string]any{"event": "totals-disabled", "reason": "tls load: " + err.Error()})
		return
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(certFile, keyFile) // reload: rotation, no restart
			if err != nil {
				return nil, err
			}
			return &c, nil
		}}
	mtls := false
	if caFile := os.Getenv("TLS_CLIENT_CA_FILE"); caFile != "" {
		loadCA := func() (*x509.CertPool, error) {
			pool, caCerts, err := loadCABundle(caFile)
			if err == nil {
				// Leg C: re-check expiry per handshake; dedupe
				// (warn-state key) emits only on threshold crossing.
				emitCAExpiry("client-ca", caCerts)
			}
			return pool, err
		}
		if _, caCerts, err := loadCABundle(caFile); err != nil {
			emit(map[string]any{"event": "totals-disabled", "reason": "client CA load failed: " + err.Error()})
			return
		} else {
			emitCAExpiry("client-ca", caCerts)
		}
		if b, err := os.ReadFile(certFile); err == nil {
			if leaf, err := parseCertsPEM(b); err == nil {
				emitCAExpiry("agent-server-cert", leaf[:1])
			}
		}
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		tlsCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			pool, err := loadCA() // reload client CA per handshake
			if err != nil {
				return nil, err
			}
			c := tlsCfg.Clone()
			c.ClientCAs = pool
			c.GetConfigForClient = nil
			return c, nil
		}
		mtls = true
	}
	srv.TLSConfig = tlsCfg
	emit(map[string]any{"event": "totals-listening", "tls": true, "mtls": mtls})
	// cert already in TLSConfig; empty file args are correct here.
	go srv.ListenAndServeTLS("", "")
}
