package main

// Phase86 leg A: k8s list-watch (Pods + EndpointSlices), stdlib
// only. One generic loop: LIST, then WATCH from list
// resourceVersion with bookmarks. Disconnect/EOF: resume watch
// from last resourceVersion. 410 Gone (watch request or ERROR
// event): full relist. Other errors: backoff 0.5s..5s, then
// relist (never spin, never silently stop). Snapshot callbacks
// get the full item set, so main-loop apply is a simple diff
// and event ordering bugs cannot leak stale targets/refs.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// watchTimeoutS: server-side watch timeout; resume from rv on
// clean close. Env WATCH_TIMEOUT_S (main sets, clamp 1..300).
// Short value = live disconnect-recovery test seam.
var watchTimeoutS = 120

// watchForceOldRV: test seam (env WATCH_FORCE_OLD_RV=1). First
// watch of each stream uses resourceVersion=1, which a real
// apiserver with compacted etcd answers 410 Expired, proving
// live relist recovery. Default off, never set in production.
var watchForceOldRV = false

type watchStats struct {
	events     atomic.Int64
	relists    atomic.Int64
	reconnects atomic.Int64
	errors     atomic.Int64
}

type watchEvent struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

// listWatch runs until stop closes. listPath is the LIST path
// (with selector query). onSnapshot receives uid/name->raw item
// copies after list and after every change event.
// keyOf extracts the map key from a raw item ("" = skip item).
func (k *k8sClient) listWatch(stop <-chan struct{}, label, listPath string,
	keyOf func(json.RawMessage) string,
	onSnapshot func(map[string]json.RawMessage),
	stats *watchStats) {
	backoff := 500 * time.Millisecond
	items := map[string]json.RawMessage{}
	rv := ""
	needList := true
	forcedOldRV := false
	for {
		select {
		case <-stop:
			return
		default:
		}
		if needList {
			raw, err := k.do("GET", listPath, nil, 10*time.Second)
			if err != nil {
				stats.errors.Add(1)
				emit(map[string]any{"event": "watch-list-error", "kind": label,
					"err": trunc(err.Error(), 120)})
				if !sleepOrStop(stop, backoff) {
					return
				}
				backoff = nextBackoff(backoff)
				continue
			}
			var lst struct {
				Metadata struct {
					ResourceVersion string `json:"resourceVersion"`
				} `json:"metadata"`
				Items []json.RawMessage `json:"items"`
			}
			if err := json.Unmarshal(raw, &lst); err != nil {
				stats.errors.Add(1)
				emit(map[string]any{"event": "watch-list-error", "kind": label,
					"err": "parse: " + trunc(err.Error(), 120)})
				if !sleepOrStop(stop, backoff) {
					return
				}
				backoff = nextBackoff(backoff)
				continue
			}
			items = map[string]json.RawMessage{}
			for _, it := range lst.Items {
				if key := keyOf(it); key != "" {
					items[key] = it
				}
			}
			rv = lst.Metadata.ResourceVersion
			needList = false
			backoff = 500 * time.Millisecond
			onSnapshot(copyItems(items))
			emit(map[string]any{"event": "watch-listed", "kind": label,
				"items": len(items), "resource_version": rv})
		}
		// WATCH from rv. timeoutSeconds: server closes cleanly,
		// we resume from last rv (bookmarks keep rv fresh).
		sep := "?"
		if strings.Contains(listPath, "?") {
			sep = "&"
		}
		watchRV := rv
		if watchForceOldRV && !forcedOldRV {
			watchRV, forcedOldRV = "1", true
			emit(map[string]any{"event": "watch-force-old-rv", "kind": label,
				"note": "test seam: first watch rv=1, expect real apiserver 410 then relist"})
		}
		watchPath := listPath + sep + "watch=1&allowWatchBookmarks=true" +
			fmt.Sprintf("&timeoutSeconds=%d&resourceVersion=", watchTimeoutS) + url.QueryEscape(watchRV)
		newRV, gone, err := k.watchOnce(stop, watchPath, items, keyOf, onSnapshot, stats)
		if newRV != "" {
			rv = newRV
		}
		select {
		case <-stop:
			return
		default:
		}
		if gone {
			stats.relists.Add(1)
			needList = true
			emit(map[string]any{"event": "watch-relist", "kind": label,
				"reason": "410-gone"})
			continue
		}
		if err != nil {
			stats.errors.Add(1)
			emit(map[string]any{"event": "watch-error", "kind": label,
				"err": trunc(err.Error(), 120), "note": "resume from last rv; relist on 410"})
			if !sleepOrStop(stop, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
		} else {
			backoff = 500 * time.Millisecond
		}
		stats.reconnects.Add(1)
	}
}

func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > 5*time.Second {
		return 5 * time.Second
	}
	return d
}

func sleepOrStop(stop <-chan struct{}, d time.Duration) bool {
	select {
	case <-stop:
		return false
	case <-time.After(d):
		return true
	}
}

func copyItems(in map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

// watchOnce streams one watch request. Returns last rv seen,
// gone=true on 410 (caller relists), err on other failure.
// Clean server timeout/EOF: err=nil (caller resumes).
func (k *k8sClient) watchOnce(stop <-chan struct{}, path string,
	items map[string]json.RawMessage,
	keyOf func(json.RawMessage) string,
	onSnapshot func(map[string]json.RawMessage),
	stats *watchStats) (string, bool, error) {
	req, err := http.NewRequest("GET", k.base+path, nil)
	if err != nil {
		return "", false, err
	}
	if tok, err := os.ReadFile(k.tokenFile); err == nil {
		if t := strings.TrimSpace(string(tok)); t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		}
	}
	req.Header.Set("Accept", "application/json")
	hc := &http.Client{Transport: k.hc.Transport} // no Timeout: stream
	k.apiRequests.Add(1)
	resp, err := hc.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	// Close body when stop fires so decoder unblocks.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			resp.Body.Close()
		case <-done:
		}
	}()
	if resp.StatusCode == 410 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return "", true, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		k.apiBytes.Add(int64(len(raw)))
		return "", false, &httpError{Code: resp.StatusCode, Body: trunc(string(raw), 200)}
	}
	dec := json.NewDecoder(countingReader{resp.Body, &k.apiBytes})
	lastRV := ""
	for {
		var ev watchEvent
		if err := dec.Decode(&ev); err != nil {
			select {
			case <-stop:
				return lastRV, false, nil
			default:
			}
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return lastRV, false, nil // clean close: resume
			}
			return lastRV, false, err
		}
		stats.events.Add(1)
		var meta struct {
			Metadata struct {
				ResourceVersion string `json:"resourceVersion"`
			} `json:"metadata"`
			Code int `json:"code"` // Status object on ERROR
		}
		_ = json.Unmarshal(ev.Object, &meta)
		if meta.Metadata.ResourceVersion != "" {
			lastRV = meta.Metadata.ResourceVersion
		}
		switch ev.Type {
		case "BOOKMARK":
			// rv already updated
		case "ERROR":
			if meta.Code == 410 {
				return lastRV, true, nil
			}
			return lastRV, false, fmt.Errorf("watch ERROR code %d", meta.Code)
		case "ADDED", "MODIFIED":
			if key := keyOf(ev.Object); key != "" {
				items[key] = ev.Object
				onSnapshot(copyItems(items))
			}
		case "DELETED":
			if key := keyOf(ev.Object); key != "" {
				if _, ok := items[key]; ok {
					delete(items, key)
					onSnapshot(copyItems(items))
				}
			}
		default:
			// unknown event type: ignore, stream stays valid
		}
	}
}

func podKey(raw json.RawMessage) string {
	var p struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	return p.Metadata.UID
}

func sliceKey(raw json.RawMessage) string {
	var s struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s.Metadata.Name
}

// refsFromSliceItems recomputes discovery refs from a snapshot
// of EndpointSlice objects (watch mode).
func refsFromSliceItems(items map[string]json.RawMessage) ([]AgentRef, error) {
	list := make([]json.RawMessage, 0, len(items))
	for _, raw := range items {
		list = append(list, raw)
	}
	raw, err := json.Marshal(map[string]any{"kind": "EndpointSliceList", "items": list})
	if err != nil {
		return nil, err
	}
	return parseEndpointSlices(raw)
}
