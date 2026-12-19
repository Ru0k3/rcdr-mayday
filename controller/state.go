package main

// Persisted controller state (STATE_FILE): per-uid warn_abs,
// warned (once-only dedupe across restart), estimator B, warn
// source/time. This is the local seam replacing p84's Pod
// annotation persist (warned=<uid> + warn-abs-bytes + est-b-bytes
// annotations, uid-fenced); annotation persist itself is NOT
// ported in this prototype (labelled gap). Writes are atomic
// (tmp file + rename in same dir) so a crash mid-write cannot
// leave a torn state file that would re-warn or lose a baseline.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type uidState struct {
	Name    string  `json:"name"`
	WarnAbs int64   `json:"warn_abs,omitempty"`
	Warned  bool    `json:"warned,omitempty"`
	EstB    *int64  `json:"est_b,omitempty"`
	Source  string  `json:"source,omitempty"`
	WarnedT float64 `json:"warned_t,omitempty"`
}

type stateStore struct {
	path string
	mu   sync.Mutex
	data map[string]*uidState
}

func loadState(path string) (*stateStore, error) {
	s := &stateStore{path: path, data: map[string]*uidState{}}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return s, err
	}
	if len(raw) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return s, err
	}
	if s.data == nil {
		s.data = map[string]*uidState{}
	}
	return s, nil
}

func (s *stateStore) get(uid string) *uidState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.data[uid]; ok {
		cp := *v
		return &cp
	}
	return nil
}

// update mutates one uid entry and persists atomically.
// No-op persist when path == "" (in-memory only, labelled).
func (s *stateStore) update(uid string, fn func(*uidState)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[uid]
	if !ok {
		v = &uidState{}
		s.data[uid] = v
	}
	fn(v)
	if s.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(s.data, "", " ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".rcdr-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, s.path)
}

// delete removes one uid entry (phase86: dynamic target Pod
// deleted; no leak, no stale warned resurrection).
func (s *stateStore) delete(uid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data[uid]; !ok {
		return nil
	}
	delete(s.data, uid)
	if s.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(s.data, "", " ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".rcdr-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, s.path)
}
