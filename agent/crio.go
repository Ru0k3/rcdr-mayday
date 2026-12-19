package main

// CRI-O attribution (Phase57 prototype, Phase58 live-verified,
// Phase59 integrated + both record filenames).
// Record files under <graphroot>/overlay-containers/:
//   volatile-containers.json (live on CRI-O 1.35.7, Phase58)
//   containers.json          (persistent/podman-style, Phase56 docs)
// Both are read and merged, dedupe by container id (volatile wins on
// duplicate: it is the live CRI-O record). layer -> overlay/<layer>/diff,
// grouped by metadata.pod-id, identity from sandbox (pod:true) uid.
// Safety: never double-count a shared layer, never guess an orphan's
// Pod, reject traversal ids, ghost (missing) vs denied (EACCES/SELinux)
// distinguished in diagnostics for honest tier downgrade.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	hex64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uidFullRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	k8sNameRe = regexp.MustCompile(`^k8s_.+_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})_[0-9]+$`)
)

// Record filenames in priority order (volatile first = wins dedupe).
var crioRecordFiles = []string{"volatile-containers.json", "containers.json"}

const maxCrioFileBytes = 32 << 20

type crioRecord struct {
	ID       string   `json:"id"`
	Names    []string `json:"names"`
	Image    string   `json:"image"`
	Layer    string   `json:"layer"`
	Metadata string   `json:"metadata"`
}

type crioMeta struct {
	PodName      string `json:"pod-name"`
	PodID        string `json:"pod-id"`
	Name         string `json:"name"`
	MetadataName string `json:"metadata-name"`
	UID          string `json:"uid"`
	Namespace    string `json:"namespace"`
	Attempt      int    `json:"attempt"`
	Pod          bool   `json:"pod"`
}

type crioContainer struct {
	ContainerID string
	Name        string
	Layer       string
	UpperDir    string
	Sandbox     bool
}

type crioPod struct {
	UID        string
	Namespace  string
	PodName    string
	Containers []crioContainer
	Identity   string // sandbox-metadata | name-fallback
}

type crioDiag struct {
	Records       int
	FilesRead     []string
	MalformedMeta int
	BadIDOrLayer  int
	Orphans       int
	Ghosts        int
	Denied        int
	SharedLayer   int
	DuplicateID   int
	NameFallback  int
}

type crioResult struct {
	Pods map[string]*crioPod // by Pod UID
	Diag crioDiag
}

var statUpperDir = func(p string) error {
	_, err := os.Stat(p)
	return err
}

func parseCrioRecords(recs []crioRecord, graphRoot string) *crioResult {
	res := &crioResult{Pods: map[string]*crioPod{}}
	res.Diag.Records = len(recs)
	type parsed struct {
		rec  crioRecord
		meta crioMeta
	}
	var ok []parsed
	seenID := map[string]bool{}
	layerOwner := map[string]string{}
	shared := map[string]bool{}
	for _, r := range recs {
		if !hex64Re.MatchString(r.ID) || !hex64Re.MatchString(r.Layer) ||
			strings.Contains(r.Layer, "/") || strings.Contains(r.Layer, "..") {
			res.Diag.BadIDOrLayer++
			continue
		}
		if seenID[r.ID] {
			res.Diag.DuplicateID++
			continue
		}
		seenID[r.ID] = true
		var m crioMeta
		if err := json.Unmarshal([]byte(r.Metadata), &m); err != nil || m.PodID == "" {
			res.Diag.MalformedMeta++
			continue
		}
		if prev, dup := layerOwner[r.Layer]; dup && prev != r.ID {
			shared[r.Layer] = true
		}
		layerOwner[r.Layer] = r.ID
		ok = append(ok, parsed{r, m})
	}
	type ident struct{ uid, ns, podName, how string }
	idents := map[string]ident{}
	for _, p := range ok {
		if p.meta.Pod && uidFullRe.MatchString(p.meta.UID) {
			idents[p.meta.PodID] = ident{p.meta.UID, p.meta.Namespace, p.meta.PodName, "sandbox-metadata"}
		}
	}
	for _, p := range ok {
		if shared[p.rec.Layer] {
			res.Diag.SharedLayer++
			continue
		}
		id, found := idents[p.meta.PodID]
		if !found {
			for _, n := range p.rec.Names {
				if mm := k8sNameRe.FindStringSubmatch(n); mm != nil {
					id = ident{mm[1], "", p.meta.PodName, "name-fallback"}
					found = true
					res.Diag.NameFallback++
					break
				}
			}
		}
		if !found {
			res.Diag.Orphans++
			continue
		}
		upper := filepath.Join(graphRoot, "overlay", p.rec.Layer, "diff")
		if err := statUpperDir(upper); err != nil {
			if errors.Is(err, fs.ErrPermission) {
				res.Diag.Denied++
			} else {
				res.Diag.Ghosts++
			}
			continue
		}
		pod := res.Pods[id.uid]
		if pod == nil {
			pod = &crioPod{UID: id.uid, Namespace: id.ns, PodName: id.podName, Identity: id.how}
			res.Pods[id.uid] = pod
		}
		name := p.meta.MetadataName
		if name == "" {
			name = p.meta.Name
		}
		pod.Containers = append(pod.Containers, crioContainer{
			ContainerID: p.rec.ID, Name: name, Layer: p.rec.Layer,
			UpperDir: upper, Sandbox: p.meta.Pod})
	}
	for _, pod := range res.Pods {
		sort.Slice(pod.Containers, func(i, j int) bool {
			return pod.Containers[i].ContainerID < pod.Containers[j].ContainerID
		})
	}
	return res
}

func parseCrioContainers(data []byte, graphRoot string) (*crioResult, error) {
	var recs []crioRecord
	if err := json.Unmarshal(data, &recs); err != nil {
		return nil, fmt.Errorf("crio containers json: %w", err)
	}
	return parseCrioRecords(recs, graphRoot), nil
}

// loadCrio reads BOTH record filenames (either may be absent), merges
// records volatile-first, and parses once. Error only if a present
// file is unreadable/malformed AND no other file parsed, or neither
// file exists (caller then treats node as non-CRI-O, not an error
// state by itself — see crioPresent).
func loadCrio(graphRoot string) (*crioResult, error) {
	var all []crioRecord
	var files []string
	var lastErr error
	present := 0
	for _, name := range crioRecordFiles {
		path := filepath.Join(graphRoot, "overlay-containers", name)
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		present++
		if fi.Size() > maxCrioFileBytes {
			lastErr = fmt.Errorf("%s too large: %d", name, fi.Size())
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			lastErr = err
			continue
		}
		var recs []crioRecord
		if err := json.Unmarshal(data, &recs); err != nil {
			lastErr = fmt.Errorf("%s: %w", name, err)
			continue
		}
		files = append(files, name)
		all = append(all, recs...)
	}
	if len(files) == 0 {
		if present == 0 {
			return nil, fs.ErrNotExist
		}
		return nil, lastErr
	}
	res := parseCrioRecords(all, graphRoot)
	res.Diag.FilesRead = files
	return res, nil
}

func crioPresent(graphRoot string) bool {
	for _, name := range crioRecordFiles {
		if _, err := os.Stat(filepath.Join(graphRoot, "overlay-containers", name)); err == nil {
			return true
		}
	}
	return false
}

// crioCacheKey covers both files so either changing invalidates.
func crioCacheKey(graphRoot string) (string, bool) {
	parts := []string{}
	any := false
	for _, name := range crioRecordFiles {
		fi, err := os.Stat(filepath.Join(graphRoot, "overlay-containers", name))
		if err != nil {
			parts = append(parts, name+":absent")
			continue
		}
		any = true
		parts = append(parts, fmt.Sprintf("%s:%d/%d", name, fi.ModTime().UnixNano(), fi.Size()))
	}
	return strings.Join(parts, "|"), any
}
