package main

// A2-lite agent, Go port of agent_a2lite.py (Phase 56 prototype).
// NO hostPID, NO privileged. uid0 + hostPath RO mounts only:
// /host/kubelet (/var/lib/kubelet), /host/logs (/var/log/pods),
// /host/containerd (containerd root). Metadata only (st_blocks).
// Attribution: kubelet pods/<uid> volumes (excl projected/downward)
// + /var/log/pods/*_<uid> logs + rootfs upperdir via containerd
// meta.db CRI JSON -> snapshotter bolt id varint -> snapshots/<id>/fs.
// Counting st_blocks*512, hardlink dedupe, inotify fast path,
// reconcile 5s adaptive 30s, overflow reconcile.
// Deleted-but-open INVISIBLE (no hostPID fd scan) — honest limit.
// Env: ALLOW_UIDS (comma list, test restriction), RECONCILE_S,
// KUBELET_DIR/LOGS_DIR/CONTAINERD_DIR/STORAGE_DIR (default /host/*).
// Phase59: streaming meta.db scan + streaming hardened bolt (no
// whole-file reads), CRI-O attribution (both record filenames) when
// STORAGE_DIR has overlay-containers records, CPU cuts for dense
// nodes (attribution snapshot once per discover tick, scaled
// reconcile interval, reused drain buffer, no-drift periodic
// reconcile not emitted).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const inMask = syscall.IN_MODIFY | syscall.IN_ATTRIB | syscall.IN_MOVED_FROM |
	syscall.IN_MOVED_TO | syscall.IN_CREATE | syscall.IN_DELETE |
	syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_CLOSE_WRITE

var (
	kubeletDir    = envOr("KUBELET_DIR", "/host/kubelet")
	logsDir       = envOr("LOGS_DIR", "/host/logs")
	containerdDir = envOr("CONTAINERD_DIR", "/host/containerd")
	storageDir    = envOr("STORAGE_DIR", "/host/storage") // CRI-O graphroot
	allowUIDs     = splitSet(os.Getenv("ALLOW_UIDS"))
	reconcileS    = envFloat("RECONCILE_S", 5)
	runS          = envFloat("RUN_S", 0) // 0 = run forever (Phase57: no self-exit)
	selfS         = envFloat("SELF_S", 1) // Phase69 heartbeat 1s (was 5s, stale rule 6s)
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func envFloat(k string, d float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil {
		return v
	}
	return d
}
func splitSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		if p != "" {
			out[p] = true
		}
	}
	return out
}

func emit(kw map[string]any) {
	kw["t"] = math.Round(float64(time.Now().UnixMilli())/10) / 100
	store.observe(kw) // Phase69 /totals store, same events as stdout
	b, _ := json.Marshal(kw)
	fmt.Println(string(b))
}

// ---- per-pod accounting (O(1) totals, hardlink dedupe) ----

type fileVal struct {
	bytes int64
	ino   uint64
	nlink uint64
	comp  string
}
type inoRef struct {
	refs  int
	bytes int64
	comp  string
}
type pod struct {
	roots   map[string][]string
	files   map[string]fileVal
	compTot map[string]int64
	inoRefs map[uint64]*inoRef
	dirs    map[string]bool
}

func newPod(roots map[string][]string) *pod {
	return &pod{roots: roots, files: map[string]fileVal{},
		compTot: map[string]int64{}, inoRefs: map[uint64]*inoRef{},
		dirs: map[string]bool{}}
}

func (p *pod) addContrib(v fileVal) {
	if v.nlink > 1 {
		if ref, ok := p.inoRefs[v.ino]; ok {
			ref.refs++
			if ref.bytes != v.bytes {
				p.compTot[ref.comp] += v.bytes - ref.bytes
				ref.bytes = v.bytes
			}
			return
		}
		p.inoRefs[v.ino] = &inoRef{1, v.bytes, v.comp}
	}
	p.compTot[v.comp] += v.bytes
}
func (p *pod) delContrib(v fileVal) {
	if v.nlink > 1 {
		if ref, ok := p.inoRefs[v.ino]; ok {
			ref.refs--
			if ref.refs > 0 {
				return
			}
			delete(p.inoRefs, v.ino)
			p.compTot[ref.comp] -= ref.bytes
			return
		}
	}
	p.compTot[v.comp] -= v.bytes
}
func (p *pod) setFile(path string, v fileVal) {
	if old, ok := p.files[path]; ok {
		if old == v {
			return
		}
		p.delContrib(old)
	}
	p.files[path] = v
	p.addContrib(v)
}
func (p *pod) delFile(path string) {
	if old, ok := p.files[path]; ok {
		delete(p.files, path)
		p.delContrib(old)
	}
}
func (p *pod) totals() (int64, map[string]int64) {
	comps := map[string]int64{}
	var total int64
	for k, v := range p.compTot {
		comps[k] = v
		total += v
	}
	comps["deleted_open"] = 0 // invisible without hostPID, honest 0
	return total, comps
}

// ---- agent ----

type watchInfo struct{ uid, comp, path string }

type agent struct {
	fd            int
	watches       map[int]watchInfo
	watchPaths    map[string]bool
	pods          map[string]*pod
	overflow      int
	watchFailures int
	drainBuf      []byte // reused: was 256KiB alloc per 100ms loop
}

func inotifyInit() (int, error) {
	fd, _, errno := syscall.Syscall(syscall.SYS_INOTIFY_INIT1,
		uintptr(syscall.IN_CLOEXEC|syscall.IN_NONBLOCK), 0, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func (a *agent) addWatch(uid, comp, path string) {
	if a.watchPaths[path] {
		return
	}
	wd, err := syscall.InotifyAddWatch(a.fd, path, inMask)
	if err == nil {
		a.watches[wd] = watchInfo{uid, comp, path}
		a.watchPaths[path] = true
	} else {
		a.watchFailures++ // Phase57: never silent (ENOSPC = watch limit)
	}
}

// Phase60 (child C audit): prune watches for vanished roots/dirs.
// Container add/remove in a long-lived Pod leaked +31 watches/cycle
// (sim 31->3131 in 100 cycles); only removePod freed them.
func (a *agent) pruneWatches(uid string, keep map[string]bool) {
	for wd, w := range a.watches {
		if w.uid == uid && !keep[w.path] {
			syscall.InotifyRmWatch(a.fd, uint32(wd))
			delete(a.watches, wd)
			delete(a.watchPaths, w.path)
		}
	}
}

// Phase57: churn cleanup, else watches/pods leak forever.
func (a *agent) removePod(uid string) {
	for wd, w := range a.watches {
		if w.uid == uid {
			syscall.InotifyRmWatch(a.fd, uint32(wd))
			delete(a.watches, wd)
			delete(a.watchPaths, w.path)
		}
	}
	delete(a.pods, uid)
}

func statVal(path, comp string) (fileVal, bool) {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return fileVal{}, false
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		return fileVal{}, false
	}
	return fileVal{st.Blocks * 512, st.Ino, uint64(st.Nlink), comp}, true
}

func (a *agent) scanTree(uid, comp, root string) {
	p := a.pods[uid]
	if fi, err := os.Stat(root); err == nil && !fi.IsDir() {
		d := filepath.Dir(root)
		a.addWatch(uid, comp, d)
		p.dirs[d] = true
		if v, ok := statVal(root, comp); ok {
			p.setFile(root, v)
		}
		return
	}
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			a.addWatch(uid, comp, path)
			p.dirs[path] = true
			return nil
		}
		if v, ok := statVal(path, comp); ok {
			p.setFile(path, v)
		}
		return nil
	})
}

func (a *agent) reconcile(uid, reason string) (int64, map[string]int64) {
	p := a.pods[uid]
	t0 := time.Now()
	oldTotal, _ := p.totals()
	p.files = map[string]fileVal{}
	p.compTot = map[string]int64{}
	p.inoRefs = map[uint64]*inoRef{}
	p.dirs = map[string]bool{}
	for comp, roots := range p.roots {
		for _, r := range roots {
			a.scanTree(uid, comp, r)
		}
	}
	a.pruneWatches(uid, p.dirs) // vanished roots/dirs lose watches
	total, comps := p.totals()
	// Phase59 CPU/log cut: periodic no-drift reconcile is the common
	// case at scale; self events carry totals every 5s regardless.
	if reason != "periodic" || total != oldTotal {
		emit(mergeHealth(map[string]any{"event": "reconcile", "uid": uid, "reason": reason,
			"total": total, "comps": comps, "drift": total - oldTotal,
			"ms":      math.Round(float64(time.Since(t0).Microseconds())/100) / 10,
			"watches": len(a.watches), "files": len(p.files), "overflow": a.overflow}))
	}
	return total, comps
}

// ---- attribution: containerd metadata ----

var (
	criRe = regexp.MustCompile(`"ID":"([0-9a-f]{64})","Name":"([^"]{1,200})"`)
	uidRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	cidRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type fileCache struct {
	key string
	at  time.Time // last successful parse (stale cap 60s, Phase60)
	m   map[string][]string
	s   map[string]uint64
	c   map[string][]string // crio uid -> upperdirs
}

var metaCache, snapCache, crioCache fileCache
var parseErrors int // attribution parse failures (tier downgrade signal)

// Phase60 explicit parse health states per attribution source.
var metaState, snapState, crioState string // "" = not yet probed

func setState(dst *string, s string) {
	if *dst != s {
		*dst = s
		if s != stateOK && s != stateEmpty {
			parseErrors++
		}
	}
}

func cacheKey(path string) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%d/%d", fi.ModTime().UnixNano(), fi.Size()), true
}

// containerMap: pod uid -> container ids from meta.db CRI JSON.
// Phase59 streaming: 64KiB chunks + 512B overlap (max match ~280B),
// dedupe by cid. Peak transient independent of meta.db size.
func containerMap() map[string][]string {
	path := containerdDir + "/io.containerd.metadata.v1.bolt/meta.db"
	key, ok := cacheKey(path)
	if !ok {
		setState(&metaState, stateMissing)
		if staleOK(metaCache.at) {
			return metaCache.m
		}
		return map[string][]string{}
	}
	if metaCache.key == key {
		// Phase61: cache hit after a corrupt interval must clear the
		// bad state (restored file = same key), else health never recovers.
		if len(metaCache.m) > 0 {
			setState(&metaState, stateOK)
		} else {
			setState(&metaState, stateEmpty)
		}
		return metaCache.m
	}
	f, err := os.Open(path)
	if err != nil {
		setState(&metaState, stateCorrupt)
		if staleOK(metaCache.at) {
			return metaCache.m
		}
		return map[string][]string{}
	}
	defer f.Close()
	out := map[string][]string{}
	seen := map[string]bool{}
	const chunk, overlap = 65536, 512
	buf := make([]byte, chunk)
	var tail []byte
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			data := append(append([]byte{}, tail...), buf[:n]...)
			for _, m := range criRe.FindAllSubmatch(data, -1) {
				cid, name := string(m[1]), string(m[2])
				if seen[cid] {
					continue
				}
				uid := uidRe.FindString(name)
				if uid == "" {
					continue
				}
				seen[cid] = true
				out[uid] = append(out[uid], cid)
			}
			if len(data) > overlap {
				tail = append([]byte{}, data[len(data)-overlap:]...)
			} else {
				tail = data
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			setState(&metaState, stateCorrupt)
			if staleOK(metaCache.at) {
				return metaCache.m
			}
			return map[string][]string{}
		}
	}
	if len(out) == 0 {
		// Zero CRI matches: empty node or CRI JSON schema changed.
		// Health layer decides (bad only if Pods discovered). Never
		// overwrite a good cache with empty (silent fake-0, Phase60).
		setState(&metaState, stateEmpty)
		if len(metaCache.m) > 0 && staleOK(metaCache.at) {
			return metaCache.m // state stays empty: exact flag off
		}
		metaCache = fileCache{key: key, at: time.Now(), m: out}
		return out
	}
	setState(&metaState, stateOK)
	metaCache = fileCache{key: key, at: time.Now(), m: out}
	return out
}

// snapshotMap: container id -> snapshot dir id via snapshotter bolt:
// bucket v1/snapshots/k8s.io/<seq>/<cid>, key "id", varint value.
// Phase59: streaming hardened walkBolt, visitor filters, no copies.
func snapshotMap() map[string]uint64 {
	path := containerdDir + "/io.containerd.snapshotter.v1.overlayfs/metadata.db"
	key, ok := cacheKey(path)
	if !ok {
		setState(&snapState, stateMissing)
		if staleOK(snapCache.at) {
			return snapCache.s
		}
		return map[string]uint64{}
	}
	if snapCache.key == key {
		if len(snapCache.s) > 0 {
			setState(&snapState, stateOK)
		} else {
			setState(&snapState, stateEmpty)
		}
		return snapCache.s
	}
	out := map[string]uint64{}
	sawOtherSchema := false
	_, err := walkBolt(path, func(prefix []string, k string, val []byte) {
		if len(prefix) >= 1 && prefix[0] != "v1" {
			sawOtherSchema = true // e.g. v2 bucket: format changed
		}
		if k != "id" || len(prefix) < 3 || prefix[0] != "v1" || prefix[1] != "snapshots" {
			return
		}
		name := prefix[2]
		cid := name[strings.LastIndex(name, "/")+1:]
		if !cidRe.MatchString(cid) {
			return
		}
		if sid, _, err := decodeVarint(val, 0); err == nil {
			out[cid] = sid
		}
	})
	if err != nil {
		setState(&snapState, stateCorrupt)
		if staleOK(snapCache.at) {
			return snapCache.s
		}
		return map[string]uint64{}
	}
	if len(out) == 0 {
		if sawOtherSchema {
			setState(&snapState, stateSchema)
		} else {
			setState(&snapState, stateEmpty)
		}
		if len(snapCache.s) > 0 && staleOK(snapCache.at) {
			return snapCache.s
		}
		snapCache = fileCache{key: key, at: time.Now(), s: out}
		return out
	}
	setState(&snapState, stateOK)
	snapCache = fileCache{key: key, at: time.Now(), s: out}
	return out
}

// crioMap: pod uid -> rootfs upperdirs from CRI-O records (both
// filenames). Empty map when node is not CRI-O (no record files).
func crioMap() map[string][]string {
	key, present := crioCacheKey(storageDir)
	if !present {
		setState(&crioState, stateMissing)
		if staleOK(crioCache.at) {
			return crioCache.c
		}
		return map[string][]string{}
	}
	if crioCache.key == key {
		if len(crioCache.c) > 0 {
			setState(&crioState, stateOK)
		} else {
			setState(&crioState, stateEmpty)
		}
		return crioCache.c
	}
	res, err := loadCrio(storageDir)
	if err != nil {
		setState(&crioState, stateCorrupt)
		if staleOK(crioCache.at) {
			return crioCache.c
		}
		return map[string][]string{}
	}
	out := map[string][]string{}
	for uid, pod := range res.Pods {
		for _, c := range pod.Containers {
			if !contains(out[uid], c.UpperDir) {
				out[uid] = append(out[uid], c.UpperDir)
			}
		}
		sort.Strings(out[uid])
	}
	if len(out) > 0 {
		setState(&crioState, stateOK)
	} else {
		setState(&crioState, stateEmpty)
	}
	crioCache = fileCache{key: key, at: time.Now(), c: out}
	return out
}

// attrib is one attribution snapshot per discover tick (Phase59 CPU:
// was rootsFor re-statting caches + globbing logs dir per Pod per 2s).
type attrib struct {
	containers map[string][]string
	snaps      map[string]uint64
	crio       map[string][]string
	logDirs    map[string][]string // uid -> log container dirs
	contested  map[string]bool     // snapshot dirs claimed by >1 uid (ghost/reused id)
}

func buildAttrib() *attrib {
	a := &attrib{containers: containerMap(), snaps: snapshotMap(),
		crio: crioMap(), logDirs: map[string][]string{}, contested: map[string]bool{}}
	// Ghost guard (Phase60): stale CRI record + reused snapshot id
	// would double-count one rootfs under two Pods. Exclude contested
	// dirs for all claimants (miss rate then signals partial).
	claim := map[uint64]string{}
	for uid, cids := range a.containers {
		for _, cid := range cids {
			if sid, ok := a.snaps[cid]; ok {
				if prev, seen := claim[sid]; seen && prev != uid {
					a.contested[fmt.Sprintf("%d", sid)] = true
				}
				claim[sid] = uid
			}
		}
	}
	if ents, err := os.ReadDir(logsDir); err == nil {
		for _, e := range ents {
			name := e.Name()
			i := strings.LastIndex(name, "_")
			if i < 0 {
				continue
			}
			uid := name[i+1:]
			if !uidFullRe.MatchString(uid) {
				continue
			}
			sub := filepath.Join(logsDir, name)
			if subs, err := os.ReadDir(sub); err == nil {
				for _, sd := range subs {
					if sd.IsDir() {
						a.logDirs[uid] = append(a.logDirs[uid], filepath.Join(sub, sd.Name()))
					}
				}
			}
		}
	}
	for uid := range a.logDirs {
		sort.Strings(a.logDirs[uid])
	}
	return a
}

// Phase70 lab guard: ALLOW_NS restricts discovery to Pods in the
// listed namespaces (Phase89: comma-separated, one agent serves many
// namespaces on its node; uids learned from
// /var/log/pods/<ns>_<name>_<uid> dir names, metadata only), so churn
// Pods created after agent start are found without ever accounting
// non-test namespaces. Real agent would run unscoped (all Pods on
// its node); ALLOW_UIDS still wins if set. Empty entries ignored;
// ALLOW_NS set but all-empty = discover nothing (fail closed, not
// unscoped).
func nsUIDs() map[string]bool {
	raw := os.Getenv("ALLOW_NS")
	if raw == "" {
		return nil
	}
	allow := map[string]bool{}
	for _, ns := range strings.Split(raw, ",") {
		if ns = strings.TrimSpace(ns); ns != "" {
			allow[ns] = true
		}
	}
	out := map[string]bool{}
	ents, err := os.ReadDir(logsDir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		name := e.Name()
		i := strings.Index(name, "_")
		j := strings.LastIndex(name, "_")
		if i <= 0 || j <= i || !allow[name[:i]] {
			continue
		}
		if uid := name[j+1:]; uidFullRe.MatchString(uid) {
			out[uid] = true
		}
	}
	return out
}

func discover() map[string]bool {
	found := map[string]bool{}
	ents, err := os.ReadDir(kubeletDir + "/pods")
	if err != nil {
		return found
	}
	nsSet := nsUIDs()
	for _, e := range ents {
		if len(allowUIDs) > 0 {
			if allowUIDs[e.Name()] {
				found[e.Name()] = true
			}
		} else if nsSet != nil {
			if nsSet[e.Name()] {
				found[e.Name()] = true
			}
		} else {
			found[e.Name()] = true
		}
	}
	return found
}

func rootsFor(uid string, at *attrib) map[string][]string {
	roots := map[string][]string{"rootfs": {}, "volumes": {}, "logs": {}}
	snapBase := containerdDir + "/io.containerd.snapshotter.v1.overlayfs/snapshots"
	for _, cid := range at.containers[uid] {
		if sid, ok := at.snaps[cid]; ok && !at.contested[fmt.Sprintf("%d", sid)] {
			p := fmt.Sprintf("%s/%d/fs", snapBase, sid)
			if fi, err := os.Stat(p); err == nil && fi.IsDir() && !contains(roots["rootfs"], p) {
				roots["rootfs"] = append(roots["rootfs"], p)
			}
		}
	}
	volBase := kubeletDir + "/pods/" + uid + "/volumes"
	if vtypes, err := os.ReadDir(volBase); err == nil {
		for _, vt := range vtypes {
			if vt.Name() == "kubernetes.io~projected" || vt.Name() == "kubernetes.io~downward-api" {
				continue
			}
			tdir := filepath.Join(volBase, vt.Name())
			if vnames, err := os.ReadDir(tdir); err == nil {
				for _, vn := range vnames {
					p := filepath.Join(tdir, vn.Name())
					if fi, err := os.Stat(p); err == nil && fi.IsDir() && !contains(roots["volumes"], p) {
						roots["volumes"] = append(roots["volumes"], p)
					}
				}
			}
		}
	}
	roots["rootfs"] = append(roots["rootfs"], at.crio[uid]...)
	roots["logs"] = append(roots["logs"], at.logDirs[uid]...)
	for k := range roots {
		sort.Strings(roots[k])
	}
	return roots
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
func rootsEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if av[i] != bv[i] {
				return false
			}
		}
	}
	return true
}

// ---- inotify drain ----

func (a *agent) drain(lastTot map[string]int64) {
	if a.drainBuf == nil {
		a.drainBuf = make([]byte, 262144)
	}
	buf := a.drainBuf
	for iter := 0; iter < 16; iter++ { // cap: never starve reconcile
		n, err := syscall.Read(a.fd, buf)
		if n <= 0 || err != nil {
			return
		}
		data := buf[:n]
		touched := map[string]bool{}
		off := 0
		for off+16 <= len(data) {
			wd := int(int32(*(*uint32)(unsafe.Pointer(&data[off]))))
			mask := *(*uint32)(unsafe.Pointer(&data[off+4]))
			ln := int(*(*uint32)(unsafe.Pointer(&data[off+12])))
			if off+16+ln > len(data) {
				break
			}
			name := strings.TrimRight(string(data[off+16:off+16+ln]), "\x00")
			off += 16 + ln
			if mask&syscall.IN_Q_OVERFLOW != 0 {
				a.overflow++
				for uid := range a.pods {
					a.reconcile(uid, "overflow")
				}
				continue
			}
			w, ok := a.watches[wd]
			if !ok {
				continue
			}
			p, ok := a.pods[w.uid]
			if !ok {
				continue
			}
			touched[w.uid] = true
			path := w.path
			if name != "" {
				path = filepath.Join(w.path, name)
			}
			switch {
			case mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 && isDir(path):
				a.scanTree(w.uid, w.comp, path)
			case mask&(syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0:
				if p.dirs[path] {
					for k := range p.files {
						if strings.HasPrefix(k, path+"/") {
							p.delFile(k)
						}
					}
					for d := range p.dirs {
						if d == path || strings.HasPrefix(d, path+"/") {
							delete(p.dirs, d)
						}
					}
					a.pruneWatches(w.uid, p.dirs)
				} else {
					p.delFile(path)
				}
			default:
				if v, ok := statVal(path, w.comp); ok && !isDir(path) {
					p.setFile(path, v)
				} else if _, err := os.Lstat(path); err != nil {
					p.delFile(path)
				}
			}
		}
		for uid := range touched {
			total, comps := a.pods[uid].totals()
			if lastTot[uid] != total {
				lastTot[uid] = total
				emit(mergeHealth(map[string]any{"event": "total", "uid": uid, "total": total,
					"comps": comps, "watches": len(a.watches),
					"files": len(a.pods[uid].files), "overflow": a.overflow}))
			}
		}
	}
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func selfEvent(a *agent) {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu := float64(ru.Utime.Sec+ru.Stime.Sec) +
		float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
	rss, hwm := 0, 0
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range bytes.Split(b, []byte("\n")) {
			if bytes.HasPrefix(l, []byte("VmRSS:")) {
				fmt.Sscanf(string(l), "VmRSS: %d", &rss)
			}
			if bytes.HasPrefix(l, []byte("VmHWM:")) {
				fmt.Sscanf(string(l), "VmHWM: %d", &hwm)
			}
		}
	}
	pods := map[string]int64{}
	for u, p := range a.pods {
		t, _ := p.totals()
		pods[u] = t
	}
	emit(mergeHealth(map[string]any{"event": "self", "cpu_s": math.Round(cpu*1000) / 1000,
		"rss_kib": rss, "rss_hwm_kib": hwm, "watches": len(a.watches),
		"overflow": a.overflow, "watch_failures": a.watchFailures,
		"parse_errors": parseErrors, "pods": pods}))
}

func main() {
	ensureAgentCert()   // Phase91: CSR_MODE per-node cert first, totals after
	startTotalsServer() // Phase69, no-op unless TOTALS_PORT set
	fd, err := inotifyInit()
	if err != nil {
		fmt.Fprintln(os.Stderr, "inotify_init1:", err)
		os.Exit(1)
	}
	a := &agent{fd: fd, watches: map[int]watchInfo{},
		watchPaths: map[string]bool{}, pods: map[string]*pod{}}
	start := time.Now()
	var lastRecon, lastEmit, lastDiscover time.Time
	reconIdx := 0
	found := map[string]bool{}
	lastTot := map[string]int64{}
	for runS <= 0 || time.Since(start) < time.Duration(runS*float64(time.Second)) {
		now := time.Now()
		discoverTick := now.Sub(lastDiscover) >= 2*time.Second
		if discoverTick {
			lastDiscover = now
			found = discover()
			for uid := range a.pods { // churn cleanup
				if !found[uid] {
					a.removePod(uid)
					delete(lastTot, uid)
				}
			}
		}
		var at *attrib
		rootsByUID := map[string]map[string][]string{}
		if discoverTick {
			at = buildAttrib()
			// Phase60 health: attributed = discovered Pods with a
			// rootfs root. Observe before ready/total emits so the
			// exact flag is current. Roots computed once, reused below.
			attributed := 0
			for uid := range found {
				r := rootsFor(uid, at)
				rootsByUID[uid] = r
				if len(r["rootfs"]) > 0 {
					attributed++
				}
			}
			format, unsupported := detectFormat()
			age := cacheAgeS(metaCache.at)
			if s := cacheAgeS(snapCache.at); s > age {
				age = s
			}
			// Cache age only counts when serving stale (state bad);
			// a quiet unchanged cache is not stale attribution.
			if metaState == stateOK && snapState == stateOK {
				age = 0
			}
			h, transitioned := tracker.Observe(healthSample{
				MetaState: metaState, SnapState: snapState, CrioState: crioState,
				Format: format, UnsupportedSnapshotter: unsupported,
				Discovered: len(found), Attributed: attributed, CacheAgeS: age})
			if transitioned {
				emit(mergeHealth(map[string]any{"event": "health",
					"tier": h.Tier, "reason": h.Reason,
					"discovered": len(found), "attributed": attributed}))
			}
		}
		for uid := range found {
			if _, ok := a.pods[uid]; !ok {
				if at == nil {
					at = buildAttrib()
				}
				roots, ok := rootsByUID[uid]
				if !ok {
					roots = rootsFor(uid, at)
				}
				a.pods[uid] = newPod(roots)
				t0 := time.Now()
				total, comps := a.reconcile(uid, "initial")
				counts := map[string]int{}
				for k, v := range roots {
					counts[k] = len(v)
				}
				emit(mergeHealth(map[string]any{"event": "ready", "uid": uid, "total": total,
					"comps": comps, "roots": counts, "root_paths": roots,
					"walk_ms": math.Round(float64(time.Since(t0).Microseconds())/100) / 10,
					"watches": len(a.watches)}))
				lastTot[uid] = total
			} else if discoverTick {
				if r := rootsByUID[uid]; !rootsEqual(r, a.pods[uid].roots) {
					a.pods[uid].roots = r
					total, _ := a.reconcile(uid, "roots-change")
					lastTot[uid] = total
				}
			}
		}
		a.drain(lastTot)
		interval := reconcileS
		if len(a.pods) > 0 {
			maxFiles := 0
			for _, p := range a.pods {
				if len(p.files) > maxFiles {
					maxFiles = len(p.files)
				}
			}
			// Phase59: reconcile is safety net (inotify is fast path);
			// scale per-Pod interval with density: 100 pods => 30s/Pod.
			interval = math.Min(30, math.Max(reconcileS,
				math.Max(float64(maxFiles)/2000, float64(len(a.pods))*0.3)))
		}
		// Phase57: staggered, one pod per interval/nPods tick, never
		// reconcile-all blocking drain (overflow death spiral).
		if len(a.pods) > 0 && now.Sub(lastRecon) >= time.Duration(interval*float64(time.Second)/float64(len(a.pods))) {
			lastRecon = now
			uids := make([]string, 0, len(a.pods))
			for uid := range a.pods {
				uids = append(uids, uid)
			}
			sort.Strings(uids)
			uid := uids[reconIdx%len(uids)]
			reconIdx++
			total, _ := a.reconcile(uid, "periodic")
			lastTot[uid] = total
		}
		if now.Sub(lastEmit) >= time.Duration(selfS*float64(time.Second)) {
			lastEmit = now
			selfEvent(a)
		}
		time.Sleep(100 * time.Millisecond)
	}
	emit(map[string]any{"event": "done", "overflow": a.overflow, "watches": len(a.watches)})
}
