package main

// Phase60: format robustness. Simulated format breaks must produce
// explicit health states + T4-partial (rootfs_exact=false), never
// silent empty = fake rootfs 0. Recovery upgrades after hysteresis.

import (
	"encoding/binary"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resetAttribGlobals() {
	metaCache, snapCache, crioCache = fileCache{}, fileCache{}, fileCache{}
	metaState, snapState, crioState = "", "", ""
	parseErrors = 0
	tracker = newHealthTracker()
}

// Schema change: CRI JSON field order flipped => regex finds nothing.
// Pre-fix repro: empty map + parseErrors=0, no signal at all.
func TestPhase60SchemaChangeMeta(t *testing.T) {
	root := t.TempDir()
	uid := "11111111-2222-3333-4444-555555555555"
	cid := strings.Repeat("b", 64)
	metaDir := filepath.Join(root, "io.containerd.metadata.v1.bolt")
	os.MkdirAll(metaDir, 0o755)
	os.WriteFile(filepath.Join(metaDir, "meta.db"),
		[]byte(`"Name":"k8s://default/w/`+uid+`/w","ID":"`+cid+`"`), 0o644)
	old := containerdDir
	containerdDir = root
	resetAttribGlobals()
	defer func() { containerdDir = old }()
	if got := containerMap(); len(got) != 0 {
		t.Fatalf("schema-changed map=%v want empty", got)
	}
	if metaState != stateEmpty {
		t.Fatalf("metaState=%q want %q (explicit, not silent)", metaState, stateEmpty)
	}
	// With Pods discovered, health must go bad immediately (exact off)
	// and tier partial after 3 ticks; recovery after 5 good ticks.
	tr := newHealthTracker()
	bad := healthSample{MetaState: metaState, SnapState: stateOK,
		Format:     "containerd-meta-v1.bolt+snapshotter-v1.overlayfs",
		Discovered: 4, Attributed: 0}
	h, _ := tr.Observe(bad)
	if h.RootfsExact {
		t.Fatal("rootfs_exact must be false on first bad tick")
	}
	tr.Observe(bad)
	h, trans := tr.Observe(bad)
	if h.Tier != "T4-partial" || !trans {
		t.Fatalf("after 3 bad: tier=%q trans=%v want T4-partial", h.Tier, trans)
	}
	good := healthSample{MetaState: stateOK, SnapState: stateOK,
		Discovered: 4, Attributed: 4}
	for i := 0; i < 4; i++ {
		h, trans = tr.Observe(good)
		if h.Tier != "T4-partial" || trans {
			t.Fatalf("good tick %d: premature upgrade tier=%q", i+1, h.Tier)
		}
	}
	h, trans = tr.Observe(good)
	if h.Tier != "T4-full" || !trans || !h.RootfsExact {
		t.Fatalf("after 5 good: tier=%q trans=%v exact=%v want recovered full",
			h.Tier, trans, h.RootfsExact)
	}
}

func TestPhase60MissingAndCorrupt(t *testing.T) {
	old := containerdDir
	defer func() { containerdDir = old }()
	containerdDir = t.TempDir()
	resetAttribGlobals()
	containerMap()
	snapshotMap()
	if metaState != stateMissing || snapState != stateMissing {
		t.Fatalf("missing states meta=%q snap=%q", metaState, snapState)
	}
	if parseErrors == 0 {
		t.Fatal("missing files must count as parse errors (was silent pre-fix)")
	}
	// Corrupt snapshotter bolt: garbage file.
	root := t.TempDir()
	snapDir := filepath.Join(root, "io.containerd.snapshotter.v1.overlayfs")
	os.MkdirAll(snapDir, 0o755)
	os.WriteFile(filepath.Join(snapDir, "metadata.db"),
		[]byte(strings.Repeat("\xde\xad", 4096)), 0o644)
	containerdDir = root
	resetAttribGlobals()
	if got := snapshotMap(); len(got) != 0 || snapState != stateCorrupt {
		t.Fatalf("corrupt snap got=%v state=%q want empty/corrupt", got, snapState)
	}
	// Truncated bolt at every 512B boundary: error or entries, no panic.
	fixture := boltFixture(t, strings.Repeat("a", 64), 7)
	data, _ := os.ReadFile(fixture)
	tmp := filepath.Join(t.TempDir(), "t.db")
	for n := 0; n <= len(data); n += 512 {
		os.WriteFile(tmp, data[:n], 0o644)
		readBolt(tmp)
	}
}

// Snapshot schema v2 bucket: parsed bolt, unrecognised schema.
func TestPhase60SnapshotSchemaV2(t *testing.T) {
	cid := strings.Repeat("a", 64)
	const ps = 4096
	innermost := inlineBucket([]leafEnt{{[]byte("id"), []byte{7}, false}})
	v2 := inlineBucket([]leafEnt{{[]byte("snapshots"),
		inlineBucket([]leafEnt{{[]byte("k8s.io/7/" + cid), innermost, true}}), true}})
	rootPage := leafPage([]leafEnt{{[]byte("v2"), v2, true}})
	data := make([]byte, 3*ps)
	for pg, txid := range []uint64{1, 2} {
		off := pg * ps
		binary.LittleEndian.PutUint16(data[off+8:], 0x04)
		binary.LittleEndian.PutUint32(data[off+16:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(data[off+24:], ps)
		binary.LittleEndian.PutUint64(data[off+32:], 2)
		binary.LittleEndian.PutUint64(data[off+64:], txid)
		h := fnv.New64a()
		h.Write(data[off+16 : off+72])
		binary.LittleEndian.PutUint64(data[off+72:], h.Sum64())
	}
	copy(data[2*ps:], rootPage)
	root := t.TempDir()
	snapDir := filepath.Join(root, "io.containerd.snapshotter.v1.overlayfs")
	os.MkdirAll(snapDir, 0o755)
	os.WriteFile(filepath.Join(snapDir, "metadata.db"), data, 0o644)
	old := containerdDir
	containerdDir = root
	resetAttribGlobals()
	defer func() { containerdDir = old }()
	if got := snapshotMap(); len(got) != 0 || snapState != stateSchema {
		t.Fatalf("v2 schema got=%v state=%q want empty/schema-unknown", got, snapState)
	}
}

func TestPhase60DetectFormat(t *testing.T) {
	oldC, oldS := containerdDir, storageDir
	defer func() { containerdDir, storageDir = oldC, oldS }()
	storageDir = filepath.Join(t.TempDir(), "absent")
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "io.containerd.metadata.v1.bolt"), 0o755)
	os.MkdirAll(filepath.Join(root, "io.containerd.snapshotter.v1.overlayfs"), 0o755)
	containerdDir = root
	format, unsupported := detectFormat()
	if format != "containerd-meta-v1.bolt+snapshotter-v1.overlayfs" || unsupported != "" {
		t.Fatalf("format=%q unsupported=%q", format, unsupported)
	}
	// EROFS-only node: detect and decline, never assume overlayfs.
	root2 := t.TempDir()
	os.MkdirAll(filepath.Join(root2, "io.containerd.metadata.v1.bolt"), 0o755)
	os.MkdirAll(filepath.Join(root2, "io.containerd.snapshotter.v1.erofs"), 0o755)
	containerdDir = root2
	format, unsupported = detectFormat()
	if unsupported != "erofs" || !strings.Contains(format, "erofs") {
		t.Fatalf("erofs format=%q unsupported=%q", format, unsupported)
	}
	bad, reason := assess(healthSample{MetaState: stateOK, SnapState: stateMissing,
		UnsupportedSnapshotter: unsupported, Discovered: 2, Attributed: 0})
	if !bad || !strings.Contains(reason, "erofs") {
		t.Fatalf("erofs assess bad=%v reason=%q", bad, reason)
	}
}

func TestPhase60HealthAssess(t *testing.T) {
	// Fresh empty node: empty attribution, 0 pods = good.
	if bad, r := assess(healthSample{MetaState: stateEmpty, SnapState: stateEmpty}); bad {
		t.Fatalf("empty node bad: %s", r)
	}
	// CRI-O mode: containerd absent is normal.
	if bad, r := assess(healthSample{MetaState: stateMissing, SnapState: stateMissing,
		CrioState: stateOK, Discovered: 5, Attributed: 5}); bad {
		t.Fatalf("crio mode bad: %s", r)
	}
	// Miss rate: 2/10 attributed = bad; small node not judged.
	if bad, _ := assess(healthSample{MetaState: stateOK, SnapState: stateOK,
		Discovered: 10, Attributed: 2}); !bad {
		t.Fatal("miss rate 80% must be bad")
	}
	if bad, r := assess(healthSample{MetaState: stateOK, SnapState: stateOK,
		Discovered: 2, Attributed: 0}); bad {
		t.Fatalf("small node judged on miss rate: %s", r)
	}
	// Stale cache beyond cap = bad.
	if bad, _ := assess(healthSample{MetaState: stateOK, SnapState: stateOK,
		CacheAgeS: 61}); !bad {
		t.Fatal("cache age 61s must be bad")
	}
}

// Stale cache: served <=60s, dropped after (was forever pre-fix).
func TestPhase60StaleCap(t *testing.T) {
	old := containerdDir
	containerdDir = t.TempDir() // meta.db missing
	defer func() { containerdDir = old }()
	resetAttribGlobals()
	metaCache = fileCache{key: "x", at: time.Now(),
		m: map[string][]string{"u": {"c"}}}
	if got := containerMap(); len(got) != 1 {
		t.Fatalf("fresh stale cache should serve, got %v", got)
	}
	metaCache.at = time.Now().Add(-61 * time.Second)
	if got := containerMap(); len(got) != 0 {
		t.Fatalf("stale cache >60s must drop, got %v", got)
	}
}

// Ghost/reused snapshot id claimed by two Pods: excluded for both.
func TestPhase60ContestedSnapshot(t *testing.T) {
	root := t.TempDir()
	uid1 := "11111111-2222-3333-4444-555555555555"
	uid2 := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	cid1, cid2 := strings.Repeat("b", 64), strings.Repeat("c", 64)
	snapFS := filepath.Join(root, "io.containerd.snapshotter.v1.overlayfs", "snapshots", "9", "fs")
	os.MkdirAll(snapFS, 0o755)
	oldC, oldK, oldL := containerdDir, kubeletDir, logsDir
	containerdDir, kubeletDir, logsDir = root, filepath.Join(root, "k"), filepath.Join(root, "l")
	defer func() { containerdDir, kubeletDir, logsDir = oldC, oldK, oldL }()
	at := &attrib{
		containers: map[string][]string{uid1: {cid1}, uid2: {cid2}},
		snaps:      map[string]uint64{cid1: 9, cid2: 9},
		crio:       map[string][]string{}, logDirs: map[string][]string{},
		contested: map[string]bool{"9": true},
	}
	for _, uid := range []string{uid1, uid2} {
		if r := rootsFor(uid, at); len(r["rootfs"]) != 0 {
			t.Fatalf("contested rootfs for %s: %v (double-count guard)", uid, r)
		}
	}
}

// Parser fuzz: >=100k deterministic mutations (bit flips + truncations
// + schema bytes), no panic/hang. Bounded by bolt budgets.
func TestPhase60BoltFuzz100k(t *testing.T) {
	path := boltFixture(t, strings.Repeat("a", 64), 7)
	orig, _ := os.ReadFile(path)
	seed := uint64(60)
	rnd := func() uint64 {
		seed = seed*6364136223846793005 + 1442695040888963407
		return seed >> 33
	}
	tmp := filepath.Join(t.TempDir(), "m.db")
	start := time.Now()
	ok, errs := 0, 0
	for i := 0; i < 100000; i++ {
		data := append([]byte{}, orig...)
		for j := 0; j < 8; j++ {
			data[rnd()%uint64(len(data))] = byte(rnd())
		}
		if i%4 == 0 { // truncate 25%
			data = data[:rnd()%uint64(len(data)+1)]
		}
		os.WriteFile(tmp, data, 0o644)
		if _, err := readBolt(tmp); err != nil {
			errs++
		} else {
			ok++
		}
	}
	t.Logf("100k mutations: ok=%d err=%d elapsed=%s", ok, errs, time.Since(start))
}

// Corrupt overflow fields on many pages must not force unbounded
// allocs/reads (native fuzz stall, Phase60 audit finding).
func TestPhase60OverflowStormBounded(t *testing.T) {
	const ps = 1024
	const pages = 512
	data := make([]byte, pages*ps)
	for pg, txid := range []uint64{1, 2} {
		off := pg * ps
		binary.LittleEndian.PutUint16(data[off+8:], 0x04)
		binary.LittleEndian.PutUint32(data[off+16:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(data[off+24:], ps)
		binary.LittleEndian.PutUint64(data[off+32:], 2) // root branch
		binary.LittleEndian.PutUint64(data[off+64:], txid)
		h := fnv.New64a()
		h.Write(data[off+16 : off+72])
		binary.LittleEndian.PutUint64(data[off+72:], h.Sum64())
	}
	// Root branch page 2: children = pages 3..62, each leaf claiming
	// huge overflow (total capped, truncated to file remainder).
	root := 2 * ps
	binary.LittleEndian.PutUint16(data[root+8:], 0x01) // branch
	binary.LittleEndian.PutUint16(data[root+10:], 60)
	for i := 0; i < 60; i++ {
		child := uint64(3 + i)
		binary.LittleEndian.PutUint64(data[root+16+i*16+8:], child)
		coff := int(child) * ps
		binary.LittleEndian.PutUint16(data[coff+8:], 0x02) // leaf
		binary.LittleEndian.PutUint32(data[coff+12:], 100000)
	}
	tmp := filepath.Join(t.TempDir(), "storm.db")
	os.WriteFile(tmp, data, 0o644)
	start := time.Now()
	readBolt(tmp)
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("overflow storm took %s, want bounded <2s", el)
	} else {
		t.Logf("overflow storm bounded in %s", el)
	}
}

func FuzzWalkBolt(f *testing.F) {
	// Seed: minimal garbage + truncated shapes; fixture seed added by
	// mutation test above (hand-built bolt needs *testing.T helpers).
	f.Add([]byte{})
	f.Add(make([]byte, 8192))
	f.Add([]byte(strings.Repeat("\xed\x0c\xda\xed", 1024)))
	tmp := filepath.Join(f.TempDir(), "f.db") // once: TempDir per exec stalls fuzz workers
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			data = data[:1<<20]
		}
		os.WriteFile(tmp, data, 0o644)
		readBolt(tmp) // must return, never panic/hang
	})
}

// Child C audit: container add/remove churn in a long-lived Pod must
// not leak watches. Sim: 100 cycles 31->3131 pre-fix.
func TestPhase60WatchLeakChurn(t *testing.T) {
	a := testAgent(t)
	base := t.TempDir()
	a.pods["u1"] = newPod(map[string][]string{"rootfs": {}})
	first := 0
	for cycle := 0; cycle < 20; cycle++ {
		root := filepath.Join(base, "ctr"+strings.Repeat("x", cycle+1))
		for i := 0; i < 30; i++ {
			os.MkdirAll(filepath.Join(root, "d"+strings.Repeat("y", i+1)), 0o755)
		}
		os.WriteFile(filepath.Join(root, "f"), make([]byte, 4096), 0o644)
		a.pods["u1"].roots = map[string][]string{"rootfs": {root}}
		a.reconcile("u1", "roots-change")
		if cycle == 0 {
			first = len(a.watches)
		}
		// container removed: root vanishes, roots update next tick
		os.RemoveAll(root)
		a.pods["u1"].roots = map[string][]string{"rootfs": {}}
		a.reconcile("u1", "roots-change")
		if len(a.watches) != 0 {
			t.Fatalf("cycle %d: watches=%d after container removal, want 0 (leak, first=%d)",
				cycle, len(a.watches), first)
		}
	}
	if first != 31 {
		t.Fatalf("first cycle watches=%d want 31 (root+30 subdirs)", first)
	}
	// Vanished subdir under a live root also prunes.
	root := filepath.Join(base, "live")
	os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	a.pods["u1"].roots = map[string][]string{"rootfs": {root}}
	a.reconcile("u1", "test")
	if len(a.watches) != 2 {
		t.Fatalf("live root watches=%d want 2", len(a.watches))
	}
	os.RemoveAll(filepath.Join(root, "sub"))
	a.reconcile("u1", "periodic")
	if len(a.watches) != 1 {
		t.Fatalf("after subdir vanish watches=%d want 1", len(a.watches))
	}
}
