package main

import (
	"encoding/binary"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func blocksOf(t *testing.T, path string) int64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Blocks * 512
}

func testAgent(t *testing.T) *agent {
	t.Helper()
	fd, err := inotifyInit()
	if err != nil {
		t.Skip("inotify unavailable:", err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return &agent{fd: fd, watches: map[int]watchInfo{},
		watchPaths: map[string]bool{}, pods: map[string]*pod{}}
}

// Counting shapes: regular file, hardlink dedupe, sparse, churn.
func TestCountingShapes(t *testing.T) {
	dir := t.TempDir()
	a := testAgent(t)
	a.pods["u1"] = newPod(map[string][]string{"volumes": {dir}})

	f1 := filepath.Join(dir, "f1")
	if err := os.WriteFile(f1, make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	hl := filepath.Join(dir, "hardlink")
	if err := os.Link(f1, hl); err != nil {
		t.Fatal(err)
	}
	sparse := filepath.Join(dir, "sparse")
	sf, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if err := sf.Truncate(10 << 20); err != nil {
		t.Fatal(err)
	}
	sf.Close()
	sub := filepath.Join(dir, "sub")
	os.Mkdir(sub, 0o755)
	os.WriteFile(filepath.Join(sub, "small"), []byte("hello"), 0o644)
	os.Symlink(f1, filepath.Join(dir, "link")) // must be skipped

	total, comps := a.reconcile("u1", "test")
	want := blocksOf(t, f1) + blocksOf(t, sparse) + blocksOf(t, filepath.Join(sub, "small"))
	// directories themselves are not counted (python parity)
	if total != want {
		t.Fatalf("total=%d want=%d (hardlink once, sparse=allocated, symlink skipped) comps=%v", total, want, comps)
	}
	if blocksOf(t, sparse) >= 10<<20 {
		t.Fatalf("sparse file allocated %d, expected << 10MiB", blocksOf(t, sparse))
	}
	if comps["deleted_open"] != 0 {
		t.Fatalf("deleted_open=%d want 0", comps["deleted_open"])
	}

	// churn: delete one hardlink name -> total unchanged; delete both -> drops
	p := a.pods["u1"]
	os.Remove(hl)
	p.delFile(hl)
	if got, _ := p.totals(); got != want {
		t.Fatalf("after unlink one hardlink: %d want %d", got, want)
	}
	os.Remove(f1)
	p.delFile(f1)
	if got, _ := p.totals(); got != blocksOf(t, sparse)+blocksOf(t, filepath.Join(sub, "small")) {
		t.Fatalf("after unlink both: %d want %d", got, blocksOf(t, sparse)+blocksOf(t, filepath.Join(sub, "small")))
	}
	// grow in place via setFile (inotify MODIFY path)
	big := filepath.Join(sub, "small")
	os.WriteFile(big, make([]byte, 2<<20), 0o644)
	if v, ok := statVal(big, "volumes"); ok {
		p.setFile(big, v)
	}
	if got, _ := p.totals(); got != blocksOf(t, sparse)+blocksOf(t, big) {
		t.Fatalf("after grow: %d want %d", got, blocksOf(t, sparse)+blocksOf(t, big))
	}
}

// ---- bolt fixture: build a minimal bolt file by hand ----

type leafEnt struct {
	key, val []byte
	bucket   bool
}

func leafPage(ents []leafEnt) []byte {
	hdr := 16 + 16*len(ents)
	size := hdr
	for _, e := range ents {
		size += len(e.key) + len(e.val)
	}
	page := make([]byte, size)
	binary.LittleEndian.PutUint16(page[8:], 0x02) // leaf
	binary.LittleEndian.PutUint16(page[10:], uint16(len(ents)))
	off := hdr
	for i, e := range ents {
		eoff := 16 + i*16
		if e.bucket {
			binary.LittleEndian.PutUint32(page[eoff:], 0x01)
		}
		binary.LittleEndian.PutUint32(page[eoff+4:], uint32(off-eoff))
		binary.LittleEndian.PutUint32(page[eoff+8:], uint32(len(e.key)))
		binary.LittleEndian.PutUint32(page[eoff+12:], uint32(len(e.val)))
		copy(page[off:], e.key)
		copy(page[off+len(e.key):], e.val)
		off += len(e.key) + len(e.val)
	}
	return page
}

func inlineBucket(ents []leafEnt) []byte {
	return append(make([]byte, 16), leafPage(ents)...) // root=0 => inline
}

func boltFixture(t *testing.T, cid string, sid byte) string {
	t.Helper()
	const ps = 4096
	innermost := inlineBucket([]leafEnt{{[]byte("id"), []byte{sid}, false}})
	v1 := inlineBucket([]leafEnt{{[]byte("snapshots"),
		inlineBucket([]leafEnt{{[]byte("k8s.io/7/" + cid), innermost, true}}), true}})
	root := leafPage([]leafEnt{{[]byte("v1"), v1, true}})

	data := make([]byte, 3*ps)
	for pg, txid := range []uint64{1, 2} { // page1 meta newer
		off := pg * ps
		binary.LittleEndian.PutUint16(data[off+8:], 0x04) // meta
		binary.LittleEndian.PutUint32(data[off+16:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(data[off+24:], ps)
		binary.LittleEndian.PutUint64(data[off+32:], 2) // root page
		binary.LittleEndian.PutUint64(data[off+64:], txid)
		h := fnv.New64a() // Phase59 hardened parser validates checksum
		h.Write(data[off+16 : off+72])
		binary.LittleEndian.PutUint64(data[off+72:], h.Sum64())
	}
	copy(data[2*ps:], root)
	path := filepath.Join(t.TempDir(), "metadata.db")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBoltParseAndSnapshotMap(t *testing.T) {
	cid := strings.Repeat("a", 64)
	path := boltFixture(t, cid, 42)
	entries, err := readBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Key != "id" ||
		strings.Join(entries[0].Prefix, "/") != "v1/snapshots/k8s.io/7/"+cid {
		t.Fatalf("entries=%+v", entries)
	}
	if v, _, err := decodeVarint(entries[0].Val, 0); err != nil || v != 42 {
		t.Fatalf("varint=%d err=%v want 42", v, err)
	}
	// multi-byte varint + truncation
	if v, n, err := decodeVarint([]byte{0xAC, 0x02}, 0); err != nil || v != 300 || n != 2 {
		t.Fatalf("varint300=%d n=%d err=%v", v, n, err)
	}
	if _, _, err := decodeVarint([]byte{0x80}, 0); err == nil {
		t.Fatal("truncated varint must error")
	}
	// torn file must not panic
	torn := filepath.Join(t.TempDir(), "torn.db")
	os.WriteFile(torn, []byte{1, 2, 3}, 0o644)
	if _, err := readBolt(torn); err == nil {
		t.Fatal("torn bolt must error")
	}
}

func TestContainerMapAndRoots(t *testing.T) {
	root := t.TempDir()
	uid := "11111111-2222-3333-4444-555555555555"
	cid := strings.Repeat("b", 64)
	metaDir := filepath.Join(root, "io.containerd.metadata.v1.bolt")
	snapDir := filepath.Join(root, "io.containerd.snapshotter.v1.overlayfs")
	os.MkdirAll(metaDir, 0o755)
	os.MkdirAll(filepath.Join(snapDir, "snapshots", "9", "fs"), 0o755)
	meta := []byte(`junk "ID":"` + cid + `","Name":"k8s://default/writer/` + uid + `/writer" junk`)
	os.WriteFile(filepath.Join(metaDir, "meta.db"), meta, 0o644)
	// snapshot bolt fixture with sid=9, placed at expected path
	fixture := boltFixture(t, cid, 9)
	b, _ := os.ReadFile(fixture)
	os.WriteFile(filepath.Join(snapDir, "metadata.db"), b, 0o644)

	oldC, oldK, oldL, oldS := containerdDir, kubeletDir, logsDir, storageDir
	containerdDir, kubeletDir, logsDir = root, filepath.Join(root, "kubelet"), filepath.Join(root, "logs")
	storageDir = filepath.Join(root, "storage-absent")
	metaCache, snapCache, crioCache = fileCache{}, fileCache{}, fileCache{}
	defer func() { containerdDir, kubeletDir, logsDir, storageDir = oldC, oldK, oldL, oldS }()

	if got := containerMap()[uid]; len(got) != 1 || got[0] != cid {
		t.Fatalf("containerMap=%v", got)
	}
	if got := snapshotMap()[cid]; got != 9 {
		t.Fatalf("snapshotMap=%d want 9", got)
	}
	// volumes + logs + projected exclusion
	vol := filepath.Join(kubeletDir, "pods", uid, "volumes", "kubernetes.io~empty-dir", "data")
	proj := filepath.Join(kubeletDir, "pods", uid, "volumes", "kubernetes.io~projected", "kube-api-access")
	logd := filepath.Join(logsDir, "default_writer_"+uid, "writer")
	for _, d := range []string{vol, proj, logd} {
		os.MkdirAll(d, 0o755)
	}
	roots := rootsFor(uid, buildAttrib())
	if len(roots["rootfs"]) != 1 || !strings.HasSuffix(roots["rootfs"][0], "snapshots/9/fs") {
		t.Fatalf("rootfs roots=%v", roots)
	}
	if len(roots["volumes"]) != 1 || roots["volumes"][0] != vol {
		t.Fatalf("volume roots=%v (projected must be excluded)", roots)
	}
	if len(roots["logs"]) != 1 {
		t.Fatalf("log roots=%v", roots)
	}
}
