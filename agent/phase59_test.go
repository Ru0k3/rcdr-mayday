package main

// Phase59: streaming parse, hardened bolt, CRI-O both filenames.

import (
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// containerMap must find a record straddling the 64KiB chunk boundary
// and dedupe overlap repeats, without reading whole file.
func TestContainerMapStreamingBoundary(t *testing.T) {
	root := t.TempDir()
	uid := "11111111-2222-3333-4444-555555555555"
	cid := strings.Repeat("c", 64)
	cid2 := strings.Repeat("d", 64)
	rec := `"ID":"` + cid + `","Name":"k8s://default/w/` + uid + `/w"`
	rec2 := `"ID":"` + cid2 + `","Name":"k8s://default/w/` + uid + `/w2"`
	// Place rec so it straddles 65536, rec2 fully after; pad with junk.
	pad := 65536 - 40
	data := strings.Repeat("x", pad) + rec + strings.Repeat("y", 1000) + rec2 + rec
	metaDir := filepath.Join(root, "io.containerd.metadata.v1.bolt")
	os.MkdirAll(metaDir, 0o755)
	os.WriteFile(filepath.Join(metaDir, "meta.db"), []byte(data), 0o644)
	old := containerdDir
	containerdDir = root
	metaCache = fileCache{}
	defer func() { containerdDir = old }()
	got := containerMap()[uid]
	if len(got) != 2 {
		t.Fatalf("streaming containerMap=%v want 2 cids (boundary+dedupe)", got)
	}
}

// Hardened: meta with bad checksum rejected; cyclic branch terminates.
func TestBoltHardenedChecksumAndCycle(t *testing.T) {
	cid := strings.Repeat("a", 64)
	path := boltFixture(t, cid, 7)
	data, _ := os.ReadFile(path)
	// Corrupt page1 (newest) checksum field -> falls back to page0.
	binary.LittleEndian.PutUint64(data[4096+72:], 0xdeadbeef)
	p2 := filepath.Join(t.TempDir(), "m.db")
	os.WriteFile(p2, data, 0o644)
	entries, err := readBolt(p2)
	if err != nil || len(entries) != 1 {
		t.Fatalf("checksum fallback entries=%v err=%v", entries, err)
	}
	// Corrupt both checksums -> explicit error, no silent empty.
	binary.LittleEndian.PutUint64(data[72:], 0xdeadbeef)
	os.WriteFile(p2, data, 0o644)
	if _, err := readBolt(p2); err == nil {
		t.Fatal("both metas bad checksum must error")
	}
	// Strict varint overflow/non-canonical.
	if _, _, err := decodeVarint([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, 0); err == nil {
		t.Fatal("overflowing varint must error")
	}
	if _, _, err := decodeVarint([]byte{0x80, 0x00}, 0); err == nil {
		t.Fatal("non-canonical varint must error")
	}
	_ = fnv.New64a
}

func crioRec(id, layer string, meta map[string]any, names ...string) map[string]any {
	mb, _ := json.Marshal(meta)
	return map[string]any{"id": id, "names": names, "image": strings.Repeat("f", 64),
		"layer": layer, "metadata": string(mb), "future-unknown": 1}
}

// Both filenames: volatile-only, containers-only, both merged with
// volatile winning duplicate id, neither -> ErrNotExist/not present.
func TestCrioBothFilenames(t *testing.T) {
	uid := "11111111-2222-3333-4444-555555555555"
	mk := func(t *testing.T, layers ...string) string {
		root := t.TempDir()
		for _, l := range layers {
			os.MkdirAll(filepath.Join(root, "overlay", l, "diff"), 0o755)
		}
		os.MkdirAll(filepath.Join(root, "overlay-containers"), 0o755)
		return root
	}
	write := func(t *testing.T, root, name string, recs []map[string]any) {
		b, _ := json.Marshal(recs)
		os.WriteFile(filepath.Join(root, "overlay-containers", name), b, 0o644)
	}
	sandbox := crioRec(strings.Repeat("1", 64), strings.Repeat("a", 64),
		map[string]any{"pod-name": "web", "pod-id": strings.Repeat("1", 64),
			"name": "web-infra", "uid": uid, "namespace": "default", "pod": true})
	ctr := crioRec(strings.Repeat("2", 64), strings.Repeat("b", 64),
		map[string]any{"pod-name": "web", "pod-id": strings.Repeat("1", 64), "metadata-name": "web"})

	for _, name := range []string{"volatile-containers.json", "containers.json"} {
		root := mk(t, strings.Repeat("a", 64), strings.Repeat("b", 64))
		write(t, root, name, []map[string]any{sandbox, ctr})
		res, err := loadCrio(root)
		if err != nil || len(res.Pods[uid].Containers) != 2 {
			t.Fatalf("%s only: res=%+v err=%v", name, res, err)
		}
		if len(res.Diag.FilesRead) != 1 || res.Diag.FilesRead[0] != name {
			t.Fatalf("%s FilesRead=%v", name, res.Diag.FilesRead)
		}
	}
	// Both present: sandbox in volatile, container in containers,
	// plus stale duplicate of container id in containers with wrong
	// layer (volatile copy must win -> layer b, not c).
	root := mk(t, strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64))
	write(t, root, "volatile-containers.json", []map[string]any{sandbox, ctr})
	stale := crioRec(strings.Repeat("2", 64), strings.Repeat("c", 64),
		map[string]any{"pod-name": "web", "pod-id": strings.Repeat("1", 64), "metadata-name": "web"})
	write(t, root, "containers.json", []map[string]any{stale})
	res, err := loadCrio(root)
	if err != nil || len(res.Diag.FilesRead) != 2 || res.Diag.DuplicateID != 1 {
		t.Fatalf("both: diag=%+v err=%v", res.Diag, err)
	}
	for _, c := range res.Pods[uid].Containers {
		if c.Layer == strings.Repeat("c", 64) {
			t.Fatal("stale containers.json duplicate won over volatile")
		}
	}
	// Neither present.
	root = mk(t)
	if crioPresent(root) {
		t.Fatal("empty graphroot must not be crioPresent")
	}
	if _, err := loadCrio(root); err == nil {
		t.Fatal("neither file must error (ErrNotExist)")
	}
	// Malformed volatile + good containers: good file still used.
	root = mk(t, strings.Repeat("a", 64), strings.Repeat("b", 64))
	os.WriteFile(filepath.Join(root, "overlay-containers", "volatile-containers.json"),
		[]byte("{torn"), 0o644)
	write(t, root, "containers.json", []map[string]any{sandbox, ctr})
	res, err = loadCrio(root)
	if err != nil || len(res.Pods[uid].Containers) != 2 {
		t.Fatalf("malformed volatile fallback: %+v err=%v", res, err)
	}
}

func TestRootsEqual(t *testing.T) {
	a := map[string][]string{"rootfs": {"/x"}, "volumes": {}, "logs": {"/l"}}
	b := map[string][]string{"logs": {"/l"}, "volumes": {}, "rootfs": {"/x"}}
	if !rootsEqual(a, b) {
		t.Fatal("equal roots")
	}
	b["rootfs"] = []string{"/y"}
	if rootsEqual(a, b) {
		t.Fatal("different roots")
	}
}

// Deterministic mutations of a valid fixture: never panic/hang.
func TestBoltMutationsNoPanic(t *testing.T) {
	path := boltFixture(t, strings.Repeat("a", 64), 7)
	orig, _ := os.ReadFile(path)
	seed := uint64(59)
	rnd := func() uint64 { seed = seed*6364136223846793005 + 1442695040888963407; return seed >> 33 }
	tmp := filepath.Join(t.TempDir(), "m.db")
	for i := 0; i < 20000; i++ {
		data := append([]byte{}, orig...)
		for j := 0; j < 8; j++ {
			data[rnd()%uint64(len(data))] = byte(rnd())
		}
		os.WriteFile(tmp, data, 0o644)
		readBolt(tmp) // error or entries; must return
	}
}
