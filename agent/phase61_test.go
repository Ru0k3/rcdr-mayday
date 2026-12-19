package main

// Phase61 regression: live format-break drill found recovery never
// cleared health. Corrupt meta -> stateEmpty, good cache retained;
// restored file has same mtime/size as cache key -> cache hit returned
// without resetting state, so rootfs_exact stayed false forever even
// though totals were exact again. Cache hit must restore state.
import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPhase61CacheHitRestoresHealthState(t *testing.T) {
	root := t.TempDir()
	uid := "11111111-2222-3333-4444-555555555555"
	cid := strings.Repeat("c", 64)
	metaDir := filepath.Join(root, "io.containerd.metadata.v1.bolt")
	os.MkdirAll(metaDir, 0o755)
	metaPath := filepath.Join(metaDir, "meta.db")
	good := []byte(`"ID":"` + cid + `","Name":"k8s://default/w/` + uid + `/w"`)
	os.WriteFile(metaPath, good, 0o644)
	mtime := time.Unix(1700000000, 0)
	os.Chtimes(metaPath, mtime, mtime)
	old := containerdDir
	containerdDir = root
	resetAttribGlobals()
	defer func() { containerdDir = old }()
	if got := containerMap(); len(got) != 1 || metaState != stateOK {
		t.Fatalf("good parse got=%v state=%q", got, metaState)
	}
	// Corrupt copy replaces file (different size/mtime): state empty,
	// stale good cache served.
	os.WriteFile(metaPath, []byte(strings.Repeat("CORRUPT", 100)), 0o644)
	containerMap()
	if metaState != stateEmpty {
		t.Fatalf("corrupt state=%q want empty", metaState)
	}
	// Restore original file byte+mtime identical to cache key.
	os.WriteFile(metaPath, good, 0o644)
	os.Chtimes(metaPath, mtime, mtime)
	if got := containerMap(); len(got) != 1 {
		t.Fatalf("restored map=%v want 1 entry", got)
	}
	if metaState != stateOK {
		t.Fatalf("restored metaState=%q want ok (cache-hit must clear bad state)", metaState)
	}
}
