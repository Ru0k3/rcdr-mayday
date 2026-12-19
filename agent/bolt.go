package main

// Streaming, hardened read-only BoltDB parser (metadata only).
// Phase59: adopts Phase57 hardened prototype (meta checksum, visited
// set vs cycles, page/entry/value budgets, count bounded by page
// capacity, overflow-aware, uint64 arithmetic, strict varint, explicit
// errors) and reads page-at-a-time via ReadAt — never whole-file.
// Peak transient = depth x page size, independent of file size
// (Phase58 peak RSS 39Mi came from whole meta.db read+regex).
// Stdlib only; every read bounds-checked (file is live, may be torn).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
)

type boltEntry struct {
	Prefix []string
	Key    string
	Val    []byte
}

const (
	maxBoltFileBytes = 512 << 20
	maxBoltPages     = 200000
	maxBoltEntries   = 1000000
	maxBoltValBytes  = 64 << 20
	maxBoltDepth     = 8
	maxBoltPageBytes = 4 << 20 // entries we need are tiny varints
	// Phase60: cumulative page bytes read per walk. Corrupt overflow
	// fields otherwise force repeated multi-MiB allocs (fuzz stall).
	// Legit walk reads each page once: budget = max(64MiB, 2x file).
	minBoltReadBytes = 64 << 20
)

var (
	errNoValidMeta  = errors.New("no valid bolt meta (magic/checksum)")
	errBoltBudget   = errors.New("bolt parse budget exceeded")
	errBoltTooLarge = errors.New("bolt file too large")
)

type boltStats struct {
	PagesVisited int
	Entries      int
	SkippedBad   int
	MetaTxID     uint64
	PageSize     int
}

func u16(b []byte, off int) (uint16, bool) {
	if off < 0 || off+2 > len(b) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(b[off:]), true
}
func u32(b []byte, off int) (uint32, bool) {
	if off < 0 || off+4 > len(b) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b[off:]), true
}
func u64(b []byte, off int) (uint64, bool) {
	if off < 0 || off+8 > len(b) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b[off:]), true
}

func metaChecksumOK(page []byte) bool {
	if len(page) < 80 {
		return false
	}
	want, _ := u64(page, 72)
	h := fnv.New64a()
	h.Write(page[16:72])
	return h.Sum64() == want
}

type boltWalker struct {
	f       *os.File
	size    int64
	ps      int
	visited map[uint64]bool
	stats   *boltStats
	valByte int
	read    int64
	err     error
	visit   func(prefix []string, key string, val []byte)
}

func (w *boltWalker) readPage(pgid uint64) []byte {
	if pgid == 0 || pgid > uint64(w.size)/uint64(w.ps) {
		w.stats.SkippedBad++
		return nil
	}
	off := int64(pgid) * int64(w.ps)
	hdr := make([]byte, 16)
	if _, err := w.f.ReadAt(hdr, off); err != nil {
		w.stats.SkippedBad++
		return nil
	}
	overflow, _ := u32(hdr, 12)
	total := int64(w.ps) * (1 + int64(overflow))
	if total > maxBoltPageBytes {
		w.err = errBoltBudget
		return nil
	}
	if off+total > w.size {
		total = w.size - off
	}
	if total < 16 {
		w.stats.SkippedBad++
		return nil
	}
	w.read += total
	if w.read > minBoltReadBytes && w.read > 2*w.size {
		w.err = errBoltBudget
		return nil
	}
	page := make([]byte, total)
	w.f.ReadAt(page, off)
	return page
}

func (w *boltWalker) walkPage(pgid uint64, prefix []string, depth int) {
	if w.err != nil || depth > maxBoltDepth {
		return
	}
	if w.visited[pgid] {
		w.stats.SkippedBad++
		return
	}
	if len(w.visited) >= maxBoltPages {
		w.err = errBoltBudget
		return
	}
	page := w.readPage(pgid)
	if page == nil {
		return
	}
	w.visited[pgid] = true
	w.stats.PagesVisited++
	w.walkLeafOrBranch(page, prefix, depth)
}

func (w *boltWalker) walkLeafOrBranch(page []byte, prefix []string, depth int) {
	if w.err != nil || depth > maxBoltDepth || len(page) < 16 {
		return
	}
	flags, _ := u16(page, 8)
	count, _ := u16(page, 10)
	maxCount := (len(page) - 16) / 16
	if int(count) > maxCount {
		w.stats.SkippedBad++
		count = uint16(maxCount)
	}
	if flags&0x01 != 0 {
		children := make([]uint64, 0, count)
		for i := 0; i < int(count); i++ {
			if child, ok := u64(page, 16+i*16+8); ok {
				children = append(children, child)
			}
		}
		for _, child := range children {
			w.walkPage(child, prefix, depth+1)
		}
		return
	}
	if flags&0x02 == 0 {
		w.stats.SkippedBad++
		return
	}
	for i := 0; i < int(count); i++ {
		if w.stats.Entries >= maxBoltEntries {
			w.err = errBoltBudget
			return
		}
		eoff := 16 + i*16
		eflags, ok1 := u32(page, eoff)
		pos, ok2 := u32(page, eoff+4)
		ksize, ok3 := u32(page, eoff+8)
		vsize, ok4 := u32(page, eoff+12)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			w.stats.SkippedBad++
			continue
		}
		ks := uint64(eoff) + uint64(pos)
		ke := ks + uint64(ksize)
		ve := ke + uint64(vsize)
		if ve > uint64(len(page)) || ke < ks {
			w.stats.SkippedBad++
			continue
		}
		key := string(page[ks:ke])
		val := page[ke:ve]
		if eflags&0x01 != 0 {
			if len(val) < 16 {
				w.stats.SkippedBad++
				continue
			}
			broot, _ := u64(val, 0)
			np := append(append([]string{}, prefix...), key)
			if broot == 0 {
				w.walkLeafOrBranch(val[16:], np, depth+1)
			} else {
				w.walkPage(broot, np, depth+1)
			}
		} else {
			w.valByte += len(val)
			if w.valByte > maxBoltValBytes {
				w.err = errBoltBudget
				return
			}
			w.stats.Entries++
			if w.visit != nil {
				w.visit(prefix, key, val)
			}
		}
	}
}

func walkBolt(path string, visit func(prefix []string, key string, val []byte)) (boltStats, error) {
	var st boltStats
	f, err := os.Open(path)
	if err != nil {
		return st, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return st, err
	}
	if fi.Size() > maxBoltFileBytes {
		return st, errBoltTooLarge
	}
	if fi.Size() < 1024 {
		return st, errNoValidMeta
	}
	head := make([]byte, 1024)
	if _, err := f.ReadAt(head, 0); err != nil {
		return st, errNoValidMeta
	}
	ps := 4096
	if magic, ok := u32(head, 16); ok && magic == 0xED0CDAED {
		if cand, ok := u32(head, 24); ok {
			switch cand {
			case 1024, 2048, 4096, 8192, 16384, 32768, 65536:
				ps = int(cand)
			}
		}
	}
	st.PageSize = ps
	var bestRoot, bestTx uint64
	found := false
	for pg := 0; pg < 2; pg++ {
		page := make([]byte, ps)
		if _, err := f.ReadAt(page, int64(pg*ps)); err != nil {
			continue
		}
		flags, ok1 := u16(page, 8)
		magic, ok2 := u32(page, 16)
		root, ok3 := u64(page, 32)
		txid, ok4 := u64(page, 64)
		if !ok1 || !ok2 || !ok3 || !ok4 || flags&0x04 == 0 || magic != 0xED0CDAED {
			continue
		}
		if !metaChecksumOK(page) {
			continue
		}
		if !found || txid > bestTx {
			bestRoot, bestTx, found = root, txid, true
		}
	}
	if !found {
		return st, errNoValidMeta
	}
	st.MetaTxID = bestTx
	w := &boltWalker{f: f, size: fi.Size(), ps: ps,
		visited: map[uint64]bool{}, stats: &st, visit: visit}
	w.walkPage(bestRoot, nil, 0)
	if w.err != nil {
		return st, fmt.Errorf("%w: pages=%d entries=%d", w.err, st.PagesVisited, st.Entries)
	}
	return st, nil
}

func readBolt(path string) ([]boltEntry, error) {
	var out []boltEntry
	_, err := walkBolt(path, func(prefix []string, key string, val []byte) {
		out = append(out, boltEntry{Prefix: append([]string{}, prefix...),
			Key: key, Val: append([]byte{}, val...)})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func decodeVarint(buf []byte, i int) (uint64, int, error) {
	var result uint64
	shift := uint(0)
	for n := 0; ; n++ {
		if i >= len(buf) {
			return 0, i, errors.New("varint truncated")
		}
		b := buf[i]
		i++
		if shift == 63 && b > 1 {
			return 0, i, errors.New("varint overflows uint64")
		}
		result |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			if n > 0 && b == 0 {
				return 0, i, errors.New("varint non-canonical")
			}
			return result, i, nil
		}
		shift += 7
		if shift > 63 {
			return 0, i, errors.New("varint too long")
		}
	}
}
