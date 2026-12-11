// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// thinBinary is a Mach-O program: __text (retab, mrs x3, tpidrro_el0, a plain add) at 0x1000,
// and __const holding a word that looks like retab at 0x2000; encrypted if crypt.
func thinBinary(crypt bool) []byte {
	b := make([]byte, 0x3000)
	put := func(off uint64, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	put64 := func(off uint64, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }
	const segSize, encSize = 72 + 2*80, 24
	put(0, machMagic64)
	put(4, cpuTypeArm64)
	put(12, 2) // MH_EXECUTE
	put(16, 2)
	put(20, segSize+encSize)
	lc := uint64(32)
	put(lc, lcSegment64)
	put(lc+4, segSize)
	copy(b[lc+8:], "__TEXT")
	put(lc+64, 2)
	sect := func(s uint64, name string, off, size uint64, flags uint32) {
		copy(b[s:], name)
		copy(b[s+16:], "__TEXT")
		put64(s+32, 0x100000000+off)
		put64(s+40, size)
		put(s+48, uint32(off))
		put(s+64, flags)
	}
	sect(lc+72, "__text", 0x1000, 12, sectInstrPure|sectInstrSome)
	sect(lc+152, "__const", 0x2000, 4, 0)
	enc := lc + segSize
	put(enc, lcEncryptionInfo64)
	put(enc+4, encSize)
	if crypt {
		put(enc+16, 1)
	}
	put(0x1000, 0xD65F0FFF) // retab
	put(0x1004, 0xD53BD063) // mrs x3, tpidrro_el0
	put(0x1008, 0x8B020020) // add x0, x1, x2
	put(0x2000, 0xD65F0FFF)
	return b
}

func TestRewriteBinary(t *testing.T) {
	o := Options{NoPauth: true}
	b := thinBinary(false)
	if got := rewriteBinary(b, o); !slices.Equal(got, []uint64{0x1000, 0x1004}) {
		t.Errorf("changed %#x", got)
	}
	want := []uint32{insnRet, movFromX18 | 3, 0x8B020020, 0xD65F0FFF}
	if got := words(b, 0x1000, 0x1004, 0x1008, 0x2000); !slices.Equal(got, want) {
		t.Errorf("code %#08x, want %#08x", got, want)
	}
	if got := rewriteBinary(b, o); got != nil {
		t.Errorf("again: changed %#x", got)
	}
	if got := rewriteBinary(thinBinary(true), o); got != nil {
		t.Errorf("encrypted: changed %#x", got)
	}

	// Fat: an x86_64 slice, then the arm64 one at 0x4000.
	thin := thinBinary(false)
	fat := make([]byte, 0x4000+len(thin))
	be := binary.BigEndian
	be.PutUint32(fat, 0xCAFEBABE)
	be.PutUint32(fat[4:], 2)
	be.PutUint32(fat[8:], 0x01000007)
	be.PutUint32(fat[16:], 0x1000)
	be.PutUint32(fat[20:], 0x20)
	be.PutUint32(fat[28:], cpuTypeArm64)
	be.PutUint32(fat[36:], 0x4000)
	be.PutUint32(fat[40:], uint32(len(thin)))
	copy(fat[0x1000:], thinBinary(false)[:0x20]) // looks like a header, is not arm64's slice
	copy(fat[0x4000:], thin)
	if got := rewriteBinary(fat, o); !slices.Equal(got, []uint64{0x5000, 0x5004}) {
		t.Errorf("fat: changed %#x", got)
	}
}

func TestRefreshBinaryRewrites(t *testing.T) {
	root := t.TempDir()
	old := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	mk := func(rel string, mode os.FileMode) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, thinBinary(false), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
		return p
	}
	daemon := mk("usr/libexec/daemond", 0o555)
	left := []string{
		mk("Applications/Some.app/Some", 0o755),
		mk("System/Library/PlugIns/X.appex/X", 0o755),
		mk("private/var/containers/Bundle/y", 0o755),
		mk("System/Library/Caches/com.apple.dyld/z", 0o755),
		mk("usr/share/data", 0o644),
	}
	o := Options{NoPauth: true}
	if err := refreshBinaryRewrites(root, o, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(daemon)
	if got := words(b, 0x1000, 0x1004); !slices.Equal(got, []uint32{insnRet, movFromX18 | 3}) {
		t.Errorf("daemon: %#08x", got)
	}
	if st, err := os.Stat(daemon); err != nil || st.Mode().Perm() != 0o555 || !st.ModTime().Equal(old) {
		t.Errorf("daemon: %v %v %v", st.Mode(), st.ModTime(), err)
	}
	for _, p := range left {
		if b, _ := os.ReadFile(p); !bytes.Equal(b, thinBinary(false)) {
			t.Errorf("%s changed", p)
		}
	}
	// Stamped: not again, even for a file that would change.
	again := mk("usr/libexec/later", 0o755)
	if err := refreshBinaryRewrites(root, o, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(again); !bytes.Equal(b, thinBinary(false)) {
		t.Errorf("rewritten after the stamp")
	}
	// A host with all of it: nothing.
	if err := refreshBinaryRewrites(t.TempDir(), Options{}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// Stopped at its deadline, it goes on the next time from the files it had done.
func TestRefreshBinaryRewritesResumes(t *testing.T) {
	root := t.TempDir()
	var paths []string
	for _, rel := range []string{"usr/libexec/a", "usr/libexec/b"} {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, thinBinary(false), 0o755); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	o := Options{NoPauth: true}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/binary-rewrites.version")
	progress := filepath.Join(root, "System/Library/Caches/idroid/binary-rewrites.progress")
	if err := refreshBinaryRewrites(root, o, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(progress); string(b) != binaryRewriteVersion+"0\n" {
		t.Errorf("progress %q", b)
	}
	if _, err := os.Stat(stamp); err == nil {
		t.Errorf("stamped, stopped")
	}
	// As if it had done a: b alone now.
	os.WriteFile(progress, []byte(binaryRewriteVersion+"1\n"), 0o644)
	if err := refreshBinaryRewrites(root, o, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(paths[0])
	b, _ := os.ReadFile(paths[1])
	if !bytes.Equal(a, thinBinary(false)) || bytes.Equal(b, thinBinary(false)) {
		t.Errorf("a rewritten %v, b rewritten %v", !bytes.Equal(a, thinBinary(false)), !bytes.Equal(b, thinBinary(false)))
	}
	if _, err := os.Stat(progress); err == nil {
		t.Errorf("progress left")
	}
	if s, _ := os.ReadFile(stamp); string(s) != binaryRewriteVersion {
		t.Errorf("stamp %q", s)
	}
}
