// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/binary"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Encodings from the assembler (clang -arch arm64e).
var pauthCases = []struct {
	name     string
	in, want uint32
}{
	{"retab", 0xD65F0FFF, 0xD65F03C0},
	{"retaa", 0xD65F0BFF, 0xD65F03C0},
	{"braa x9, x13 -> br x9", 0xD71F092D, 0xD61F0120},
	{"blrab x1, x2 -> blr x1", 0xD73F0C22, 0xD63F0020},
	{"braaz x3 -> br x3", 0xD61F087F, 0xD61F0060},
	{"blrabz x4 -> blr x4", 0xD63F0C9F, 0xD63F0080},
	{"pacia x9, x13", 0xDAC101A9, insnNop},
	{"autdb x1, x2", 0xDAC11C41, insnNop},
	{"paciza x5", 0xDAC123E5, insnNop},
	{"autdzb x6", 0xDAC13FE6, insnNop},
	{"ldraa x0, [x1, #8] -> ldr", 0xF8201420, 0xF9400420},
	{"ldrab x2, [sp, #4088] -> ldr", 0xF8BFF7E2, 0xF947FFE2},
	{"ldraa x0, [x1, #-8] -> ldur", 0xF87FF420, 0xF85F8020},
	{"ldrab x0, [sp, #-256] -> ldur", 0xF8FE07E0, 0xF85003E0},
	{"ldraa x0, [x1, #-264]: no LDR takes it", 0xF87DF420, 0},
	{"ldraa x0, [x1, #-4096]: no LDR takes it", 0xF8600420, 0},
	{"ldraa x0, [x1, #8]! -> ldr pre-index", 0xF8201C20, 0xF8408C20},
	{"ldraa x0, [x1, #-256]! -> ldr pre-index", 0xF87E0C20, 0xF8500C20},
	{"ldraa x0, [x1, #248]! -> ldr pre-index", 0xF821FC20, 0xF84F8C20},
	{"ldraa x0, [x1, #256]!: no LDR takes it", 0xF8220C20, 0},
	{"xpacd x17", 0xDAC147F1, insnNop},
	{"xpaci x0: left (Options.NoPauth)", 0xDAC143E0, 0},
	{"pacga x0, x1, x2: left", 0x9AC23020, 0},
	{"fjcvtzs w0, d1: left", 0x1E7E0020, 0},
	{"pacibsp: a hint, left", 0xD503237F, 0},
	{"ret", 0xD65F03C0, 0},
}

func TestPlainPauth(t *testing.T) {
	for _, c := range pauthCases {
		if got := plainPauth(c.in); got != c.want {
			t.Errorf("%s: %#08x -> %#08x, want %#08x", c.name, c.in, got, c.want)
		}
	}
}

// One image in an executable mapping, named name (LC_ID_DYLIB): a retab and a pacia in its
// __text, data that looks like a pacia in its __const.
func pauthImage(name string) ([]byte, mapping) {
	const base, foff = 0x180000000, 0x4000
	b := make([]byte, foff+0x3000)
	put := func(off uint64, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	put64 := func(off uint64, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }
	const segSize, idSize = 72 + 2*80, 24 + 64
	h := uint64(foff)
	put(h, machMagic64)
	put(h+4, cpuTypeArm64)
	put(h+16, 2) // ncmds
	put(h+20, segSize+idSize)
	lc := h + 32
	put(lc, lcSegment64)
	put(lc+4, segSize)
	copy(b[lc+8:], "__TEXT")
	put(lc+64, 2) // nsects
	sect := func(s uint64, name string, addr, size uint64, flags uint32) {
		copy(b[s:], name)
		copy(b[s+16:], "__TEXT")
		put64(s+32, addr)
		put64(s+40, size)
		put(s+64, flags)
	}
	sect(lc+72, "__text", base+0x1000, 8, sectInstrPure|sectInstrSome)
	sect(lc+152, "__const", base+0x2000, 4, 0)
	id := lc + segSize
	put(id, lcIDDylib)
	put(id+4, idSize)
	put(id+8, 24) // the name's offset
	copy(b[id+24:], name)
	put(foff+0x1000, 0xD65F0FFF) // retab
	put(foff+0x1004, 0xDAC101A9) // pacia
	put(foff+0x2000, 0xDAC101A9) // data that looks like pacia
	return b, mapping{addr: base, size: 0x3000, foff: foff, initp: 5}
}

func words(b []byte, offs ...uint64) []uint32 {
	var out []uint32
	for _, o := range offs {
		out = append(out, binary.LittleEndian.Uint32(b[o:]))
	}
	return out
}

func TestRewritePauthSections(t *testing.T) {
	b, m := pauthImage("/usr/lib/libobjc.A.dylib")
	if n := rewriteCode(b, m, Options{}); n != 2 {
		t.Fatalf("rewrote %d, want 2", n)
	}
	got := words(b, m.foff+0x1000, m.foff+0x1004, m.foff+0x2000)
	if want := []uint32{insnRet, insnNop, 0xDAC101A9}; !slices.Equal(got, want) {
		t.Errorf("got %#08x, want %#08x", got, want)
	}
	if n := rewriteCode(b, m, Options{}); n != 0 {
		t.Errorf("second pass rewrote %d", n)
	}
}

// A mapping with no image holds the cache's stubs: only a stub's own branch changes.
func TestRewriteStubs(t *testing.T) {
	const foff = 0x4000
	b := make([]byte, foff+0x1000)
	for i, w := range []uint32{
		0xB02CF191, 0x9139A231, stubLoad, stubBranch, // adrp x17; add x17; ldr x16, [x17]; braa x16, x17
		stubBranch,             // the branch's bits alone: data
		0xDAC143F1, 0xD65F0FFF, // xpaci, retab: not a stub's
		stubLoad, 0xD61F0200, // rewritten already
	} {
		binary.LittleEndian.PutUint32(b[foff+0x800+i*4:], w)
	}
	m := mapping{addr: 0x188134000, size: 0x1000, foff: foff, initp: 5}
	want := append([]uint32{}, words(b, foff+0x800, foff+0x804, foff+0x808)...)
	want = append(want, 0xD61F0200, stubBranch, 0xDAC143F1, 0xD65F0FFF, stubLoad, 0xD61F0200)
	check := func(n, wantN int) {
		t.Helper()
		if n != wantN {
			t.Errorf("rewrote %d, want %d", n, wantN)
		}
		var got []uint32
		for i := uint64(0); i < 9; i++ {
			got = append(got, binary.LittleEndian.Uint32(b[foff+0x800+i*4:]))
		}
		if !slices.Equal(got, want) {
			t.Errorf("got %#08x, want %#08x", got, want)
		}
	}
	stubs := slices.Clone(want)
	want[3] = stubBranch
	check(rewriteCode(b, m, Options{}), 0) // a host with PAuth: as it is
	check(rewriteCode(b, m, Options{Ldar: true}), 0)
	want = stubs
	check(rewriteCode(b, m, Options{NoPauth: true}), 1)
	check(rewriteCode(b, m, Options{NoPauth: true}), 0)
}

// XPACI becomes a NOP only with Options.NoPauth; XPACLRI is a hint and stays.
func TestRewriteCodeXpaci(t *testing.T) {
	for _, o := range []Options{{}, {NoPauth: true}} {
		b, m := pauthImage("/usr/lib/libobjc.A.dylib")
		binary.LittleEndian.PutUint32(b[m.foff+0x1000:], 0xDAC143F1) // xpaci x17
		binary.LittleEndian.PutUint32(b[m.foff+0x1004:], 0xD50320FF) // xpaclri
		rewriteCode(b, m, o)
		want := []uint32{0xDAC143F1, 0xD50320FF}
		if o.NoPauth {
			want[0] = insnNop
		}
		if got := words(b, m.foff+0x1000, m.foff+0x1004); !slices.Equal(got, want) {
			t.Errorf("NoPauth %v: got %#08x, want %#08x", o.NoPauth, got, want)
		}
	}
}

// A mapping with an image is rewritten by its sections alone, stubs' bits in its data or not.
func TestRewriteStubsNotInImages(t *testing.T) {
	b, m := pauthImage("/usr/lib/libobjc.A.dylib")
	binary.LittleEndian.PutUint32(b[m.foff+0x2000:], stubLoad)
	binary.LittleEndian.PutUint32(b[m.foff+0x2004:], stubBranch)
	if n := rewriteCode(b, m, Options{NoPauth: true}); n != 2 {
		t.Fatalf("rewrote %d, want 2", n)
	}
	if got := words(b, m.foff+0x2000, m.foff+0x2004); !slices.Equal(got, []uint32{stubLoad, stubBranch}) {
		t.Errorf("data changed: %#08x", got)
	}
}

func TestPlainLdapr(t *testing.T) {
	for _, c := range []struct {
		name     string
		in, want uint32
	}{
		{"ldapr x0, [x1]", 0xF8BFC020, 0xC8DFFC20},
		{"ldapr w5, [x6]", 0xB8BFC0C5, 0x88DFFCC5},
		{"ldaprb w2, [x3]", 0x38BFC062, 0x08DFFC62},
		{"ldaprh w4, [sp]", 0x78BFC3E4, 0x48DFFFE4},
		{"ldapr xzr, [x7]", 0xF8BFC0FF, 0xC8DFFCFF},
		{"ldar x0, [x1]: left", 0xC8DFFC20, 0},
		{"retab: not this one's", 0xD65F0FFF, 0},
	} {
		if got := plainLdapr(c.in); got != c.want {
			t.Errorf("%s: %#08x -> %#08x, want %#08x", c.name, c.in, got, c.want)
		}
	}
}

// LDAPR becomes LDAR only with Options.Ldar.
func TestRewriteCodeLdar(t *testing.T) {
	for _, o := range []Options{{}, {Ldar: true}} {
		b, m := pauthImage("/usr/lib/libobjc.A.dylib")
		binary.LittleEndian.PutUint32(b[m.foff+0x1004:], 0xF8BFC020) // ldapr x0, [x1]
		rewriteCode(b, m, o)
		want := uint32(0xF8BFC020)
		if o.Ldar {
			want = 0xC8DFFC20
		}
		if got := words(b, m.foff+0x1004)[0]; got != want {
			t.Errorf("%+v: %#08x, want %#08x", o, got, want)
		}
	}
}

func TestRewritePauthKeepsCorecrypto(t *testing.T) {
	b, m := pauthImage("/usr/lib/system/libcorecrypto.dylib")
	if n := rewriteCode(b, m, Options{Ldar: true}); n != 0 {
		t.Errorf("rewrote %d in corecrypto, whose FIPS self-test hashes its code", n)
	}
}

func TestPlainPacga(t *testing.T) {
	for _, c := range []struct {
		name     string
		in, want uint32
	}{
		{"pacga x0, x1, x2 -> eor x0, x1, x2", 0x9AC23020, 0xCA020020},
		{"pacga x8, x8, x10 -> eor x8, x8, x10", 0x9ACA3108, 0xCA0A0108},
		{"pacga x0, xzr, x2 -> eor x0, xzr, x2", 0x9AC233E0, 0xCA0203E0},
		{"pacga x0, x1, sp: left", 0x9ADF3020, 0},
		{"pacia x9, x13: not this one's", 0xDAC101A9, 0},
	} {
		if got := plainPacga(c.in); got != c.want {
			t.Errorf("%s: %#08x -> %#08x, want %#08x", c.name, c.in, got, c.want)
		}
	}
}

// PACGA becomes EOR only with Options.Pacga, and only in an image's instructions.
func TestRewriteCodePacga(t *testing.T) {
	for _, o := range []Options{{}, {Pacga: true}} {
		b, m := pauthImage("/usr/lib/libobjc.A.dylib")
		binary.LittleEndian.PutUint32(b[m.foff+0x1004:], 0x9ACA3108) // pacga x8, x8, x10
		binary.LittleEndian.PutUint32(b[m.foff+0x2000:], 0x9ACA3108) // data that looks like it
		rewriteCode(b, m, o)
		want := []uint32{0x9ACA3108, 0x9ACA3108}
		if o.Pacga {
			want[0] = 0xCA0A0108
		}
		if got := words(b, m.foff+0x1004, m.foff+0x2000); !slices.Equal(got, want) {
			t.Errorf("%+v: got %#08x, want %#08x", o, got, want)
		}
	}
}

// A cache file's header fields are the file's: a mapping table, a mapping or a
// rebase chain past its end is an error naming the file, not a slice-bounds panic
// (or a silently accepted mapping).
func TestMalformedCacheHeader(t *testing.T) {
	build := func(mutate func(b []byte)) []byte {
		b := make([]byte, 0x200)
		copy(b, "dyld_v1  arm64e")
		mutate(b)
		return b
	}
	for _, tc := range []struct {
		name   string
		mutate func(b []byte)
	}{
		{"slide mapping table", func(b []byte) {
			le.PutUint32(b[0x138:], 0x10000)
			le.PutUint32(b[0x13c:], 1)
		}},
		{"plain mapping table", func(b []byte) {
			le.PutUint32(b[0x10:], 0x10000)
			le.PutUint32(b[0x14:], 1)
		}},
		{"mapping out of the file", func(b []byte) {
			le.PutUint32(b[0x10:], 0x40)
			le.PutUint32(b[0x14:], 1)
			le.PutUint64(b[0x40+8:], 0x1000)  // size
			le.PutUint64(b[0x40+16:], 0x1000) // file offset
		}},
		{"slide info out of the file", func(b []byte) {
			le.PutUint32(b[0x138:], 0x40)
			le.PutUint32(b[0x13c:], 1)
			le.PutUint64(b[0x40+24:], 0x2000) // slide info offset
			le.PutUint64(b[0x40+32:], 0x100)  // slide info size
		}},
		{"rebase chain out of the file", func(b []byte) {
			le.PutUint32(b[0x138:], 0x80)
			le.PutUint32(b[0x13c:], 1)
			le.PutUint64(b[0x80+8:], 0x100)   // mapping size
			le.PutUint64(b[0x80+24:], 0x180)  // slide info offset
			le.PutUint64(b[0x80+32:], 0x40)   // slide info size
			le.PutUint32(b[0x180:], 5)        // version
			le.PutUint32(b[0x180+4:], 0x1000) // page size
			le.PutUint32(b[0x180+8:], 1)      // pages
			le.PutUint16(b[0x180+24:], 0x1F8) // a chain entry with 8 bytes...
			le.PutUint64(b[0x1F8:], 1<<52)    // ...whose next is 8 bytes past the file
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dyld_shared_cache_arm64e")
			if err := os.WriteFile(path, build(tc.mutate), 0o644); err != nil {
				t.Fatal(err)
			}
			err := func() (err error) {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("prepareCacheFile panicked: %v", r)
					}
				}()
				return prepareCacheFile(path, Options{})
			}()
			if err == nil {
				t.Fatal("malformed cache accepted")
			}
		})
	}
}

// patchCacheFile is a cache file with the two mappings the patches below live in, and
// the firmware's words at each patch's address; the second mapping is secondSize bytes.
func patchCacheFile(secondSize uint64) []byte {
	b := make([]byte, 0x2000+secondSize)
	copy(b, "dyld_v1  arm64e")
	tbl := uint64(0x40)
	le.PutUint32(b[0x10:], uint32(tbl))
	le.PutUint32(b[0x14:], 2)
	for i, m := range []mapping{
		{addr: 0x10000, size: 0x1000, foff: 0x1000},
		{addr: 0x20000, size: secondSize, foff: 0x2000},
	} {
		p := b[tbl+uint64(i)*32:]
		le.PutUint64(p, m.addr)
		le.PutUint64(p[8:], m.size)
		le.PutUint64(p[16:], m.foff)
	}
	le.PutUint32(b[0x1040:], 0x11111111)
	le.PutUint32(b[0x2040:], 0x22222222)
	if secondSize >= 0x48 {
		le.PutUint32(b[0x2044:], 0x33333333)
	}
	return b
}

func TestApplyCodePatches(t *testing.T) {
	old := activePatches
	activePatches = []codePatch{
		{addr: 0x10040, expect: []uint32{0x11111111}, words: []uint32{0xAAAAAAAA}},
		{addr: 0x20040, expect: []uint32{0x22222222, 0x33333333}, words: []uint32{0xBBBBBBBB, 0xCCCCCCCC}},
	}
	defer func() { activePatches = old }()
	reset := func(uuid string) {
		replaced.Lock()
		replaced.uuid, replaced.words = uuid, map[uint64]uint32{}
		replaced.Unlock()
	}

	reset("")
	b := patchCacheFile(0x48)
	if n, err := applyCodePatches(b); n != 2 || err != nil {
		t.Fatalf("made %d patches, %v, want 2", n, err)
	}
	if got, want := words(b, 0x1040, 0x2040, 0x2044), []uint32{0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC}; !slices.Equal(got, want) {
		t.Errorf("got %#08x, want %#08x", got, want)
	}
	if n, err := applyCodePatches(b); n != 2 || err != nil {
		t.Errorf("a second run: %d, %v", n, err)
	}

	// A patch that does not fit in the file: the ones before it are not made either, and
	// no word of them is recorded to restore (the next run would find them made already).
	reset("5d2c3c24243038ad87c8de1e45cab89c")
	b = patchCacheFile(0x44)
	if _, err := applyCodePatches(b); err == nil {
		t.Fatal("a patch past the end of the file was made")
	}
	if got := le.Uint32(b[0x1040:]); got != 0x11111111 {
		t.Errorf("the first patch was made before the second failed: %#08x", got)
	}
	replaced.Lock()
	n := len(replaced.words)
	replaced.Unlock()
	if n != 0 {
		t.Errorf("%d words of a failed run would be restored", n)
	}

	// A patch whose expect is not there: nothing is made.
	reset("")
	b = patchCacheFile(0x48)
	le.PutUint32(b[0x2044:], 0x44444444)
	if _, err := applyCodePatches(b); err == nil {
		t.Fatal("a patch whose expect is not there was made")
	}
	if got := le.Uint32(b[0x1040:]); got != 0x11111111 {
		t.Errorf("the first patch was made before the second failed: %#08x", got)
	}

	// What a cache with a list of its own replaced, for ikernel to put back for a GPU.
	reset("5d2c3c24243038ad87c8de1e45cab89c")
	b = patchCacheFile(0x48)
	if _, err := applyCodePatches(b); err != nil {
		t.Fatal(err)
	}
	replaced.Lock()
	got := replaced.words
	replaced.Unlock()
	want := map[uint64]uint32{0x10040: 0x11111111, 0x20040: 0x22222222, 0x20044: 0x33333333}
	if !maps.Equal(got, want) {
		t.Errorf("restore words %#x, want %#x", got, want)
	}
}

// The hash's words change all together, from the firmware's or from their EOR, or not at all.
func TestApplyWordFixesObjcHash(t *testing.T) {
	const base = 0x18040E000
	m := []mapping{{addr: base, size: 0x1000, foff: 0x2000}}
	fresh := func(eor bool) []byte {
		b := make([]byte, 0x3000)
		for _, f := range objcStringHash {
			w := f.from[0]
			if eor && len(f.from) > 1 {
				w = f.from[1]
			}
			binary.LittleEndian.PutUint32(b[0x2000+f.addr-base:], w)
		}
		return b
	}
	got := func(b []byte) []uint32 {
		var out []uint32
		for _, f := range objcStringHash {
			out = append(out, binary.LittleEndian.Uint32(b[0x2000+f.addr-base:]))
		}
		return out
	}
	var want []uint32
	for _, f := range objcStringHash {
		want = append(want, f.to)
	}
	for _, eor := range []bool{false, true} {
		b := fresh(eor)
		if n := applyWordFixes(b, m, objcStringHash); n != len(objcStringHash) {
			t.Errorf("eor %v: changed %d", eor, n)
		}
		if g := got(b); !slices.Equal(g, want) {
			t.Errorf("eor %v: %#08x, want %#08x", eor, g, want)
		}
		if n := applyWordFixes(b, m, objcStringHash); n != 0 {
			t.Errorf("eor %v: again changed %d", eor, n)
		}
	}
	// Another firmware's code: nothing.
	b := fresh(false)
	binary.LittleEndian.PutUint32(b[0x2000+objcStringHash[2].addr-base:], insnNop)
	before := got(b)
	if n := applyWordFixes(b, m, objcStringHash); n != 0 || !slices.Equal(got(b), before) {
		t.Errorf("changed %d words of other code", n)
	}
	// Not in this file's mappings: nothing.
	if n := applyWordFixes(fresh(false), []mapping{{addr: 0x190000000, size: 0x1000}}, objcStringHash); n != 0 {
		t.Errorf("changed %d words outside the file", n)
	}
}

// corecrypto with its self-test's entry at __text+8: rewritten once its words are kept.
func TestRewriteKeptCode(t *testing.T) {
	const name = "/usr/lib/system/libcorecrypto.dylib"
	saved := keptCode
	defer func() { keptCode = saved }()
	keptCode = []keptImage{{name, 0x180001008, 0xD503237F}}
	image := func() ([]byte, mapping) {
		b, m := pauthImage(name)
		// __text grows to three words; the third is the self-test's pacibsp.
		binary.LittleEndian.PutUint64(b[m.foff+32+72+40:], 12)
		binary.LittleEndian.PutUint32(b[m.foff+0x1008:], 0xD503237F)
		return b, m
	}
	dir := t.TempDir()
	head := make([]byte, 0x68)
	copy(head[0x58:], []byte{0xAB, 0xCD, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13})
	if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_arm64e"), head, 0o644); err != nil {
		t.Fatal(err)
	}
	const wantFile = "uuid abcdef0102030405060708090a0b0c0d\n180001000 d65f0fff\n180001004 dac101a9\n180001008 d503237f\n"
	o := Options{NoPauth: true, KeptCode: true}
	b, m := image()
	if n := rewriteCode(b, m, o); n != 0 {
		t.Errorf("rewriteCode changed %d words of corecrypto", n)
	}
	n, err := rewriteKeptCode(b, []mapping{m}, o, dir)
	if err != nil || n != 3 {
		t.Fatalf("changed %d, %v", n, err)
	}
	want := []uint32{insnRet, insnNop, keptCodeBrk, 0xDAC101A9}
	if got := words(b, m.foff+0x1000, m.foff+0x1004, m.foff+0x1008, m.foff+0x2000); !slices.Equal(got, want) {
		t.Errorf("code %#08x, want %#08x", got, want)
	}
	file, _ := os.ReadFile(filepath.Join(dir, keptCodeFile))
	if string(file) != wantFile {
		t.Errorf("kept:\n%s\nwant:\n%s", file, wantFile)
	}
	// Again: nothing changes, the firmware's words stay kept.
	if n, err := rewriteKeptCode(b, []mapping{m}, o, dir); n != 0 || err != nil {
		t.Errorf("again: changed %d, %v", n, err)
	}
	if file, _ := os.ReadFile(filepath.Join(dir, keptCodeFile)); string(file) != wantFile {
		t.Errorf("again, kept:\n%s", file)
	}
	// A run stopped after the file and one word: the next finishes, the file as it was.
	b, m = image()
	binary.LittleEndian.PutUint32(b[m.foff+0x1000:], insnRet)
	if n, err := rewriteKeptCode(b, []mapping{m}, o, dir); n != 2 || err != nil {
		t.Errorf("finishing: changed %d, %v", n, err)
	}
	if file, _ := os.ReadFile(filepath.Join(dir, keptCodeFile)); string(file) != wantFile {
		t.Errorf("finishing, kept:\n%s", file)
	}
	// Another firmware's corecrypto (its entry is something else): left.
	b, m = image()
	binary.LittleEndian.PutUint32(b[m.foff+0x1008:], insnNop)
	if n, err := rewriteKeptCode(b, []mapping{m}, o, t.TempDir()); n != 0 || err != nil {
		t.Errorf("another firmware: changed %d, %v", n, err)
	}
}

func TestMacCodePatchesAppliedAndNotRestored(t *testing.T) {
	old := activePatches
	defer func() {
		activePatches = old
		replaced.Lock()
		replaced.uuid, replaced.words = "", map[uint64]uint32{}
		replaced.Unlock()
	}()

	dir := t.TempDir()
	const macUUID = "c208f2eb29b03d9eba5645fd90e37b16"
	uuidBytes, err := hex.DecodeString(macUUID)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 0x2000)
	copy(b, "dyld_v1  arm64e")
	copy(b[0x58:], uuidBytes)
	const tbl = 0x100
	le.PutUint32(b[0x10:], tbl)
	le.PutUint32(b[0x14:], 1)
	const mapAddr = 0x181E8C000
	const mapOff = 0x1000
	le.PutUint64(b[tbl:], mapAddr)
	le.PutUint64(b[tbl+8:], 0x1000)
	le.PutUint64(b[tbl+16:], mapOff)
	patchOff := uint64(mapOff + (macCodePatches[0].addr - mapAddr))
	le.PutUint32(b[patchOff:], macCodePatches[0].expect[0])

	cachePath := filepath.Join(dir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(cachePath, b, 0o555); err != nil {
		t.Fatal(err)
	}

	// Patch a sealed (0555) cache twice: word is patched, mode stays 0555, no restore files.
	for i := 0; i < 2; i++ {
		if err := patchCache(dir); err != nil {
			t.Fatalf("pass %d: patchCache: %v", i+1, err)
		}
	}
	gotBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := le.Uint32(gotBytes[patchOff:]); got != macCodePatches[0].words[0] {
		t.Fatalf("patched word = %#08x, want %#08x", got, macCodePatches[0].words[0])
	}
	st, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o555 {
		t.Fatalf("sealed mode = %#o, want 0555", st.Mode().Perm())
	}
	for _, rf := range []string{restoreFile, appsRestoreFile} {
		if _, err := os.Stat(filepath.Join(dir, rf)); err == nil {
			t.Fatalf("macOS cache unexpectedly wrote %s", rf)
		}
	}

	// Defense in depth: even if a stray idroid-restore exists with macUUID, saveAppsRestore
	// must neither panic nor write idroid-restore-apps.
	if err := os.WriteFile(filepath.Join(dir, restoreFile), []byte("uuid "+macUUID+"\n181e8c00c 39556108\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := saveAppsRestore(dir); err != nil {
		t.Fatalf("saveAppsRestore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, appsRestoreFile)); err == nil {
		t.Fatal("saveAppsRestore wrote apps restore file for non-GPU-restorable macOS cache")
	}
}
