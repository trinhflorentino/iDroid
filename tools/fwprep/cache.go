// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// The shared cache, prepared for a host that maps it itself. ikernel maps the cache at its
// unslid base (slide 0) and runs arm64e code with the pointer-authentication keys off, so a
// signed pointer is the plain pointer. This does once, in place, what the kernel and dyld
// would do at every boot:
//
//   - applies slide info v5 with slide 0: every chained rebase becomes the raw pointer
//     (regular: value_add + offset | high8 << 56; auth: value_add + offset, no signature);
//   - rewrites `mrs xN, tpidrro_el0` to `mov xN, x18` in executable mappings (Linux keeps
//     TPIDRRO_EL0 at zero; ikernel keeps the guest's thread pointer in x18, which Apple's
//     ABI leaves to the platform);
//   - rewrites the address-authentication instructions to their plain forms, and LDAPR to
//     LDAR for a host without RCpc (rewriteCode);
//   - and makes the code patches below.
//
// The rebases are not idempotent: a file is prepared once, from the firmware's own.

const (
	pageAttrNoRebase = 0xFFFF
	mrsTpidrroMask   = 0xFFFFFFE0
	mrsTpidrro       = 0xD53BD060
	movFromX18       = 0xAA1203E0
)

type codePatch struct {
	addr   uint64
	expect []uint32
	words  []uint32
}

func branch(from, to uint64) uint32 { return 0x14000000 | uint32(((to-from)>>2)&0x3FFFFFF) }

// Code patches, by unslid address (a patch already made is left; expect, where given, is
// what must be there otherwise). New ones go here; `fwprep cache -patch-only` adds them to
// a prepared cache.
var codePatches = []codePatch{
	// QuartzCore: no Metal device exists, so the window server composites in software.
	// CA::WindowServer::AccelServer::renderer() becomes a jump to Server::sw_renderer()
	// (the CPU renderer every server carries); render_update/render_surface take whatever
	// renderer() returns. (Where the GPU's host runs, ikernel undoes this at load:
	// kernel/loader.cpp.)
	{0x184301BB4, []uint32{0xD503237F}, []uint32{branch(0x184301BB4, 0x1846713D8)}},
	// CAMetalContextCreate() waits 30 s for an IOAcceleratorES service: return NULL at once.
	{0x1846BA540, nil, []uint32{0xD2800000, 0xD65F03C0}},
}

// A change to one cache's code made all at once or not at all: each word is one of from (the
// firmware's, or what an earlier fwprep made of it) and becomes to. Unlike codePatches, these
// stay where a system has a GPU: ikernel puts nothing of them back.
type wordFix struct {
	addr uint64
	from []uint32
	to   uint32
}

// libobjc's C string hash (24B156: the function at 0x18040E528, which only libobjc calls)
// mixes the string in with PACGA, 8, 4, 2 and 1 bytes at a time, and returns the code's upper
// half. A host without PACGA runs it as an EOR (plainPacga), whose upper half is the same for
// a third of the runtime's names (every one shorter than 8 bytes hashes to 0): objc's tables
// of selectors and classes would put them in one bucket. On a host with CRC32 the steps are
// CRC32C's and the function returns the CRC, which spreads the names as well as a random
// hash does. Only this function makes or reads these hashes.
var objcStringHash = []wordFix{
	{0x18040E558, []uint32{0x9ACA3108, 0xCA0A0108}, 0x9ACA5D08}, // pacga x8, x8, x10: crc32cx w8, w8, x10
	{0x18040E57C, []uint32{0x9AC93108, 0xCA090108}, 0x1AC95908}, // pacga x8, x8, x9: crc32cw w8, w8, w9
	{0x18040E590, []uint32{0x9AC93108, 0xCA090108}, 0x1AC95508}, // pacga x8, x8, x9: crc32ch w8, w8, w9
	{0x18040E5A0, []uint32{0x9AC93108, 0xCA090108}, 0x1AC95108}, // pacga x8, x8, x9: crc32cb w8, w8, w9
	{0x18040E5A4, []uint32{0xD360FD00}, 0x2A0803E0},             // lsr x0, x8, #32: mov w0, w8
}

// applyWordFixes makes fixes in b, a cache file with mappings maps, where its words are all
// there and each is one of its from (or already its to); else it changes nothing. It returns
// how many words it changed.
func applyWordFixes(b []byte, maps []mapping, fixes []wordFix) int {
	offs := make([]uint64, len(fixes))
	for i, f := range fixes {
		found := false
		for _, m := range maps {
			if f.addr >= m.addr && f.addr+4 <= m.addr+m.size && m.foff+f.addr-m.addr+4 <= uint64(len(b)) {
				offs[i], found = m.foff+f.addr-m.addr, true
				break
			}
		}
		if !found {
			return 0
		}
		w := le.Uint32(b[offs[i]:])
		if w != f.to && !slices.Contains(f.from, w) {
			return 0
		}
	}
	n := 0
	for i, f := range fixes {
		if le.Uint32(b[offs[i]:]) != f.to {
			le.PutUint32(b[offs[i]:], f.to)
			n++
		}
	}
	return n
}

var le = binary.LittleEndian

type mapping struct {
	addr, size, foff, sfoff, sfsize uint64
	initp                           uint32
}

// mappingTable is a cache's mapping table: count entries of entrySize bytes at off.
// The header's fields are the file's, so the table must be in the file to be read.
func mappingTable(b []byte, offPos, countPos, entrySize int) (uint32, uint32, error) {
	if len(b) < countPos+4 {
		return 0, 0, fmt.Errorf("cache header is too short")
	}
	off, count := le.Uint32(b[offPos:]), le.Uint32(b[countPos:])
	if uint64(off)+uint64(count)*uint64(entrySize) > uint64(len(b)) {
		return 0, 0, fmt.Errorf("mapping table out of range: %d entries at %#x in %d bytes", count, off, len(b))
	}
	return off, count, nil
}

// inFile says whether a mapping's contents and slide info are in the cache file b.
func (m mapping) inFile(b []byte) bool {
	return m.foff <= uint64(len(b)) && m.size <= uint64(len(b))-m.foff &&
		(m.sfsize == 0 || (m.sfoff <= uint64(len(b)) && m.sfsize <= uint64(len(b))-m.sfoff))
}

func slideMappings(b []byte) ([]mapping, error) {
	off, count, err := mappingTable(b, 0x138, 0x13c, 56)
	if err != nil || off == 0 {
		return nil, err
	}
	var out []mapping
	for i := uint32(0); i < count; i++ {
		p := b[off+i*56:]
		m := mapping{addr: le.Uint64(p), size: le.Uint64(p[8:]), foff: le.Uint64(p[16:]),
			sfoff: le.Uint64(p[24:]), sfsize: le.Uint64(p[32:]), initp: le.Uint32(p[52:])}
		if !m.inFile(b) {
			return nil, fmt.Errorf("cache mapping %d (at %#x) is out of range", i, m.addr)
		}
		out = append(out, m)
	}
	return out, nil
}

func plainMappings(b []byte) ([]mapping, error) {
	off, count, err := mappingTable(b, 0x10, 0x14, 32)
	if err != nil {
		return nil, err
	}
	var out []mapping
	for i := uint32(0); i < count; i++ {
		p := b[off+i*32:]
		m := mapping{addr: le.Uint64(p), size: le.Uint64(p[8:]), foff: le.Uint64(p[16:]), initp: le.Uint32(p[28:])}
		if !m.inFile(b) {
			return nil, fmt.Errorf("cache mapping %d (at %#x) is out of range", i, m.addr)
		}
		out = append(out, m)
	}
	return out, nil
}

func applySlideV5(b []byte, m mapping) (int, error) {
	if m.sfoff > uint64(len(b)) {
		return 0, fmt.Errorf("slide info out of range (mapping at %#x)", m.addr)
	}
	s := b[m.sfoff:]
	if len(s) < 24 {
		return 0, fmt.Errorf("short slide info (mapping at %#x)", m.addr)
	}
	version, pageSize, count := le.Uint32(s), le.Uint32(s[4:]), le.Uint32(s[8:])
	if version != 5 {
		return 0, fmt.Errorf("slide info v%d not handled (mapping at %#x)", version, m.addr)
	}
	if uint64(count)*2+24 > uint64(len(s)) {
		return 0, fmt.Errorf("slide info page table out of range (mapping at %#x)", m.addr)
	}
	valueAdd := le.Uint64(s[16:])
	fixed := 0
	for page := uint32(0); page < count; page++ {
		start := le.Uint16(s[24+page*2:])
		if start == pageAttrNoRebase {
			continue
		}
		loc := m.foff + uint64(page)*uint64(pageSize) + uint64(start)
		for {
			if loc > uint64(len(b)) || uint64(len(b))-loc < 8 {
				return fixed, fmt.Errorf("rebase chain out of range (mapping at %#x)", m.addr)
			}
			raw := le.Uint64(b[loc:])
			offset := raw & (1<<34 - 1)
			next := (raw >> 52) & 0x7FF
			var value uint64
			if raw>>63 != 0 {
				value = valueAdd + offset
			} else {
				value = (valueAdd + offset) | ((raw>>34)&0xFF)<<56
			}
			le.PutUint64(b[loc:], value)
			fixed++
			if next == 0 {
				break
			}
			loc += next * 8
		}
	}
	return fixed, nil
}

func rewriteTpidrro(b []byte, m mapping) int {
	n := 0
	for off := m.foff; off+4 <= m.foff+m.size; off += 4 {
		if w := le.Uint32(b[off:]); w&mrsTpidrroMask == mrsTpidrro {
			le.PutUint32(b[off:], movFromX18|(w&0x1F))
			n++
		}
	}
	return n
}

// With the address keys off (ikernel turns them off on a host that has them) an
// authenticated branch is the plain branch, a PAC/AUT leaves its register alone and LDRAA
// is a load from the unsigned address. A host without PAuth traps on each of them (ikernel
// then does it in software: kernel/isa_compat.cpp), and the cache has some 34 million of
// them, one in most functions' return: so they become their plain forms here, on every
// host. XPACD becomes a NOP too: the data pointers it strips were never signed (a canonical
// user address has nothing where the signature would be), and dyld4 strips one in each
// step of its loader lists (AuthenticatedValue). PACGA (a keyed hash: there is no plain
// form), LDRAA whose offset no LDR takes and FJCVTZS are left; so is code outside the
// cache (dyld itself, the programs).
// Two more are rewritten only for a host without PAuth (Options.NoPauth), where each is a
// trap and ikernel does in software exactly what the plain form does; a host with PAuth
// runs them as they are. XPACI becomes a NOP: the compiler strips a code pointer to check
// it before a tail call. And the stubs between the images lose their BRAA (rewriteStubs).
// LDAPR (RCpc, Armv8.3) becomes LDAR, whose ordering is stronger, only for a host without
// RCpc (Options.Ldar): on one that has it LDAR would be the slower. The cache has some
// 166,000 of them.
// Only instruction sections are looked at: the cache's executable mappings also hold
// strings and constants, which a pattern of 19 fixed bits would match now and then.
const (
	machMagic64    = 0xFEEDFACF
	cpuTypeArm64   = 0x0100000C
	lcSegment64    = 0x19
	lcIDDylib      = 0xD
	sectInstrPure  = 0x80000000
	sectInstrSome  = 0x00000400
	insnNop        = 0xD503201F
	insnRet        = 0xD65F03C0
	insnRetaa      = 0xD65F0BFF
	insnRetab      = 0xD65F0FFF
	insnBr         = 0xD61F0000 // BLR: | 1<<21
	authBranchMask = 0xFFDFF800
	authBranchReg  = 0xD71F0800 // BRAA/BRAB/BLRAA/BLRAB Xn, Xm
	authBranchZero = 0xD61F0800 // BRAAZ/BRABZ/BLRAAZ/BLRABZ Xn (Rm = 31)
	pacAutMask     = 0xFFFFE000
	pacAut         = 0xDAC10000 // PACIA..AUTDB Xd, Xn
	pacAutZero     = 0xDAC12000 // PACIZA..AUTDZB Xd (Rn = 31)
	xpacdMask      = 0xFFFFFFE0
	xpacd          = 0xDAC147E0 // XPACD Xd
	xpaci          = 0xDAC143E0 // XPACI Xd
	stubLoad       = 0xF9400230 // LDR X16, [X17]
	stubBranch     = 0xD71F0A11 // BRAA X16, X17
	ldraaMask      = 0xFF200400
	ldraa          = 0xF8200400 // LDRAA/LDRAB Xt, [Xn, #imm]{!}
	ldrUnsignedOff = 0xF9400000 // LDR Xt, [Xn, #imm12*8]
	ldurUnscaled   = 0xF8400000 // LDUR Xt, [Xn, #imm9]
	ldrPreIndex    = 0xF8400C00 // LDR Xt, [Xn, #imm9]!
	ldaprMask      = 0x3FFFFC00
	ldapr          = 0x38BFC000 // LDAPR{B,H} Wt/Xt, [Xn] (size in bits 31:30)
	ldar           = 0x08DFFC00 // LDAR{B,H} Wt/Xt, [Xn]
	pacgaMask      = 0xFFE0FC00
	pacga          = 0x9AC03000 // PACGA Xd, Xn, Xm|SP
	eorReg         = 0xCA000000 // EOR Xd, Xn, Xm
)

// plainPacga is PACGA's EOR, or 0 where w is no PACGA or its modifier is SP (which EOR does
// not take). ikernel's software PACGA, which a host without it traps to, is the same
// exclusive or (kernel/isa_compat.cpp): code that signs and code that checks agree whichever
// of the two each runs.
func plainPacga(w uint32) uint32 {
	if w&pacgaMask != pacga || (w>>16)&0x1F == 0x1F {
		return 0
	}
	return eorReg | w&0x001F03FF
}

// plainLdapr is LDAPR's LDAR, or 0 where w is no LDAPR.
func plainLdapr(w uint32) uint32 {
	if w&ldaprMask != ldapr {
		return 0
	}
	return ldar | w&0xC00003FF
}

// plainPauth is w's plain form, or 0 where w is none of the rewritten ones.
func plainPauth(w uint32) uint32 {
	switch {
	case w == insnRetaa || w == insnRetab:
		return insnRet
	case w&authBranchMask == authBranchReg,
		w&authBranchMask == authBranchZero && w&0x1F == 0x1F:
		return insnBr | w&(1<<21) | w&(0x1F<<5)
	case w&pacAutMask == pacAut,
		w&pacAutMask == pacAutZero && (w>>5)&0x1F == 0x1F,
		w&xpacdMask == xpacd:
		return insnNop
	case w&ldraaMask == ldraa:
		rn, rt := (w>>5)&0x1F, w&0x1F
		off := (int32((w>>12)&0x1FF) - int32((w>>13)&0x200)) * 8 // S:imm9, signed, in bytes
		switch {
		case w&(1<<11) != 0: // pre-index, written back
			if rn == rt || off < -256 || off > 255 {
				return 0
			}
			return ldrPreIndex | uint32(off)&0x1FF<<12 | rn<<5 | rt
		case off >= 0:
			return ldrUnsignedOff | uint32(off/8)<<10 | rn<<5 | rt
		case off >= -256:
			return ldurUnscaled | uint32(off)&0x1FF<<12 | rn<<5 | rt
		}
	}
	return 0
}

// Images whose code checks itself, left as they are by rewriteCode: corecrypto's FIPS
// self-test hashes its own __text and fails on any change to it (launchd runs it at boot,
// /usr/libexec/cc_fips_test, and stops the boot when it fails). Where the cache is known
// (keptCode), it is rewritten all the same and its words kept for the self-test.
var codeKeep = map[string]bool{"/usr/lib/system/libcorecrypto.dylib": true}

// A code-keeping image whose code is rewritten nonetheless: its words as the firmware has
// them are kept beside the cache (keptCodeFile), and its self-test's first instruction
// becomes a BRK (keptCodeBrk). A process that starts the self-test (only cc_fips_test calls
// fipspost_post) traps there, and ikernel puts every kept word back in that process before it
// goes on: the test hashes the firmware's code, every other process runs the rewritten one.
type keptImage struct {
	image     string
	entry     uint64 // the self-test's first instruction (fipspost_post)
	entryWord uint32 // as the firmware has it
}

var keptCode = []keptImage{
	{"/usr/lib/system/libcorecrypto.dylib", 0x1D38C97AC, 0xD503237F}, // 24B156: pacibsp
}

const (
	keptCodeBrk = 0xD420FA40 // brk #0x7d2 (kernel/loader.cpp)
	// Beside the cache: "uuid <the main file's>", then "<address> <word>" a line, hexadecimal,
	// by address. Made on the device from its firmware; never in this repository.
	keptCodeFile = "idroid-kept-code"
)

// rewriteStubs rewrites the stubs of an executable mapping that holds no image. A call
// from one image to another goes through a stub, which loads the target from the caller's
// __auth_got and ends in BRAA X16, X17; the cache moves the stubs out of the images into
// mappings of their own, with no Mach-O header and so no section to tell code from data.
// Only the stub's last two instructions together are matched (64 fixed bits).
func rewriteStubs(b []byte, m mapping) int {
	n := 0
	for off, end := m.foff, m.foff+m.size; off+8 <= end; off += 4 {
		if le.Uint32(b[off:]) == stubLoad && le.Uint32(b[off+4:]) == stubBranch {
			le.PutUint32(b[off+4:], plainPauth(stubBranch))
			n++
		}
	}
	return n
}

// imageCode calls fn with each instruction section of the images whose Mach-O header lies in
// the executable mapping m (an image's __TEXT, header first, is in one mapping): the image's
// install name and the section's file offset, address and size. It returns how many images
// it found.
func imageCode(b []byte, m mapping, fn func(image string, off, addr, size uint64)) int {
	images := 0
	end := m.foff + m.size
	for h := m.foff; h+32 <= end; h += 0x1000 {
		if le.Uint32(b[h:]) != machMagic64 || le.Uint32(b[h+4:]) != cpuTypeArm64 {
			continue
		}
		images++
		ncmds, cmdsEnd := le.Uint32(b[h+16:]), h+32+uint64(le.Uint32(b[h+20:]))
		if cmdsEnd > end {
			continue
		}
		// The load commands: (offset, cmd, size) of each that fits.
		var cmds [][3]uint64
		for i, lc := uint32(0), h+32; i < ncmds && lc+8 <= cmdsEnd; i++ {
			cmd, size := le.Uint32(b[lc:]), uint64(le.Uint32(b[lc+4:]))
			if size < 8 || lc+size > cmdsEnd {
				break
			}
			cmds = append(cmds, [3]uint64{lc, uint64(cmd), size})
			lc += size
		}
		image := installName(b, cmds)
		for _, c := range cmds {
			lc, size := c[0], c[2]
			if c[1] != lcSegment64 || size < 72 {
				continue
			}
			nsects := uint64(le.Uint32(b[lc+64:]))
			for s := lc + 72; s+80 <= lc+size && nsects > 0; s, nsects = s+80, nsects-1 {
				addr, ssize, flags := le.Uint64(b[s+32:]), le.Uint64(b[s+40:]), le.Uint32(b[s+64:])
				if flags&(sectInstrPure|sectInstrSome) == 0 || addr < m.addr || addr+ssize > m.addr+m.size {
					continue
				}
				fn(image, m.foff+addr-m.addr, addr, ssize)
			}
		}
	}
	return images
}

// plainForm is w's rewritten form for a host as o describes, or 0 where it stays.
func plainForm(w uint32, o Options) uint32 {
	p := plainPauth(w)
	if p == 0 && o.NoPauth && w&xpacdMask == xpaci {
		p = insnNop
	}
	if p == 0 && o.Ldar {
		p = plainLdapr(w)
	}
	if p == 0 && o.Pacga {
		p = plainPacga(w)
	}
	return p
}

// rewriteCode rewrites the instruction sections of the images whose Mach-O header lies in
// the executable mapping m but those of codeKeep, and for a host without PAuth the stubs of
// a mapping without any.
func rewriteCode(b []byte, m mapping, o Options) int {
	n := 0
	images := imageCode(b, m, func(image string, from, _, size uint64) {
		if codeKeep[image] {
			return
		}
		for off := from; off+4 <= from+size; off += 4 {
			if p := plainForm(le.Uint32(b[off:]), o); p != 0 {
				le.PutUint32(b[off:], p)
				n++
			}
		}
	})
	if images == 0 && o.NoPauth {
		n += rewriteStubs(b, m)
	}
	return n
}

// rewriteKeptCode rewrites the code of keptCode's images in b, one file of the cache in dir
// whose mappings are maps, after it has kept their words in dir's keptCodeFile: the file is
// written whole and read back before any word changes, so that a run stopped half way leaves
// every word it changed kept (a word kept before stays: it is the firmware's). An image whose
// self-test does not begin as keptCode says is another firmware's, and is left. It returns
// how many words it changed.
func rewriteKeptCode(b []byte, maps []mapping, o Options, dir string) (int, error) {
	type change struct {
		off  uint64
		word uint32
	}
	n := 0
	for _, k := range keptCode {
		var todo []change
		kept := map[uint64]uint32{}
		entryOff, found := uint64(0), false
		for _, m := range maps {
			if m.initp&4 == 0 {
				continue
			}
			imageCode(b, m, func(image string, from, addr, size uint64) {
				if image != k.image {
					return
				}
				if k.entry >= addr && k.entry+4 <= addr+size {
					entryOff, found = from+k.entry-addr, true
				}
				for i := uint64(0); i+4 <= size; i += 4 {
					w := le.Uint32(b[from+i:])
					if p := plainForm(w, o); p != 0 {
						kept[addr+i] = w
						todo = append(todo, change{from + i, p})
					}
				}
			})
		}
		if !found {
			continue
		}
		switch le.Uint32(b[entryOff:]) {
		case k.entryWord:
			// First of all, right after the file: a run stopped after any word has the self-test
			// trap and its words put back (the app stops a job that runs long).
			kept[k.entry] = k.entryWord
			todo = append([]change{{entryOff, keptCodeBrk}}, todo...)
		case keptCodeBrk:
		default:
			continue // another firmware's
		}
		if len(todo) == 0 {
			continue
		}
		if err := keepWords(dir, kept); err != nil {
			return n, err
		}
		for _, c := range todo {
			le.PutUint32(b[c.off:], c.word)
			n++
		}
	}
	return n, nil
}

// keepWords adds words to dir's keptCodeFile, which it writes again whole and reads back. A
// word the file has already stays.
func keepWords(dir string, words map[uint64]uint32) error {
	head := make([]byte, 0x68)
	f, err := os.Open(filepath.Join(dir, "dyld_shared_cache_arm64e"))
	if err != nil {
		return err
	}
	_, err = f.ReadAt(head, 0)
	f.Close()
	if err != nil {
		return err
	}
	uuid := fmt.Sprintf("uuid %x\n", head[0x58:0x68])
	all := map[uint64]uint32{}
	path := filepath.Join(dir, keptCodeFile)
	if old, err := os.ReadFile(path); err == nil && strings.HasPrefix(string(old), uuid) {
		for _, line := range strings.Split(string(old[len(uuid):]), "\n") {
			var a uint64
			var w uint32
			if _, err := fmt.Sscanf(line, "%x %x", &a, &w); err == nil {
				all[a] = w
			}
		}
	}
	for a, w := range words {
		if _, ok := all[a]; !ok {
			all[a] = w
		}
	}
	addrs := make([]uint64, 0, len(all))
	for a := range all {
		addrs = append(addrs, a)
	}
	slices.Sort(addrs)
	var text strings.Builder
	text.WriteString(uuid)
	for _, a := range addrs {
		fmt.Fprintf(&text, "%x %08x\n", a, all[a])
	}
	if err := writeFileAtomic(path, []byte(text.String())); err != nil {
		return err
	}
	if back, err := os.ReadFile(path); err != nil || string(back) != text.String() {
		return fmt.Errorf("%s: not as written", path)
	}
	return nil
}

// installName is the image's LC_ID_DYLIB name, or "".
func installName(b []byte, cmds [][3]uint64) string {
	for _, c := range cmds {
		lc, size := c[0], c[2]
		if c[1] != lcIDDylib || size < 24 {
			continue
		}
		at := uint64(le.Uint32(b[lc+8:]))
		if at >= size {
			return ""
		}
		name := b[lc+at : lc+size]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		return string(name)
	}
	return ""
}

// The same two patches for the QuartzCore of watchOS 27.2 (24S118, Watch7,1). The words this
// list replaces are kept beside the cache (restoreFile), and ikernel puts them back at load
// where the GPU's host runs (kernel/loader.cpp).
var watchCodePatches = []codePatch{
	// The window server's two (windowServerPatches below counts them).
	{0x183ACA964, []uint32{0xD503237F}, []uint32{branch(0x183ACA964, 0x183DB7730)}},
	{0x183E08B14, nil, []uint32{0xD2800000, 0xD65F03C0}},
	// NanoTimeKit: without a Metal device every face is unavailable (NTKFaceStyleIsAvailable
	// asks NTKGPUIsEnabled first), and the face gallery's loading is not written for that: a
	// bundle's default face is nil, an array is made of its options, and ClockFace ends on
	// the exception, again at each start, a few seconds apart, so the face flickers. The block
	// that loads one bundle's gallery faces (-[NTKFacesBundleArrayGalleryCollection
	// loadFaces]'s) returns at once: the gallery is empty where no face could be added
	// anyway.
	{0x1C3C03CFC, []uint32{0xD503237F}, []uint32{0xD65F03C0}},
}

// macOS 27.2.1 (26B131, MacBookAir10,1): libsystem_malloc's xzone pointer-range reservation
// probes a fixed 40-bit address (0x7180000000 + 24 GiB), where 39-bit Android hosts map
// Bionic/linker64/stack, so fixed mach_vm_map returns KERN_NO_SPACE (3). Clearing the
// strict-abort flag lets libmalloc take its built-in fallback cleanly. Unlike
// watchCodePatches, this patch is required with and without a GPU and is never restored.
var macCodePatches = []codePatch{
	{0x181E8C00C, []uint32{0x39556108}, []uint32{0x52800008}},
}

// The patches of the caches that have their own, by the UUID in the main file's header;
// every other cache gets codePatches, which fail on a cache they were not made for.
var patchesByCache = map[string][]codePatch{
	"5d2c3c24243038ad87c8de1e45cab89c": watchCodePatches,
	"c208f2eb29b03d9eba5645fd90e37b16": macCodePatches,
}

// Caches whose own patches are CPU-only GPU disables that ikernel restores when a GPU is
// present (via idroid-restore / idroid-restore-apps).
var restoreForGPUByCache = map[string]bool{
	"5d2c3c24243038ad87c8de1e45cab89c": true,
}

// selectCodePatches chooses the patches for the cache in dir, for the calls that follow.
func selectCodePatches(dir string) {
	activePatches = codePatches
	replaced.Lock()
	replaced.uuid, replaced.words = "", map[uint64]uint32{}
	replaced.Unlock()
	f, err := os.Open(filepath.Join(dir, "dyld_shared_cache_arm64e"))
	if err != nil {
		return
	}
	defer f.Close()
	uuid := make([]byte, 16)
	if _, err := f.ReadAt(uuid, 0x58); err != nil {
		return
	}
	id := fmt.Sprintf("%x", uuid)
	if p, ok := patchesByCache[id]; ok {
		activePatches = p
		if restoreForGPUByCache[id] {
			replaced.Lock()
			replaced.uuid = id
			replaced.words = map[uint64]uint32{}
			replaced.Unlock()
		}
	}
}

// What the patches of a cache with a list of its own replaced, by address: the words that
// were in this copy of the firmware, kept on the device beside the cache so that ikernel can
// put them back for a system with a GPU. They are never in this repository: the file is made
// from the user's firmware when it is prepared. A cache patched by an fwprep that kept no
// such file has none (a patch already made tells nothing of what was there), and is not
// restored: its system draws on the CPU as before, until its firmware is installed again.
//
//	uuid 5d2c3c24243038ad87c8de1e45cab89c     the cache's, from its header
//	183aca964 xxxxxxxx                        address and word, hexadecimal, one a line
const restoreFile = "idroid-restore"

var replaced struct {
	sync.Mutex
	uuid  string // "" where the cache has no list of its own: nothing is kept
	words map[uint64]uint32
}

// saveReplaced adds what this run's patches replaced to dir's restoreFile. A word the file
// already has for the cache stays: it is the firmware's.
func saveReplaced(dir string) error {
	replaced.Lock()
	defer replaced.Unlock()
	if replaced.uuid == "" || len(replaced.words) == 0 {
		return nil
	}
	path := filepath.Join(dir, restoreFile)
	words := map[uint64]uint32{}
	for a, w := range replaced.words {
		words[a] = w
	}
	if b, err := os.ReadFile(path); err == nil {
		lines := strings.Split(string(b), "\n")
		if len(lines) > 0 && lines[0] == "uuid "+replaced.uuid {
			for _, l := range lines[1:] {
				var a uint64
				var w uint32
				if n, _ := fmt.Sscanf(l, "%x %x", &a, &w); n == 2 {
					words[a] = w
				}
			}
		}
	}
	addrs := make([]uint64, 0, len(words))
	for a := range words {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	var out strings.Builder
	fmt.Fprintf(&out, "uuid %s\n", replaced.uuid)
	for _, a := range addrs {
		fmt.Fprintf(&out, "%x %08x\n", a, words[a])
	}
	return writeFileAtomic(path, []byte(out.String()))
}

// A GPU that draws for the apps but not for the window server (ikernel's `--gpu-not
// backboardd`: a host that took the device under metal2vulkan's small floor, whose
// translator refuses the two-plane blends the watch's window server composites with) gets
// back only the words that are not the window server's: those of restoreFile but the first
// windowServerPatches patches' of the cache's list, in a file of the same form beside it.
const appsRestoreFile = "idroid-restore-apps"

const windowServerPatches = 2

// saveAppsRestore writes dir's appsRestoreFile from its restoreFile, where there is one for
// a cache with a list of its own.
func saveAppsRestore(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, restoreFile))
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if !strings.HasPrefix(lines[0], "uuid ") {
		return nil
	}
	id := strings.TrimPrefix(lines[0], "uuid ")
	patches, ok := patchesByCache[id]
	if !ok || !restoreForGPUByCache[id] || len(patches) < windowServerPatches {
		return nil
	}
	server := map[uint64]bool{}
	for _, p := range patches[:windowServerPatches] {
		for i := range p.words {
			server[p.addr+uint64(i)*4] = true
		}
	}
	out := lines[0] + "\n"
	for _, l := range lines[1:] {
		var a uint64
		var w uint32
		if n, _ := fmt.Sscanf(l, "%x %x", &a, &w); n == 2 && !server[a] {
			out += l + "\n"
		}
	}
	path := filepath.Join(dir, appsRestoreFile)
	if old, err := os.ReadFile(path); err == nil && string(old) == out {
		return nil
	}
	return writeFileAtomic(path, []byte(out))
}

// saveRestoreFiles writes both files for the cache in dir, after its patches were made: a
// fresh preparation and a later run of the patches alone leave the same two.
func saveRestoreFiles(dir string) error {
	if err := saveReplaced(dir); err != nil {
		return err
	}
	return saveAppsRestore(dir)
}

var activePatches = codePatches

// applyCodePatches makes the code patches in b. The patches that are not made already
// are all checked before any is made: one that does not fit (a cache they were not made
// for) leaves the cache as it was, and the words of the ones before it as the firmware's
// for restoreFile - made half way, they would look made already on the next run, and
// their words could never be kept for ikernel to put back.
func applyCodePatches(b []byte) (int, error) {
	maps, err := plainMappings(b)
	if err != nil {
		return 0, err
	}
	type located struct {
		p   *codePatch
		off uint64
	}
	var todo []located
	done := 0
	for i := range activePatches {
		p := &activePatches[i]
		for _, m := range maps {
			if p.addr < m.addr || p.addr >= m.addr+m.size {
				continue
			}
			off := m.foff + p.addr - m.addr
			if uint64(len(b))-off < uint64(max(len(p.words), len(p.expect)))*4 {
				return 0, fmt.Errorf("patch at %#x is out of range", p.addr)
			}
			same := true
			for i, w := range p.words {
				same = same && le.Uint32(b[off+uint64(i)*4:]) == w
			}
			if !same {
				for i, w := range p.expect {
					if have := le.Uint32(b[off+uint64(i)*4:]); have != w {
						return 0, fmt.Errorf("patch at %#x: found %#x, not %#x", p.addr, have, w)
					}
				}
				todo = append(todo, located{p, off})
			}
			done++
			break
		}
	}
	replaced.Lock()
	for _, l := range todo {
		for i, w := range l.p.words {
			if replaced.uuid != "" {
				replaced.words[l.p.addr+uint64(i)*4] = le.Uint32(b[l.off+uint64(i)*4:])
			}
			le.PutUint32(b[l.off+uint64(i)*4:], w)
		}
	}
	replaced.Unlock()
	return done, nil
}

// Options are the host-dependent parts of the preparation.
type Options struct {
	Ldar    bool // LDAPR to LDAR: for a host without RCpc
	NoPauth bool // XPACI to NOP, the stubs' BRAA to BR: for a host without PAuth
	Pacga   bool // PACGA to EOR: for a host without generic PAuth
	// libobjc's string hash on CRC32C (objcStringHash): for a host without generic PAuth
	// that has CRC32
	ObjcHash bool
	// corecrypto rewritten too, its words kept for its self-test (keptCode): for a host
	// without PAuth, whose ikernel puts them back for the test
	KeptCode bool
}

// HostOptions are the options for the machine fwprep runs on (the phone, when the app
// installs the firmware). Elsewhere (a Mac preparing a cache for a device) they are the
// defaults, which suit a host with every feature.
func HostOptions() Options {
	// The phone's build is GOOS=android, which "linux" does not match: each looks for both.
	// A phone with PAuth has RCpc too (both ARMv8.3): there none of them changes anything.
	arm64 := (runtime.GOOS == "linux" || runtime.GOOS == "android") && runtime.GOARCH == "arm64"
	return Options{
		Ldar:     arm64 && !hostHWCap(hwcapLRCPC),
		NoPauth:  arm64 && !hostHWCap(hwcapPACA),
		Pacga:    arm64 && !hostHWCap(hwcapPACG),
		ObjcHash: arm64 && !hostHWCap(hwcapPACG) && hostHWCap(hwcapCRC32),
		KeptCode: arm64 && !hostHWCap(hwcapPACA),
	}
}

const (
	atHWCap    = 16
	hwcapCRC32 = 1 << 7
	hwcapLRCPC = 1 << 15
	hwcapPACA  = 1 << 30
	hwcapPACG  = 1 << 31
)

// hostHWCap reports whether AT_HWCAP has bit; true where the auxiliary vector cannot be read.
func hostHWCap(bit uint64) bool {
	aux, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return true
	}
	for i := 0; i+16 <= len(aux); i += 16 {
		if le.Uint64(aux[i:]) == atHWCap {
			return le.Uint64(aux[i+8:])&bit != 0
		}
	}
	return true
}

// prepareCache prepares the cache files in dir in place and deletes what the device has no
// use for (the symbols, the atlas).
func prepareCache(dir string, o Options, progress func(done, total int)) error {
	selectCodePatches(dir)
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	sort.Strings(all)
	var files []string
	for _, p := range all {
		switch filepath.Ext(p) {
		case ".atlas", ".symbols", ".map":
			if err := os.Remove(p); err != nil {
				return err
			}
		default:
			files = append(files, p)
		}
	}
	// The files are independent of each other: `workers` at once.
	var done atomic.Int64
	var failure error
	var mu sync.Mutex
	next := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range next {
				err := prepareCacheFile(p, o)
				mu.Lock()
				if err != nil && failure == nil {
					failure = fmt.Errorf("%s: %w", filepath.Base(p), err)
				}
				n := int(done.Add(1))
				if progress != nil {
					progress(n, len(files))
				}
				mu.Unlock()
			}
		}()
	}
	for _, p := range files {
		next <- p
	}
	close(next)
	wg.Wait()
	if failure != nil {
		return failure
	}
	return saveRestoreFiles(dir)
}

func prepareCacheFile(path string, o Options) error {
	return mapFile(path, func(b []byte) error {
		if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
			return nil
		}
		slide, err := slideMappings(b)
		if err != nil {
			return err
		}
		for _, m := range slide {
			if m.sfsize == 0 {
				continue
			}
			if _, err := applySlideV5(b, m); err != nil {
				return err
			}
		}
		plain, err := plainMappings(b)
		if err != nil {
			return err
		}
		for _, m := range plain {
			if m.initp&4 != 0 {
				rewriteTpidrro(b, m)
				rewriteCode(b, m, o)
			}
		}
		if o.ObjcHash {
			applyWordFixes(b, plain, objcStringHash)
		}
		if o.KeptCode {
			if _, err := rewriteKeptCode(b, plain, o, filepath.Dir(path)); err != nil {
				return err
			}
		}
		_, err = applyCodePatches(b)
		return err
	})
}

// mapFile gives fn the file, mapped shared and writable: what fn changes is the file's.
// Sealed read-only cache files (e.g. macOS after sealMacSystemFiles) are made temporarily
// owner-writable and restored to their original mode once unmapped.
func mapFile(path string, fn func(b []byte) error) error {
	var restoreMode os.FileMode
	restore := false
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil && os.IsPermission(err) {
		if st, serr := os.Stat(path); serr == nil && st.Mode().Perm()&0o200 == 0 {
			if os.Chmod(path, st.Mode().Perm()|0o200) == nil {
				restoreMode = st.Mode().Perm()
				restore = true
				f, err = os.OpenFile(path, os.O_RDWR, 0)
			}
		}
	}
	if restore {
		defer os.Chmod(path, restoreMode)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < 0x200 {
		return err
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return err
	}
	defer syscall.Munmap(b)
	return fn(b)
}

// patchCache makes the code patches alone, in a prepared cache: for a patch added since.
func patchCache(dir string) error {
	selectCodePatches(dir)
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		if err := mapFile(p, func(b []byte) error {
			if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
				return nil
			}
			_, err := applyCodePatches(b)
			return err
		}); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
	}
	return saveRestoreFiles(dir)
}

// A watch's root prepared by an older fwprep gets the code patches added since, before a
// boot (`fwprep job`): the cache's files are patched in place, as `cache -patch-only` does,
// once for each version of the list (a patch already made is left). The Data volume is not
// touched. The phone's roots are left as they are: their list has no patch that a root made
// by an older fwprep lacks and needs.
const watchCachePatchVersion = "2\n" // 1: the empty face gallery; 2: appsRestoreFile

func refreshWatchCachePatches(root string) error {
	if !isWatch(root) {
		return nil
	}
	dir := filepath.Join(root, "System/Library/Caches/com.apple.dyld")
	if _, err := os.Stat(filepath.Join(dir, "dyld_shared_cache_arm64e")); err != nil {
		return nil // no cache yet: an install prepares it with this list
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == watchCachePatchVersion {
		return nil
	}
	if err := patchCache(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(watchCachePatchVersion))
}

// A root whose cache an older fwprep prepared on this phone gets the rewrites added since
// (rewriteCode, which leaves what it rewrote before as it is), before a boot (`fwprep job`):
// once for each version, stamped once done. A run stopped half way leaves instructions of
// both forms, which do the same; the next one finishes. Nothing to do where the host has
// what they are for.
const cacheRewriteVersion = "3\n" // 1: PACGA, and LDAPR on a phone; 2: libobjc's string hash; 3: corecrypto

func refreshCacheRewrites(root string, o Options) error {
	// Where install put it: in the OS cryptex when the firmware has one, else on System.
	dir := filepath.Join(root, "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld")
	if _, err := os.Stat(filepath.Join(dir, "dyld_shared_cache_arm64e")); err != nil {
		dir = filepath.Join(root, "System/Library/Caches/com.apple.dyld")
	}
	if _, err := os.Stat(filepath.Join(dir, "dyld_shared_cache_arm64e")); err != nil {
		return nil // no cache yet: an install prepares it with these
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-rewrites.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == cacheRewriteVersion {
		return nil
	}
	if o.Ldar || o.Pacga || o.KeptCode {
		all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
		if err != nil {
			return err
		}
		for _, p := range all {
			if !cacheFileName.MatchString(filepath.Base(p)) {
				continue
			}
			if err := mapFile(p, func(b []byte) error {
				if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
					return nil
				}
				maps, err := plainMappings(b)
				if err != nil {
					return err
				}
				for _, m := range maps {
					if m.initp&4 != 0 {
						rewriteCode(b, m, o)
					}
				}
				if o.ObjcHash {
					applyWordFixes(b, maps, objcStringHash)
				}
				if o.KeptCode {
					if _, err := rewriteKeptCode(b, maps, o, dir); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return fmt.Errorf("%s: %w", filepath.Base(p), err)
			}
		}
	}
	return stampCacheRewrites(root)
}

// stampCacheRewrites marks root's cache as having this version's rewrites (install, which
// prepares it with them, and refreshCacheRewrites once done).
func stampCacheRewrites(root string) error {
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-rewrites.version")
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(cacheRewriteVersion))
}

const macCachePatchVersion = "mac-2\n" // mac-1: libmalloc fallback; mac-2: .resolve/33, umask perms, 8-bit FB, LaunchAgents prune

func refreshMacCachePatches(root string) error {
	if !isMac(root) {
		return nil
	}
	var dir string
	for _, rel := range []string{
		"System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
		"System/Library/dyld",
	} {
		cand := filepath.Join(root, rel)
		if _, err := os.Stat(filepath.Join(cand, "dyld_shared_cache_arm64e")); err == nil {
			dir = cand
			break
		}
	}
	if dir == "" {
		return nil
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == macCachePatchVersion {
		return nil
	}
	if err := patchCache(dir); err != nil {
		return err
	}
	if err := repairMacOSData(root); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(macCachePatchVersion))
}

// cloneCache puts the firmware's cache files from src into dir, as clones where the file
// system has them (APFS: only the blocks the preparation changes take space), for
// prepareCache to prepare: the main file and its subcaches, not the symbols, the atlas or
// what other tools leave beside them (ipsw's .a2s).
var cacheFileName = regexp.MustCompile(`^dyld_shared_cache_arm64e(\.[0-9]+(\.dyld[a-z]+)?)?$`)

func cloneCache(src, dir string) error {
	all, err := filepath.Glob(filepath.Join(src, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return fmt.Errorf("no dyld_shared_cache_arm64e* in %s", src)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		to := filepath.Join(dir, filepath.Base(p))
		os.Remove(to)
		if runtime.GOOS == "darwin" && exec.Command("cp", "-c", p, to).Run() == nil {
			continue
		}
		if err := copyFile(p, to); err != nil {
			return err
		}
	}
	return nil
}

func cacheCmd(args []string) error {
	fl := flag.NewFlagSet("cache", flag.ExitOnError)
	from := fl.String("from", "", "the firmware's cache directory, copied into DIR first (DIR is otherwise prepared in place)")
	patchOnly := fl.Bool("patch-only", false, "only the code patches, in a prepared DIR")
	o := HostOptions()
	fl.BoolVar(&o.Ldar, "ldar", o.Ldar, "rewrite LDAPR to LDAR, for a device without RCpc (the default on such a device)")
	fl.BoolVar(&o.NoPauth, "nopauth", o.NoPauth, "rewrite XPACI and the stubs' BRAA, for a device without PAuth (the default on such a device)")
	fl.BoolVar(&o.KeptCode, "keptcode", o.KeptCode, "rewrite corecrypto too, keeping its words for its self-test, for a device without PAuth (the default on such a device)")
	fl.BoolVar(&o.ObjcHash, "objchash", o.ObjcHash, "libobjc's string hash on CRC32C, for a device without generic PAuth that has CRC32 (the default on such a device)")
	fl.BoolVar(&o.Pacga, "pacga", o.Pacga, "rewrite PACGA to EOR, for a device without generic PAuth (the default on such a device)")
	fl.Parse(args)
	if fl.NArg() != 1 || (*from != "" && *patchOnly) {
		usage()
	}
	dir := fl.Arg(0)
	if *patchOnly {
		return patchCache(dir)
	}
	if *from != "" {
		if err := cloneCache(*from, dir); err != nil {
			return err
		}
	}
	return prepareCache(dir, o, func(done, total int) { fmt.Printf("progress %d %d\n", done, total) })
}
