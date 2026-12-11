// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The programs, daemons and dylibs of the firmware outside the shared cache get, on a host
// that lacks what the cache's code is rewritten for, the same rewrites in their files, once:
// ikernel would otherwise rewrite them as it maps them (isa_compat::rewrite), in every
// process, and every page it changes becomes memory of that process's own (locationd's 29
// MiB of code, searchpartyd's 27 MiB, ...). Rewritten here they stay the file's pages, which
// the processes share and the system can drop. The files keep their modification times
// (dyld knows a file by its inode and mtime), and the code in the apps' bundles (.app,
// .appex) stays as it is: the installer and PlugInKit read their signatures.
const binaryRewriteVersion = "1\n"

const lcEncryptionInfo64 = 0x2C

// rewriteMachO rewrites the instruction sections of the thin arm64 Mach-O at b[base:base+size]
// (a file, or a slice of a fat one) as rewriteCode does the cache's: plainForm's forms, and
// thread-pointer reads as rewriteTpidrro. Not an encrypted image's code, nor a codeKeep one's.
// It returns the offsets in b of the words it changed.
func rewriteMachO(b []byte, base, size uint64, o Options) []uint64 {
	end := base + size
	if end > uint64(len(b)) || size < 32 || le.Uint32(b[base:]) != machMagic64 ||
		le.Uint32(b[base+4:]) != cpuTypeArm64 {
		return nil
	}
	ncmds, cmdsEnd := le.Uint32(b[base+16:]), base+32+uint64(le.Uint32(b[base+20:]))
	if cmdsEnd > end {
		return nil
	}
	var cmds [][3]uint64
	for lc, k := base+32, uint32(0); k < ncmds && lc+8 <= cmdsEnd; k++ {
		cmd, csz := le.Uint32(b[lc:]), uint64(le.Uint32(b[lc+4:]))
		if csz < 8 || lc+csz > cmdsEnd {
			return nil
		}
		if cmd == lcEncryptionInfo64 && csz >= 20 && le.Uint32(b[lc+16:]) != 0 {
			return nil
		}
		cmds = append(cmds, [3]uint64{lc, uint64(cmd), csz})
		lc += csz
	}
	if codeKeep[installName(b, cmds)] {
		return nil
	}
	var changed []uint64
	for _, c := range cmds {
		lc, csz := c[0], c[2]
		if c[1] != lcSegment64 || csz < 72 {
			continue
		}
		for s, n := lc+72, le.Uint32(b[lc+64:]); n > 0 && s+80 <= lc+csz; s, n = s+80, n-1 {
			ssize, off := le.Uint64(b[s+40:]), uint64(le.Uint32(b[s+48:]))
			if le.Uint32(b[s+64:])&(sectInstrPure|sectInstrSome) == 0 || off == 0 || off&3 != 0 ||
				off > size || ssize > size-off {
				continue
			}
			for at := base + off; at+4 <= base+off+ssize; at += 4 {
				w := le.Uint32(b[at:])
				p := plainForm(w, o)
				if p == 0 && w&mrsTpidrroMask == mrsTpidrro {
					p = movFromX18 | w&0x1F
				}
				if p != 0 {
					le.PutUint32(b[at:], p)
					changed = append(changed, at)
				}
			}
		}
	}
	return changed
}

// rewriteBinary does rewriteMachO to a thin file b or to each arm64 slice of a fat one.
func rewriteBinary(b []byte, o Options) []uint64 {
	if len(b) < 8 {
		return nil
	}
	be := binary.BigEndian
	switch magic := be.Uint32(b); magic {
	case 0xCAFEBABE, 0xCAFEBABF: // fat, fat with 64-bit offsets
		n, entry := uint64(be.Uint32(b[4:])), uint64(20)
		if magic == 0xCAFEBABF {
			entry = 32
		}
		var changed []uint64
		for i := uint64(0); i < n && 8+(i+1)*entry <= uint64(len(b)); i++ {
			a := b[8+i*entry:]
			if be.Uint32(a) != cpuTypeArm64 {
				continue
			}
			off, size := uint64(be.Uint32(a[8:])), uint64(be.Uint32(a[12:]))
			if magic == 0xCAFEBABF {
				off, size = be.Uint64(a[8:]), be.Uint64(a[16:])
			}
			if off <= uint64(len(b)) && size <= uint64(len(b))-off {
				changed = append(changed, rewriteMachO(b, off, size, o)...)
			}
		}
		return changed
	}
	return rewriteMachO(b, 0, uint64(len(b)), o)
}

// rewriteBinaryFile rewrites the file at path if it is a Mach-O with words to rewrite: only
// the pages that change are written, in place, and the file keeps its mode and times.
func rewriteBinaryFile(path string, info fs.FileInfo, o Options) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	var head [4]byte
	_, err = io.ReadFull(f, head[:])
	f.Close()
	if err != nil {
		return 0, nil // shorter than a header
	}
	switch binary.BigEndian.Uint32(head[:]) {
	case 0xCFFAEDFE, 0xCAFEBABE, 0xCAFEBABF: // a Mach-O (little-endian 0xFEEDFACF), fat
	default:
		return 0, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	changed := rewriteBinary(b, o)
	if len(changed) == 0 {
		return 0, nil
	}
	mode := info.Mode().Perm()
	if mode&0o200 == 0 {
		if err := os.Chmod(path, mode|0o200); err != nil {
			return 0, err
		}
		defer os.Chmod(path, mode)
	}
	w, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return 0, err
	}
	const page = 4096
	last := int64(-1)
	for _, at := range changed {
		pg := int64(at) &^ (page - 1)
		if pg == last {
			continue
		}
		last = pg
		to := pg + page
		if to > int64(len(b)) {
			to = int64(len(b))
		}
		if _, err := w.WriteAt(b[pg:to], pg); err != nil {
			w.Close()
			return 0, err
		}
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	return len(changed), os.Chtimes(path, info.ModTime(), info.ModTime())
}

// refreshBinaryRewrites rewrites the firmware's binaries outside the cache (not the Data
// volume's, nor the apps' bundles), once for each version, stamped once done. It stops at
// deadline (the app waits for the job before a boot, and not for long) and goes on from there
// the next time: it counts the files it has done, in the walk's order, which is the firmware's
// and the same each time. A run stopped half way leaves words of both forms, which do the
// same. A file that cannot be rewritten stays as it is (ikernel rewrites it as it maps it).
func refreshBinaryRewrites(root string, o Options, deadline time.Time) error {
	if !o.NoPauth && !o.Pacga && !o.Ldar {
		return nil // nothing traps on this host
	}
	dir := filepath.Join(root, "System/Library/Caches/idroid")
	stamp, progress := filepath.Join(dir, "binary-rewrites.version"), filepath.Join(dir, "binary-rewrites.progress")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == binaryRewriteVersion {
		return nil
	}
	done := 0
	if b, err := os.ReadFile(progress); err == nil {
		if v, n, ok := strings.Cut(string(b), "\n"); ok && v+"\n" == binaryRewriteVersion {
			done, _ = strconv.Atoi(strings.TrimSpace(n))
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	errStop := errors.New("stopped")
	seen, files, words, failed := 0, 0, 0, 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable: left
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// The Data volume, the caches' directories (the cache has its own rewrites), the apps.
			if rel == "private/var" || rel == ".ikernel-shm" || d.Name() == "com.apple.dyld" ||
				strings.HasSuffix(rel, ".app") || strings.HasSuffix(rel, ".appex") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Mode().Perm()&0o111 == 0 || info.Size() < 0x1000 {
			return nil // Mach-O programs and libraries are executable files
		}
		if seen++; seen <= done {
			return nil
		}
		if time.Now().After(deadline) {
			return errStop
		}
		n, err := rewriteBinaryFile(p, info, o)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fwprep: %s: %v\n", rel, err)
			failed++
		} else if n > 0 {
			files++
			words += n
		}
		return nil
	})
	fmt.Fprintf(os.Stderr, "fwprep: rewrote %d words in %d binaries (%d left as they are)\n", words, files, failed)
	if errors.Is(err, errStop) {
		return writeFileAtomic(progress, []byte(binaryRewriteVersion+strconv.Itoa(seen-1)+"\n"))
	}
	if err != nil {
		return err
	}
	os.Remove(progress)
	return writeFileAtomic(stamp, []byte(binaryRewriteVersion))
}
