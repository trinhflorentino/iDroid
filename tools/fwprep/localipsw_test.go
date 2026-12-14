// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"io"
	"testing"
)

func TestLocalIPSW(t *testing.T) {
	for _, device := range []string{phoneDevice, "Watch7,1", "iPad14,1", macDevice} {
		t.Run(device, func(t *testing.T) { testLocalIPSW(t, firmwares[device].members()) })
	}
}

func testLocalIPSW(t *testing.T, localMembers []ipswMember) {
	for i := range localMembers {
		localMembers[i].size = 3
	}
	build := func(compressed bool, duplicate bool) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for i, m := range localMembers {
			method := uint16(zip.Store)
			if i == 0 || compressed {
				method = zip.Deflate
			}
			f, e := w.CreateHeader(&zip.FileHeader{Name: m.name, Method: method})
			if e != nil {
				t.Fatal(e)
			}
			f.Write([]byte("abc"))
		}
		if duplicate {
			f, _ := w.Create(localMembers[0].name)
			f.Write([]byte("abc"))
		}
		if e := w.Close(); e != nil {
			t.Fatal(e)
		}
		return b.Bytes()
	}
	raw := build(false, false)
	a, e := parseLocalIPSW(bytes.NewReader(raw), int64(len(raw)), localMembers)
	if e != nil {
		t.Fatal(e)
	}
	tree, e := a.tree()
	if e != nil || string(tree) != "abc" {
		t.Fatal(tree, e)
	}
	r, n, e := a.section(localMembers[1].name)
	if e != nil || n != 3 {
		t.Fatal(n, e)
	}
	b := make([]byte, 3)
	if _, e = r.ReadAt(b, 0); e != nil || string(b) != "abc" {
		t.Fatal(b, e)
	}
	if _, e = r.ReadAt(b, 3); e != io.EOF {
		t.Fatal(e)
	}
	// Corrupt the device tree CRC in the central directory, not an AEA member:
	// AEA integrity is checked by the decryptor during installation.
	a.members[localMembers[0].name].CRC32 ^= 1
	if _, e = a.tree(); e == nil {
		t.Fatal("device tree CRC corruption accepted")
	}
	for _, bad := range [][]byte{build(true, false), build(false, true)} {
		if _, e = parseLocalIPSW(bytes.NewReader(bad), int64(len(bad)), localMembers); e == nil {
			t.Fatal("invalid archive accepted")
		}
	}
}
