// SPDX-License-Identifier: MIT

package aea

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"
	"testing"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/crypto/hkdf"
)

// A one-segment cache forces reuse between stored and compressed segments.
// Include a short final segment to exercise changes of buffer size.
func testReader(t *testing.T) (*Reader, []byte) {
	t.Helper()
	const size = 4096
	r := &Reader{capacity: 1, inflight: make(map[int]*pending)}
	r.root = RootHeader{SegmentSize: size, Compression: ZLIB, Checksum: Sha256}
	r.decoders.New = func() any { return new(segmentDecoder) }
	r.cache, _ = simplelru.NewLRU[int, *pending](1, nil)
	var archive, plain []byte
	for i, length := range []int{size, size, size, 127} {
		data := bytes.Repeat([]byte{byte(i + 1)}, length)
		payload := data
		if i%2 != 0 {
			var buf bytes.Buffer
			w := zlib.NewWriter(&buf)
			if _, err := w.Write(data); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			payload = buf.Bytes()
		}
		job := decryptSegment{
			index: uint32(i), input: int64(len(archive)), output: int64(len(plain)),
			clusterPRK: bytes.Repeat([]byte{0x42}, sha256.Size),
			header: SegmentHeader{
				CompressedSize: uint32(len(payload)), DecompressedSize: uint32(length),
				Checksum: sha256.Sum256(data),
			},
		}
		info := binary.LittleEndian.AppendUint32([]byte(SegmentKeyInfo), job.index)
		var key headerKey
		if err := binary.Read(hkdf.Expand(sha256.New, job.clusterPRK, info), binary.LittleEndian, &key); err != nil {
			t.Fatal(err)
		}
		ciphertext, err := cryptCTR(payload, key.Key[:], key.IV[:])
		if err != nil {
			t.Fatal(err)
		}
		job.mac = getHMAC(key.MAC[:], ciphertext, nil)
		r.segments = append(r.segments, job)
		archive = append(archive, ciphertext...)
		plain = append(plain, data...)
	}
	r.root.FileSize = uint64(len(plain))
	r.source = bytes.NewReader(archive)
	return r, plain
}

func TestReaderEviction(t *testing.T) {
	r, want := testReader(t)
	held := r.segment(0)
	defer held.readers.Add(-1)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			dst := make([]byte, len(want)+1)
			for j := range 16 {
				off := (i*997 + j*1543) % len(want)
				n, err := r.ReadAt(dst, int64(off))
				if err != io.EOF || !bytes.Equal(dst[:n], want[off:]) {
					t.Errorf("read at %d: got %d bytes, %v", off, n, err)
					return
				}
			}
		})
	}
	wg.Wait()
	if held.err != nil || !bytes.Equal(held.data, want[:r.root.SegmentSize]) {
		t.Fatal("eviction changed a segment still in use")
	}
}

func TestReaderDoesNotCacheErrors(t *testing.T) {
	r, want := testReader(t)
	dst := make([]byte, len(want))
	for _, field := range []*byte{&r.segments[1].mac[0], &r.segments[1].header.Checksum[0]} {
		*field ^= 1
		if n, err := r.ReadAt(dst, 0); err == nil || n != int(r.root.SegmentSize) {
			t.Fatalf("corrupt segment: got %d bytes, %v", n, err)
		}
		*field ^= 1
	}
	if n, err := r.ReadAt(dst, 0); n != len(want) || err != nil || !bytes.Equal(dst, want) {
		t.Fatalf("retry: got %d bytes, %v", n, err)
	}
}
