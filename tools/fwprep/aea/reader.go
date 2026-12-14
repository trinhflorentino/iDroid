package aea

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// Reader authenticates cluster metadata and decrypts only requested AEA segments.
// It does not verify unread payloads, archive padding, or an external APFS seal.
//
// It is safe for concurrent use, and readers of different segments decrypt them at the
// same time (fwprep's workers each read files of their own): a segment is decrypted
// once, by the first reader that wants it, while the others that want it wait for it.
// (In ipsw the reads were serialized, one segment at a time.)
type Reader struct {
	source   io.ReaderAt
	root     RootHeader
	segments []decryptSegment

	mu       sync.Mutex
	cache    *simplelru.LRU[int, *pending]
	capacity int
	inflight map[int]*pending
	decoders sync.Pool
}

// pending is a segment one reader is decrypting; the others wait for done.
type pending struct {
	done    chan struct{}
	data    []byte
	err     error
	readers atomic.Int32 // includes callers waiting for done
}

func (r *Reader) Size() int64 { return int64(r.root.FileSize) }

// maxIndexedSegments bounds the in-memory segment index.
const maxIndexedSegments = 1 << 20

// NewReader opens an AEA1 symmetric archive over a seekable source, which must allow
// concurrent ReadAt (an *os.File does). cacheBytes bounds the plaintext segments kept
// (at least one, and decryptMemoryBudget where it is 0). Call ReadMetadata and
// Metadata.SymmetricKey to resolve a public restore-image key.
func NewReader(source io.ReaderAt, size int64, key []byte, cacheBytes int) (*Reader, error) {
	mainKey, root, clusterMAC, offset, err := readPrologue(source, size, key)
	if err != nil {
		return nil, err
	}
	checksumBytes, err := validateRoot(root, size)
	if err != nil {
		return nil, err
	}
	if (root.FileSize+uint64(root.SegmentSize)-1)/uint64(root.SegmentSize) > maxIndexedSegments {
		return nil, fmt.Errorf("AEA segment index exceeds limit")
	}
	if cacheBytes <= 0 {
		cacheBytes = decryptMemoryBudget
	}
	r := &Reader{source: source, root: root, inflight: map[int]*pending{}}
	r.decoders.New = func() any { return new(segmentDecoder) }
	r.capacity = max(1, cacheBytes/int(root.SegmentSize))
	r.cache, err = simplelru.NewLRU[int, *pending](r.capacity, nil)
	if err != nil {
		return nil, err
	}
	// Header HMACs form a chain, so index every cluster header in order; no
	// segment data is read during indexing.
	_, _, err = walkSegments(context.Background(), source, offset, size, mainKey, clusterMAC, root, checksumBytes, func(job decryptSegment) error {
		r.segments = append(r.segments, job)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// segment pins the plaintext until ReadAt has copied what it needs. Each pin is
// acquired under mu so an evicted buffer with no readers can safely be reused.
func (r *Reader) segment(index int) *pending {
	r.mu.Lock()
	if p, ok := r.cache.Get(index); ok {
		p.readers.Add(1)
		r.mu.Unlock()
		return p
	}
	if p, ok := r.inflight[index]; ok {
		p.readers.Add(1)
		r.mu.Unlock()
		<-p.done
		return p
	}
	p := &pending{done: make(chan struct{})}
	p.readers.Store(1)
	r.inflight[index] = p
	r.mu.Unlock()

	d := r.decoders.Get().(*segmentDecoder)
	job := r.segments[index]
	p.data, p.err = d.decrypt(r.source, job, r.root.Compression, r.root.Checksum)

	r.mu.Lock()
	if p.err == nil {
		// Give the decoder's output buffer to the cache instead of copying
		// a whole segment. Stored segments were decrypted in the input buffer.
		var spare []byte
		if r.cache.Len() == r.capacity {
			_, old, _ := r.cache.RemoveOldest()
			if old.readers.Load() == 0 {
				spare = old.data
			}
		}
		if job.header.CompressedSize == job.header.DecompressedSize {
			d.data = spare
		} else {
			d.decoded = spare
		}
		r.cache.Add(index, p)
	}
	delete(r.inflight, index)
	r.mu.Unlock()
	close(p.done)
	r.decoders.Put(d)
	return p
}

func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative AEA offset")
	}
	n := 0
	for n < len(p) && off < r.Size() {
		index := int(off / int64(r.root.SegmentSize))
		part := r.segment(index)
		if part.err != nil {
			part.readers.Add(-1)
			return n, part.err
		}
		count := copy(p[n:], part.data[off-r.segments[index].output:])
		part.readers.Add(-1)
		n += count
		off += int64(count)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
