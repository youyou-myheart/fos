package cache

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

const (
	DefaultBlockSize   = 64 * 1024        // 64 KiB cache block
	DefaultMaxMemBytes = 64 * 1024 * 1024 // 64 MiB default in-memory LRU
)

type Config struct {
	BlockSize       int
	MaxMemBytes     int64
	DiskDir         string // Optional local NVMe spillover directory
	ReadAheadBlocks int    // Async sequential prefetch window (default 2)
}

type Stats struct {
	Hits         int64 `json:"hits"`
	DiskHits     int64 `json:"disk_hits"`
	Misses       int64 `json:"misses"`
	Evictions    int64 `json:"evictions"`
	Prefetches   int64 `json:"prefetches"`
	Entries      int   `json:"entries"`
	UsedMemBytes int64 `json:"used_mem_bytes"`
	MaxMemBytes  int64 `json:"max_mem_bytes"`
	BlockSize    int   `json:"block_size"`
}

type cacheEntry struct {
	key  string
	data []byte
}

// BlockCache is a two-tier (Memory LRU + optional local NVMe disk) read-only block
// cache for immutable FStore Blobs, with async sequential read-ahead prefetching.
type BlockCache struct {
	blockSize       int
	maxMemBytes     int64
	diskDir         string
	readAheadBlocks int

	mu       sync.Mutex
	ll       *list.List
	entries  map[string]*list.Element
	usedMem  int64
	inflight map[string]struct{}

	hits       atomic.Int64
	diskHits   atomic.Int64
	misses     atomic.Int64
	evictions  atomic.Int64
	prefetches atomic.Int64
}

func NewBlockCache(cfg Config) *BlockCache {
	if cfg.BlockSize <= 0 {
		cfg.BlockSize = DefaultBlockSize
	}
	if cfg.MaxMemBytes <= 0 {
		cfg.MaxMemBytes = DefaultMaxMemBytes
	}
	if cfg.ReadAheadBlocks < 0 {
		cfg.ReadAheadBlocks = 0
	} else if cfg.ReadAheadBlocks == 0 {
		cfg.ReadAheadBlocks = 2
	}
	if cfg.DiskDir != "" {
		_ = os.MkdirAll(cfg.DiskDir, 0o755)
	}
	return &BlockCache{
		blockSize:       cfg.BlockSize,
		maxMemBytes:     cfg.MaxMemBytes,
		diskDir:         cfg.DiskDir,
		readAheadBlocks: cfg.ReadAheadBlocks,
		ll:              list.New(),
		entries:         make(map[string]*list.Element),
		inflight:        make(map[string]struct{}),
	}
}

func (c *BlockCache) BlockSize() int { return c.blockSize }

func blockKey(poolID, blobID string, blockIdx int64) string {
	return fmt.Sprintf("%s/%s#%d", poolID, blobID, blockIdx)
}

func (c *BlockCache) diskPath(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(c.diskDir, hex.EncodeToString(sum[:16])+".blk")
}

// Get retrieves a cached block from memory LRU (or promotes from NVMe disk spillover).
func (c *BlockCache) Get(poolID, blobID string, blockIdx int64) ([]byte, bool) {
	key := blockKey(poolID, blobID, blockIdx)
	c.mu.Lock()
	if el, ok := c.entries[key]; ok {
		c.ll.MoveToFront(el)
		data := el.Value.(*cacheEntry).data
		c.mu.Unlock()
		c.hits.Add(1)
		return data, true
	}
	c.mu.Unlock()

	if c.diskDir != "" {
		if raw, err := os.ReadFile(c.diskPath(key)); err == nil {
			c.diskHits.Add(1)
			c.Put(poolID, blobID, blockIdx, raw)
			return raw, true
		}
	}
	c.misses.Add(1)
	return nil, false
}

// Put inserts an immutable block into the memory LRU, evicting oldest entries to disk (if configured).
func (c *BlockCache) Put(poolID, blobID string, blockIdx int64, data []byte) {
	if len(data) == 0 || int64(len(data)) > c.maxMemBytes {
		return
	}
	key := blockKey(poolID, blobID, blockIdx)
	cp := append([]byte(nil), data...)

	c.mu.Lock()
	if el, ok := c.entries[key]; ok {
		old := el.Value.(*cacheEntry)
		c.usedMem += int64(len(cp) - len(old.data))
		old.data = cp
		c.ll.MoveToFront(el)
	} else {
		el = c.ll.PushFront(&cacheEntry{key: key, data: cp})
		c.entries[key] = el
		c.usedMem += int64(len(cp))
	}
	var evicted []*cacheEntry
	for c.usedMem > c.maxMemBytes && c.ll.Len() > 0 {
		back := c.ll.Back()
		c.ll.Remove(back)
		ent := back.Value.(*cacheEntry)
		delete(c.entries, ent.key)
		c.usedMem -= int64(len(ent.data))
		c.evictions.Add(1)
		if c.diskDir != "" {
			evicted = append(evicted, ent)
		}
	}
	c.mu.Unlock()

	for _, ent := range evicted {
		_ = os.WriteFile(c.diskPath(ent.key), ent.data, 0o600)
	}
}

// ReadRange serves [offset, offset+length) through the block cache, fetching missing blocks
// via fetchBlock(ctx, blockOffset, blockLen) and asynchronously prefetching sequential blocks.
func (c *BlockCache) ReadRange(
	ctx context.Context,
	poolID, blobID string,
	offset, length, totalBlobSize int64,
	fetchBlock func(ctx context.Context, off, ln int64) ([]byte, error),
) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	bs := int64(c.blockSize)
	firstBlk := offset / bs
	lastBlk := (offset + length - 1) / bs

	out := make([]byte, 0, length)
	for blk := firstBlk; blk <= lastBlk; blk++ {
		blkOff := blk * bs
		blkLen := bs
		if totalBlobSize > 0 && blkOff+blkLen > totalBlobSize {
			blkLen = totalBlobSize - blkOff
		}
		if blkLen <= 0 {
			break
		}
		data, ok := c.Get(poolID, blobID, blk)
		if !ok {
			var err error
			data, err = fetchBlock(ctx, blkOff, blkLen)
			if err != nil {
				return nil, err
			}
			c.Put(poolID, blobID, blk, data)
		}
		start := int64(0)
		if blk == firstBlk {
			start = offset - blkOff
		}
		end := int64(len(data))
		if blk == lastBlk {
			wantEnd := (offset + length) - blkOff
			if wantEnd < end {
				end = wantEnd
			}
		}
		if start < end && start < int64(len(data)) {
			out = append(out, data[start:end]...)
		}
	}

	// Trigger async sequential read-ahead for the next ReadAheadBlocks blocks.
	if c.readAheadBlocks > 0 && totalBlobSize > 0 {
		c.prefetchAsync(poolID, blobID, lastBlk+1, totalBlobSize, fetchBlock)
	}
	return out, nil
}

func (c *BlockCache) prefetchAsync(
	poolID, blobID string,
	startBlk, totalBlobSize int64,
	fetchBlock func(ctx context.Context, off, ln int64) ([]byte, error),
) {
	bs := int64(c.blockSize)
	for i := 0; i < c.readAheadBlocks; i++ {
		blk := startBlk + int64(i)
		blkOff := blk * bs
		if blkOff >= totalBlobSize {
			break
		}
		key := blockKey(poolID, blobID, blk)
		c.mu.Lock()
		_, cached := c.entries[key]
		_, busy := c.inflight[key]
		if !cached && !busy {
			c.inflight[key] = struct{}{}
		}
		c.mu.Unlock()
		if cached || busy {
			continue
		}
		blkLen := bs
		if blkOff+blkLen > totalBlobSize {
			blkLen = totalBlobSize - blkOff
		}
		go func(bIdx, off, ln int64, k string) {
			defer func() {
				c.mu.Lock()
				delete(c.inflight, k)
				c.mu.Unlock()
			}()
			if data, err := fetchBlock(context.Background(), off, ln); err == nil && len(data) > 0 {
				c.Put(poolID, blobID, bIdx, data)
				c.prefetches.Add(1)
			}
		}(blk, blkOff, blkLen, key)
	}
}

func (c *BlockCache) Clear() {
	c.mu.Lock()
	c.ll.Init()
	clear(c.entries)
	c.usedMem = 0
	c.mu.Unlock()
}

func (c *BlockCache) Stats() Stats {
	c.mu.Lock()
	entries := len(c.entries)
	used := c.usedMem
	c.mu.Unlock()
	return Stats{
		Hits:         c.hits.Load(),
		DiskHits:     c.diskHits.Load(),
		Misses:       c.misses.Load(),
		Evictions:    c.evictions.Load(),
		Prefetches:   c.prefetches.Load(),
		Entries:      entries,
		UsedMemBytes: used,
		MaxMemBytes:  c.maxMemBytes,
		BlockSize:    c.blockSize,
	}
}
