//go:build fstore

package fstore

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fsdk "github.com/youyou-myheart/FStore/bindings/go"
	"github.com/youyou-myheart/fos/pkg/storage"
)

type Options struct {
	Master      string
	Pool        string
	RouteGroup  string
	Timeout     time.Duration
	BlockBytes  int
}

type Backend struct {
	client      *fsdk.Client
	routePrefix string
	sysGroup    *fsdk.Group
	groupMu     sync.RWMutex
	bktGroups   map[string]*fsdk.Group
	blockBytes  int
	reqSeq      atomic.Uint64
	blobSeq     atomic.Uint64
}

func Open(o Options) (*Backend, error) {
	if o.Master == "" || o.Pool == "" {
		return nil, fmt.Errorf("FSTORE_MASTER and FSTORE_POOL are required")
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	block := o.BlockBytes
	if block <= 0 {
		block = 1 << 20 // 1 MiB streaming append blocks
	}
	c, err := fsdk.Open(fsdk.Options{
		Master:         o.Master,
		Pool:           o.Pool,
		ConnectTimeout: 3 * time.Second,
		Timeout:        timeout,
		MaxPending:     256,
	})
	if err != nil {
		return nil, err
	}
	route := o.RouteGroup
	if route == "" {
		route = "fos-v1"
	}
	return &Backend{
		client:      c,
		routePrefix: route,
		sysGroup:    c.Group([]byte(route)),
		bktGroups:   make(map[string]*fsdk.Group),
		blockBytes:  block,
	}, nil
}

// extractBucketShard returns the bucket name for per-bucket sharded keys
// ("fos/objects/{bucket}/..." or "fos/versions/{bucket}/..."), allowing every
// Bucket to hash independently across all FMeta Shards.
func extractBucketShard(key string) string {
	for _, pfx := range []string{"fos/objects/", "fos/versions/"} {
		if strings.HasPrefix(key, pfx) {
			rest := strings.TrimPrefix(key, pfx)
			if idx := strings.IndexByte(rest, '/'); idx > 0 {
				return rest[:idx]
			}
		}
	}
	return ""
}

func (b *Backend) groupForKey(key string) *fsdk.Group {
	bucket := extractBucketShard(key)
	if bucket == "" {
		return b.sysGroup
	}
	b.groupMu.RLock()
	g, ok := b.bktGroups[bucket]
	b.groupMu.RUnlock()
	if ok {
		return g
	}
	b.groupMu.Lock()
	defer b.groupMu.Unlock()
	if g, ok := b.bktGroups[bucket]; ok {
		return g
	}
	g = b.client.Group([]byte(b.routePrefix + "-bkt-" + bucket))
	b.bktGroups[bucket] = g
	return g
}

func (b *Backend) nextReqID(prefix string) string {
	return fmt.Sprintf("fos-%s-%d-%d", prefix, time.Now().UnixNano(), b.reqSeq.Add(1))
}

func (b *Backend) Get(ctx context.Context, key string) ([]byte, bool, error) {
	return b.groupForKey(key).Get(ctx, []byte(key))
}

func (b *Backend) Put(ctx context.Context, key string, value []byte) error {
	_, err := b.groupForKey(key).Write(ctx, b.nextReqID("put"), []fsdk.Mutation{
		{Key: []byte(key), Value: value},
	})
	return err
}

func (b *Backend) PutIfAbsent(ctx context.Context, key string, value []byte) error {
	exists := false
	res, err := b.groupForKey(key).ConditionalWrite(ctx, b.nextReqID("cas-new"),
		[]fsdk.Compare{{Key: []byte(key), Exists: &exists}},
		[]fsdk.Mutation{{Key: []byte(key), Value: value}},
		nil,
	)
	if err != nil {
		return err
	}
	if !res.Matched {
		return storage.ErrConflict
	}
	return nil
}

func (b *Backend) CompareAndSwap(ctx context.Context, key string, expected, next []byte) error {
	var cmp fsdk.Compare
	cmp.Key = []byte(key)
	if expected == nil {
		exists := false
		cmp.Exists = &exists
	} else {
		exists := true
		cmp.Exists = &exists
		cmp.Value = expected
		cmp.CompareValue = true
	}
	res, err := b.groupForKey(key).ConditionalWrite(ctx, b.nextReqID("cas"),
		[]fsdk.Compare{cmp},
		[]fsdk.Mutation{{Key: []byte(key), Value: next}},
		nil,
	)
	if err != nil {
		return err
	}
	if !res.Matched {
		return storage.ErrConflict
	}
	return nil
}

func (b *Backend) Delete(ctx context.Context, key string) error {
	_, err := b.groupForKey(key).Write(ctx, b.nextReqID("del"), []fsdk.Mutation{
		{Key: []byte(key), Delete: true},
	})
	return err
}

func (b *Backend) scanGroup(ctx context.Context, grp *fsdk.Group, prefix, after string, limit int) ([]storage.KVEntry, bool, error) {
	if limit <= 0 {
		limit = 1000
	}
	const fstoreMaxPage = 1024
	var startBytes []byte
	if after != "" {
		startBytes = append([]byte(after), 0x00)
	}
	var (
		out    []storage.KVEntry
		cursor []byte
		more   bool
	)
	for len(out) < limit {
		pageLimit := limit - len(out)
		if pageLimit > fstoreMaxPage {
			pageLimit = fstoreMaxPage
		}
		res, err := grp.Scan(ctx, fsdk.ScanOptions{
			Prefix: []byte(prefix),
			Start:  startBytes,
			Cursor: cursor,
			Limit:  uint32(pageLimit),
		})
		if err != nil {
			return nil, false, err
		}
		for _, e := range res.Entries {
			k := string(e.Key)
			if after != "" && k <= after {
				continue
			}
			out = append(out, storage.KVEntry{
				Key:   k,
				Value: e.Value,
			})
		}
		more = res.More
		if !more || len(res.Cursor) == 0 {
			break
		}
		cursor = res.Cursor
	}
	return out, more, nil
}

func (b *Backend) Scan(ctx context.Context, prefix, after string, limit int) ([]storage.KVEntry, bool, error) {
	if limit <= 0 {
		limit = 1000
	}
	// Cross-bucket scan (e.g. rebalancer/tiering scanning "fos/objects/"):
	// fan out across each bucket's independent FMeta Shard group.
	if prefix == "fos/objects/" || prefix == "fos/versions/" {
		buckets, _, err := b.scanGroup(ctx, b.sysGroup, "fos/buckets/", "", 1000)
		if err != nil {
			return nil, false, err
		}
		var out []storage.KVEntry
		for _, bk := range buckets {
			bktName := strings.TrimPrefix(bk.Key, "fos/buckets/")
			if bktName == "" {
				continue
			}
			bktPrefix := prefix + bktName + "/"
			part, more, serr := b.scanGroup(ctx, b.groupForKey(bktPrefix), bktPrefix, after, limit-len(out))
			if serr != nil {
				return nil, false, serr
			}
			out = append(out, part...)
			if len(out) >= limit {
				return out[:limit], more || len(buckets) > 1, nil
			}
		}
		return out, false, nil
	}
	return b.scanGroup(ctx, b.groupForKey(prefix), prefix, after, limit)
}

func (b *Backend) PutBlob(ctx context.Context, r io.Reader) (storage.BlobInfo, error) {
	name := fmt.Sprintf("fos-obj-%d-%d", time.Now().UnixNano(), b.blobSeq.Add(1))
	w, err := b.client.CreateBlob(ctx, name, b.nextReqID("blob"))
	if err != nil {
		return storage.BlobInfo{}, err
	}
	hasher := md5.New()
	buf := make([]byte, b.blockBytes)
	var total int64
	for {
		n, rerr := io.ReadFull(r, buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = hasher.Write(chunk)
			if _, werr := w.Append(ctx, chunk); werr != nil {
				_ = w.Release(ctx)
				return storage.BlobInfo{}, werr
			}
			total += int64(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			_ = w.Release(ctx)
			return storage.BlobInfo{}, rerr
		}
	}
	if err := w.Close(ctx); err != nil {
		_ = w.Release(ctx)
		return storage.BlobInfo{}, err
	}
	seqID := w.SeqID()
	if _, err := b.client.FinalizeBlob(ctx, seqID); err != nil {
		return storage.BlobInfo{}, err
	}
	return storage.BlobInfo{
		ID:   strconv.FormatUint(seqID, 10),
		Size: total,
		ETag: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

func (b *Backend) ReadRange(ctx context.Context, blobID string, offset, length int64) ([]byte, error) {
	seqID, err := strconv.ParseUint(blobID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid FStore blob id %q: %w", blobID, err)
	}
	if length <= 0 {
		return []byte{}, nil
	}
	chunks, err := b.client.ListBlobChunks(ctx, seqID)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, length)
	var pos int64
	reqEnd := offset + length
	for _, ch := range chunks {
		cLen := int64(ch.Length)
		cStart := pos
		cEnd := pos + cLen
		pos = cEnd
		if cEnd <= offset || cStart >= reqEnd {
			continue
		}
		readStart := offset - cStart
		if readStart < 0 {
			readStart = 0
		}
		readEnd := reqEnd - cStart
		if readEnd > cLen {
			readEnd = cLen
		}
		part, err := b.client.ReadChunk(ctx, ch.Key, uint64(readStart), uint64(readEnd-readStart))
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	return out, nil
}

func (b *Backend) BlobSize(ctx context.Context, blobID string) (int64, error) {
	seqID, err := strconv.ParseUint(blobID, 10, 64)
	if err != nil {
		return 0, err
	}
	chunks, err := b.client.ListBlobChunks(ctx, seqID)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, ch := range chunks {
		total += int64(ch.Length)
	}
	return total, nil
}

func (b *Backend) DeleteBlob(ctx context.Context, blobID string) error {
	seqID, err := strconv.ParseUint(blobID, 10, 64)
	if err != nil {
		return err
	}
	_, err = b.client.DeleteBlob(ctx, seqID)
	return err
}

func (b *Backend) Close() error {
	return b.client.Close()
}
