package data

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/cache"
	"github.com/youyou-myheart/fos/internal/cluster"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/qos"
	"github.com/youyou-myheart/fos/pkg/storage"
)

const (
	defaultStreamSliceBytes = 512 * 1024
	defaultPackMaxObjBytes  = 256 * 1024
	defaultPackFlushBytes   = 2 * 1024 * 1024
	defaultPackFlushWindow  = 5 * time.Millisecond
)

// PutBlobResult extends storage.BlobInfo with pool placement and packing offsets.
type PutBlobResult struct {
	ID     string `json:"id"`
	PoolID string `json:"pool_id"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	ETag   string `json:"etag"`
	Packed bool   `json:"packed,omitempty"`
}

type CopyBlobRequest struct {
	SourcePool   string `json:"source_pool"`
	SourceBlobID string `json:"source_blob_id"`
	SourceOffset int64  `json:"source_offset"`
	Length       int64  `json:"length"`
	TargetPool   string `json:"target_pool"`
}

type packItem struct {
	data   []byte
	etag   string
	offset int64
	done   chan packResult
}

type packResult struct {
	res PutBlobResult
	err error
}

// poolPacker coalesces concurrent small-object writes targeting the same pool
// into a single shared immutable FStore Blob, slashing FMeta metadata overhead.
type poolPacker struct {
	poolID     string
	blobs      storage.BlobStore
	flushBytes int
	flushDelay time.Duration
	metrics    *metrics.Registry

	mu    sync.Mutex
	items []*packItem
	size  int
	timer *time.Timer
}

func newPoolPacker(poolID string, bs storage.BlobStore, reg *metrics.Registry) *poolPacker {
	return &poolPacker{
		poolID:     poolID,
		blobs:      bs,
		flushBytes: defaultPackFlushBytes,
		flushDelay: defaultPackFlushWindow,
		metrics:    reg,
	}
}

func (p *poolPacker) append(ctx context.Context, payload []byte) (PutBlobResult, error) {
	sum := md5.Sum(payload)
	item := &packItem{
		data: payload,
		etag: hex.EncodeToString(sum[:]),
		done: make(chan packResult, 1),
	}

	p.mu.Lock()
	item.offset = int64(p.size)
	p.items = append(p.items, item)
	p.size += len(payload)
	shouldFlushNow := p.size >= p.flushBytes
	if shouldFlushNow {
		if p.timer != nil {
			p.timer.Stop()
			p.timer = nil
		}
		batch := p.items
		p.items = nil
		p.size = 0
		p.mu.Unlock()
		go p.flushBatch(batch)
	} else {
		if p.timer == nil {
			p.timer = time.AfterFunc(p.flushDelay, p.flushTimer)
		}
		p.mu.Unlock()
	}

	select {
	case r := <-item.done:
		return r.res, r.err
	case <-ctx.Done():
		return PutBlobResult{}, ctx.Err()
	}
}

func (p *poolPacker) flushTimer() {
	p.mu.Lock()
	p.timer = nil
	if len(p.items) == 0 {
		p.mu.Unlock()
		return
	}
	batch := p.items
	p.items = nil
	p.size = 0
	p.mu.Unlock()
	p.flushBatch(batch)
}

func (p *poolPacker) flushBatch(batch []*packItem) {
	total := 0
	for _, it := range batch {
		total += len(it.data)
	}
	buf := make([]byte, 0, total)
	for _, it := range batch {
		buf = append(buf, it.data...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	info, err := p.blobs.PutBlob(ctx, bytes.NewReader(buf))
	if err == nil && p.metrics != nil {
		p.metrics.Counter("fos_data_packs_flushed_total").Add(1)
		p.metrics.Counter("fos_data_packed_objects_total").Add(int64(len(batch)))
	}
	for _, it := range batch {
		if err != nil {
			it.done <- packResult{err: err}
			continue
		}
		it.done <- packResult{res: PutBlobResult{
			ID:     info.ID,
			PoolID: p.poolID,
			Offset: it.offset,
			Size:   int64(len(it.data)),
			ETag:   it.etag,
			Packed: true,
		}}
	}
}

type PoolMountRequest struct {
	ID           string `json:"id"`
	Backend      string `json:"backend"` // "memory" | "fstore"
	FStoreMaster string `json:"fstore_master,omitempty"`
	FStorePool   string `json:"fstore_pool,omitempty"`
	RouteGroup   string `json:"route_group,omitempty"`
}

// Service implements the stateless fos-data microservice backed by one or more
// FStore Pools across multiple FStore clusters, with small-object packing and
// 4-tier QoS priority scheduling.
type Service struct {
	router      *cluster.PoolRouter
	qos         *qos.Scheduler
	metrics     *metrics.Registry
	readCache   *cache.BlockCache
	poolMounter func(PoolMountRequest) (storage.BlobStore, error)

	packMu      sync.Mutex
	packers     map[string]*poolPacker
	packMaxSize int
}

func New(blobs storage.BlobStore) *Service {
	reg := metrics.New("fos-data")
	router := cluster.NewPoolRouter(cluster.DefaultPoolID, blobs)
	return &Service{
		router:      router,
		qos:         qos.New(qos.Config{}, reg),
		metrics:     reg,
		readCache:   cache.NewBlockCache(cache.Config{}),
		packers:     make(map[string]*poolPacker),
		packMaxSize: defaultPackMaxObjBytes,
	}
}

// ConfigureReadCache replaces the hot read-only block cache (e.g. with NVMe spillover dir).
func (s *Service) ConfigureReadCache(cfg cache.Config) {
	s.readCache = cache.NewBlockCache(cfg)
}

func (s *Service) ReadCache() *cache.BlockCache { return s.readCache }

func (s *Service) RegisterPool(poolID string, bs storage.BlobStore) {
	s.router.Register(poolID, bs)
}

func (s *Service) SetPoolMounter(fn func(PoolMountRequest) (storage.BlobStore, error)) {
	s.poolMounter = fn
}

func (s *Service) QoS() *qos.Scheduler { return s.qos }

func (s *Service) packerFor(poolID string, bs storage.BlobStore) *poolPacker {
	s.packMu.Lock()
	defer s.packMu.Unlock()
	if pk, ok := s.packers[poolID]; ok {
		return pk
	}
	pk := newPoolPacker(poolID, bs, s.metrics)
	s.packers[poolID] = pk
	return pk
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-data"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())
	s.qos.RegisterHTTP(mux)

	mux.HandleFunc("GET /v1/pools/stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pools": s.router.PoolIDs(),
			"stats": s.router.SnapshotStats(),
		})
	})

	mux.HandleFunc("GET /v1/cache/stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if s.readCache == nil {
			_ = json.NewEncoder(w).Encode(cache.Stats{})
			return
		}
		_ = json.NewEncoder(w).Encode(s.readCache.Stats())
	})
	mux.HandleFunc("POST /v1/cache/clear", func(w http.ResponseWriter, _ *http.Request) {
		if s.readCache != nil {
			s.readCache.Clear()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})

	// POST /v1/pools/mount — dynamically hot-mount an FStore or memory pool at runtime.
	mux.HandleFunc("POST /v1/pools/mount", func(w http.ResponseWriter, r *http.Request) {
		if s.poolMounter == nil {
			http.Error(w, "dynamic pool mounting not configured", http.StatusNotImplemented)
			return
		}
		var req PoolMountRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
			http.Error(w, "pool id required", http.StatusBadRequest)
			return
		}
		bs, err := s.poolMounter(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.RegisterPool(req.ID, bs)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "pool_id": req.ID, "pools": s.router.PoolIDs()})
	})

	// DELETE /v1/pools/{id} — hot-unmount a non-default pool and release its client.
	mux.HandleFunc("DELETE /v1/pools/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if prev := s.router.Unregister(id); prev != nil {
			_ = prev.Close()
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// PUT /v1/blobs?pool=<pool_id>&pack=1
	mux.HandleFunc("PUT /v1/blobs", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		priority := qos.ParsePriority(r.Header.Get("X-Fos-Priority"))
		estBytes := r.ContentLength
		if estBytes < 0 {
			estBytes = 64 * 1024
		}
		release, err := s.qos.Acquire(r.Context(), priority, estBytes)
		if err != nil {
			http.Error(w, "qos rejected: "+err.Error(), http.StatusTooManyRequests)
			return
		}
		defer release()

		poolID, bs, err := s.router.Resolve(q.Get("pool"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		s.router.TrackStart(poolID)

		// Small-object packing path when requested and payload fits within packMaxSize.
		if q.Get("pack") == "1" && r.ContentLength >= 0 && int(r.ContentLength) <= s.packMaxSize {
			payload, rerr := io.ReadAll(io.LimitReader(r.Body, int64(s.packMaxSize)+1))
			if rerr != nil {
				s.router.TrackEnd(poolID, true, 0, true)
				http.Error(w, rerr.Error(), http.StatusBadRequest)
				return
			}
			if len(payload) <= s.packMaxSize {
				res, perr := s.packerFor(poolID, bs).append(r.Context(), payload)
				s.router.TrackEnd(poolID, true, res.Size, perr != nil)
				if perr != nil {
					http.Error(w, perr.Error(), http.StatusInternalServerError)
					return
				}
				s.metrics.Counter("fos_data_blobs_written_total").Add(1)
				s.metrics.Counter("fos_data_bytes_written_total").Add(res.Size)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(res)
				return
			}
			// Fallback to standalone blob if actual body exceeded packMaxSize.
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(payload), r.Body))
		}

		info, err := bs.PutBlob(r.Context(), r.Body)
		s.router.TrackEnd(poolID, true, info.Size, err != nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.metrics.Counter("fos_data_blobs_written_total").Add(1)
		s.metrics.Counter("fos_data_bytes_written_total").Add(info.Size)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(PutBlobResult{
			ID:     info.ID,
			PoolID: poolID,
			Offset: 0,
			Size:   info.Size,
			ETag:   info.ETag,
			Packed: false,
		})
	})

	// GET /v1/blobs/{id}?pool=<pool_id>&offset=<o>&length=<l> — true streaming read!
	mux.HandleFunc("GET /v1/blobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		q := r.URL.Query()
		priority := qos.ParsePriority(r.Header.Get("X-Fos-Priority"))
		offset, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
		length, lerr := strconv.ParseInt(q.Get("length"), 10, 64)

		poolID, bs, err := s.router.Resolve(q.Get("pool"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if lerr != nil || q.Get("length") == "" {
			sz, serr := bs.BlobSize(r.Context(), id)
			if errors.Is(serr, storage.ErrNotFound) {
				http.Error(w, "blob not found", http.StatusNotFound)
				return
			}
			if serr != nil {
				http.Error(w, serr.Error(), http.StatusInternalServerError)
				return
			}
			length = sz - offset
		}
		if length < 0 {
			length = 0
		}

		release, err := s.qos.Acquire(r.Context(), priority, length)
		if err != nil {
			http.Error(w, "qos rejected: "+err.Error(), http.StatusTooManyRequests)
			return
		}
		defer release()

		s.router.TrackStart(poolID)
		if length == 0 {
			s.router.TrackEnd(poolID, false, 0, false)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
			return
		}

		// Stream in bounded slices (512 KiB) through the two-tier block cache + read-ahead.
		blobTotal := offset + length
		if sz, serr := bs.BlobSize(r.Context(), id); serr == nil {
			blobTotal = sz
		}
		readSlice := func(ctx context.Context, off, ln int64) ([]byte, error) {
			if s.readCache != nil && q.Get("nocache") != "1" {
				return s.readCache.ReadRange(ctx, poolID, id, off, ln, blobTotal, func(c context.Context, bo, bl int64) ([]byte, error) {
					return bs.ReadRange(c, id, bo, bl)
				})
			}
			return bs.ReadRange(ctx, id, off, ln)
		}
		firstSlice := length
		if firstSlice > defaultStreamSliceBytes {
			firstSlice = defaultStreamSliceBytes
		}
		firstChunk, err := readSlice(r.Context(), offset, firstSlice)
		if errors.Is(err, storage.ErrNotFound) {
			s.router.TrackEnd(poolID, false, 0, true)
			http.Error(w, "blob not found", http.StatusNotFound)
			return
		}
		if err != nil {
			s.router.TrackEnd(poolID, false, 0, true)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusOK)
		written := int64(0)
		if n, werr := w.Write(firstChunk); werr != nil {
			s.router.TrackEnd(poolID, false, int64(n), true)
			return
		} else {
			written += int64(n)
		}

		flusher, canFlush := w.(http.Flusher)
		if canFlush {
			flusher.Flush()
		}
		for written < length {
			rem := length - written
			if rem > defaultStreamSliceBytes {
				rem = defaultStreamSliceBytes
			}
			chunk, rerr := readSlice(r.Context(), offset+written, rem)
			if rerr != nil {
				s.router.TrackEnd(poolID, false, written, true)
				return
			}
			n, werr := w.Write(chunk)
			written += int64(n)
			if werr != nil {
				s.router.TrackEnd(poolID, false, written, true)
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		s.router.TrackEnd(poolID, false, written, false)
		s.metrics.Counter("fos_data_blobs_read_total").Add(1)
		s.metrics.Counter("fos_data_bytes_read_total").Add(written)
	})

	// POST /v1/blobs/copy — server-side cross-pool/cross-cluster migration under P2/P3 QoS.
	mux.HandleFunc("POST /v1/blobs/copy", func(w http.ResponseWriter, r *http.Request) {
		var req CopyBlobRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		priority := qos.ParsePriority(r.Header.Get("X-Fos-Priority"))
		if r.Header.Get("X-Fos-Priority") == "" {
			priority = qos.PriorityRepair
		}
		release, err := s.qos.Acquire(r.Context(), priority, req.Length)
		if err != nil {
			http.Error(w, "qos rejected: "+err.Error(), http.StatusTooManyRequests)
			return
		}
		defer release()

		srcPool, srcBS, err := s.router.Resolve(req.SourcePool)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		dstPool, dstBS, err := s.router.Resolve(req.TargetPool)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		length := req.Length
		if length <= 0 {
			sz, serr := srcBS.BlobSize(r.Context(), req.SourceBlobID)
			if serr != nil {
				http.Error(w, serr.Error(), http.StatusNotFound)
				return
			}
			length = sz - req.SourceOffset
		}

		// Stream from source pool to target pool via io.Pipe (O(slice) RAM).
		pr, pw := io.Pipe()
		go func() {
			var copied int64
			for copied < length {
				take := length - copied
				if take > defaultStreamSliceBytes {
					take = defaultStreamSliceBytes
				}
				chunk, rerr := srcBS.ReadRange(r.Context(), req.SourceBlobID, req.SourceOffset+copied, take)
				if rerr != nil {
					_ = pw.CloseWithError(rerr)
					return
				}
				if _, werr := pw.Write(chunk); werr != nil {
					_ = pw.CloseWithError(werr)
					return
				}
				copied += int64(len(chunk))
			}
			_ = pw.Close()
		}()

		s.router.TrackStart(srcPool)
		s.router.TrackStart(dstPool)
		info, perr := dstBS.PutBlob(r.Context(), pr)
		_ = pr.Close()
		s.router.TrackEnd(srcPool, false, info.Size, perr != nil)
		s.router.TrackEnd(dstPool, true, info.Size, perr != nil)
		if perr != nil {
			http.Error(w, perr.Error(), http.StatusInternalServerError)
			return
		}
		s.metrics.Counter("fos_data_blobs_migrated_total").Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(PutBlobResult{
			ID:     info.ID,
			PoolID: dstPool,
			Offset: 0,
			Size:   info.Size,
			ETag:   info.ETag,
		})
	})

	// DELETE /v1/blobs/{id}?pool=<pool_id>
	mux.HandleFunc("DELETE /v1/blobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		priority := qos.ParsePriority(r.Header.Get("X-Fos-Priority"))
		if r.Header.Get("X-Fos-Priority") == "" {
			priority = qos.PriorityBackground
		}
		release, err := s.qos.Acquire(r.Context(), priority, 0)
		if err != nil {
			http.Error(w, "qos rejected: "+err.Error(), http.StatusTooManyRequests)
			return
		}
		defer release()

		_, bs, err := s.router.Resolve(r.URL.Query().Get("pool"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if err := bs.DeleteBlob(r.Context(), r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.metrics.Counter("fos_data_blobs_deleted_total").Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	return auth.Wrap("", mux)
}
