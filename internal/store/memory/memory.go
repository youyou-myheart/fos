package memory

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/youyou-myheart/fos/pkg/storage"
)

// Store is a thread-safe in-memory FStore-compatible KV + Blob engine used for
// unit tests, CI, and local development without Linux/CGO dependencies.
type Store struct {
	mu    sync.RWMutex
	kv    map[string][]byte
	blobs map[string][]byte
	seq   atomic.Uint64
}

func New() *Store {
	return &Store{
		kv:    make(map[string][]byte),
		blobs: make(map[string][]byte),
	}
}

func (s *Store) Get(_ context.Context, key string) ([]byte, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.kv[key]
	if !ok {
		return nil, false, nil
	}
	return bytes.Clone(v), true, nil
}

func (s *Store) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kv[key] = bytes.Clone(value)
	return nil
}

func (s *Store) PutIfAbsent(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.kv[key]; exists {
		return storage.ErrConflict
	}
	s.kv[key] = bytes.Clone(value)
	return nil
}

func (s *Store) CompareAndSwap(_ context.Context, key string, expected, next []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.kv[key]
	if expected == nil {
		if ok {
			return storage.ErrConflict
		}
	} else if !ok || !bytes.Equal(cur, expected) {
		return storage.ErrConflict
	}
	s.kv[key] = bytes.Clone(next)
	return nil
}

func (s *Store) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.kv, key)
	return nil
}

func (s *Store) Scan(_ context.Context, prefix, after string, limit int) ([]storage.KVEntry, bool, error) {
	if limit <= 0 {
		limit = 1000
	}
	s.mu.RLock()
	keys := make([]string, 0)
	for k := range s.kv {
		if strings.HasPrefix(k, prefix) && (after == "" || k > after) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	hasMore := len(keys) > limit
	if hasMore {
		keys = keys[:limit]
	}
	out := make([]storage.KVEntry, 0, len(keys))
	for _, k := range keys {
		out = append(out, storage.KVEntry{Key: k, Value: bytes.Clone(s.kv[k])})
	}
	s.mu.RUnlock()
	return out, hasMore, nil
}

func (s *Store) PutBlob(_ context.Context, r io.Reader) (storage.BlobInfo, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return storage.BlobInfo{}, err
	}
	sum := md5.Sum(data)
	id := fmt.Sprintf("mem-%d", s.seq.Add(1))
	s.mu.Lock()
	s.blobs[id] = data
	s.mu.Unlock()
	return storage.BlobInfo{
		ID:   id,
		Size: int64(len(data)),
		ETag: hex.EncodeToString(sum[:]),
	}, nil
}

func (s *Store) ReadRange(_ context.Context, blobID string, offset, length int64) ([]byte, error) {
	s.mu.RLock()
	data, ok := s.blobs[blobID]
	s.mu.RUnlock()
	if !ok {
		return nil, storage.ErrNotFound
	}
	if offset < 0 || length < 0 || offset > int64(len(data)) {
		return nil, fmt.Errorf("invalid range [%d, +%d) for blob size %d", offset, length, len(data))
	}
	end := offset + length
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	return bytes.Clone(data[offset:end]), nil
}

func (s *Store) BlobSize(_ context.Context, blobID string) (int64, error) {
	s.mu.RLock()
	data, ok := s.blobs[blobID]
	s.mu.RUnlock()
	if !ok {
		return 0, storage.ErrNotFound
	}
	return int64(len(data)), nil
}

func (s *Store) DeleteBlob(_ context.Context, blobID string) error {
	s.mu.Lock()
	delete(s.blobs, blobID)
	s.mu.Unlock()
	return nil
}

func (s *Store) BlobCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.blobs)
}

func (s *Store) Close() error { return nil }
