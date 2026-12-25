package storage

import (
	"context"
	"errors"
	"io"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrConflict      = errors.New("conflict")
	ErrQuotaExceeded = errors.New("bucket quota exceeded")
	ErrLocked        = errors.New("object is locked (WORM retention active)")
)

type KVEntry struct {
	Key   string
	Value []byte
}

// KVStore abstracts FStore's strongly consistent distributed KV (FMeta).
type KVStore interface {
	Get(ctx context.Context, key string) ([]byte, bool, error)
	Put(ctx context.Context, key string, value []byte) error
	// PutIfAbsent performs an atomic CAS insert; returns ErrConflict if key exists.
	PutIfAbsent(ctx context.Context, key string, value []byte) error
	// CompareAndSwap atomically replaces key when current bytes equal expected; returns ErrConflict on mismatch.
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) error
	Delete(ctx context.Context, key string) error
	Scan(ctx context.Context, prefix, after string, limit int) ([]KVEntry, bool, error)
	Close() error
}

// BlobInfo describes a finalized immutable FStore Blob.
type BlobInfo struct {
	ID   string `json:"id"`
	Size int64  `json:"size"`
	ETag string `json:"etag"`
}

// BlobStore abstracts FStore's strong-consistency append/finalize/read/delete Blob plane.
type BlobStore interface {
	PutBlob(ctx context.Context, r io.Reader) (BlobInfo, error)
	ReadRange(ctx context.Context, blobID string, offset, length int64) ([]byte, error)
	BlobSize(ctx context.Context, blobID string) (int64, error)
	DeleteBlob(ctx context.Context, blobID string) error
	Close() error
}

// Backend combines FStore KV and Blob planes.
type Backend interface {
	KVStore
	BlobStore
}
