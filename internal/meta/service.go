package meta

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/crypto"
	"github.com/youyou-myheart/fos/internal/lease"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/pkg/storage"
)

const (
	bucketPrefix       = "fos/buckets/"
	objectPrefix       = "fos/objects/"
	versionPrefix      = "fos/versions/"
	mpuPrefix          = "fos/mpu/"
	mpuPartPrefix      = "fos/mpu-parts/"
	gcBlobPrefix       = "fos/gc/blobs/"
	lifecyclePrefix    = "fos/lifecycle/"
	notificationPrefix = "fos/notifications/"
	clusterPrefix      = "fos/clusters/"
	poolPrefix         = "fos/pools/"
	eventPrefix        = "fos/events/"
	replicationPrefix  = "fos/replication/rules/"
)

type BucketQuota struct {
	MaxBytes    int64 `json:"max_bytes,omitempty"`    // 0 = unlimited
	MaxObjects  int64 `json:"max_objects,omitempty"`  // 0 = unlimited
	UsedBytes   int64 `json:"used_bytes,omitempty"`
	ObjectCount int64 `json:"object_count,omitempty"`
}

type Bucket struct {
	Name              string      `json:"name"`
	Owner             string      `json:"owner"`
	CreatedAt         string      `json:"created_at"`
	Versioning        string      `json:"versioning,omitempty"` // "" | "Enabled" | "Suspended"
	ObjectLockEnabled bool        `json:"object_lock_enabled,omitempty"`
	Quota             BucketQuota `json:"quota,omitempty"`
	CORS              []CORSRule  `json:"cors,omitempty"`
}

type BlobExtent struct {
	BlobID    string `json:"blob_id"`
	ClusterID string `json:"cluster_id,omitempty"`
	PoolID    string `json:"pool_id,omitempty"`
	Offset    int64  `json:"offset"`
	Length    int64  `json:"length"`
	ETag      string `json:"etag,omitempty"`
	Packed    bool   `json:"packed,omitempty"`
}

type ObjectMeta struct {
	Bucket         string                 `json:"bucket"`
	Key            string                 `json:"key"`
	VersionID      string                 `json:"version_id,omitempty"`
	IsDeleteMarker bool                   `json:"is_delete_marker,omitempty"`
	Size           int64                  `json:"size"`
	ETag           string                 `json:"etag"`
	ChecksumCRC32C string                 `json:"checksum_crc32c,omitempty"`
	ChecksumSHA256 string                 `json:"checksum_sha256,omitempty"`
	RetainUntil    string                 `json:"retain_until,omitempty"` // RFC3339 WORM retention timestamp
	ContentType    string                 `json:"content_type"`
	UserMetadata   map[string]string      `json:"user_metadata,omitempty"`
	Tags           map[string]string      `json:"tags,omitempty"`
	Encryption     *crypto.EncryptionMeta `json:"encryption,omitempty"`
	Extents        []BlobExtent           `json:"extents"`
	LastModified   string                 `json:"last_modified"`
	StorageClass   string                 `json:"storage_class,omitempty"` // STANDARD | STANDARD_IA | GLACIER_EC
}

type PutObjectRequest struct {
	Object      ObjectMeta `json:"object"`
	IfNoneMatch string     `json:"if_none_match,omitempty"`
	IfMatch     string     `json:"if_match,omitempty"`
}

type ListObjectsResponse struct {
	Objects               []ObjectMeta `json:"objects"`
	CommonPrefixes        []string     `json:"common_prefixes,omitempty"`
	IsTruncated           bool         `json:"is_truncated"`
	NextContinuationToken string       `json:"next_continuation_token,omitempty"`
}

type MultipartUpload struct {
	UploadID     string            `json:"upload_id"`
	Bucket       string            `json:"bucket"`
	Key          string            `json:"key"`
	ContentType  string            `json:"content_type"`
	UserMetadata map[string]string `json:"user_metadata,omitempty"`
	CreatedAt    int64             `json:"created_at"`
}

type MultipartPart struct {
	PartNumber int    `json:"part_number"`
	BlobID     string `json:"blob_id"`
	ClusterID  string `json:"cluster_id,omitempty"`
	PoolID     string `json:"pool_id,omitempty"`
	Size       int64  `json:"size"`
	ETag       string `json:"etag"`
}

type CompleteMultipartRequest struct {
	Parts []struct {
		PartNumber int    `json:"part_number"`
		ETag       string `json:"etag"`
	} `json:"parts"`
}

type GCBatchEntry struct {
	GCKey     string `json:"gc_key"`
	BlobID    string `json:"blob_id"`
	ClusterID string `json:"cluster_id,omitempty"`
	PoolID    string `json:"pool_id,omitempty"`
	Packed    bool   `json:"packed,omitempty"`
	DeadBytes int64  `json:"dead_bytes,omitempty"`
}

// Service implements the fos-meta microservice backed by FStore KV.
type Service struct {
	kv         storage.KVStore
	elector    *lease.Elector
	metrics    *metrics.Registry
	mpuSeq     atomic.Uint64
	verSeq     atomic.Uint64
	eventSeq   atomic.Uint64
	notifyHTTP *http.Client
}

func New(kv storage.KVStore) *Service {
	return &Service{
		kv:         kv,
		elector:    lease.NewElector(kv),
		metrics:    metrics.New("fos-meta"),
		notifyHTTP: &http.Client{Timeout: 3 * time.Second},
	}
}

func objectKey(bucket, key string) string {
	return objectPrefix + bucket + "/" + key
}

func (s *Service) CreateBucket(ctx context.Context, name, owner string) (Bucket, error) {
	if name == "" || strings.Contains(name, "/") {
		return Bucket{}, errors.New("invalid bucket name")
	}
	b := Bucket{
		Name:      name,
		Owner:     owner,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return Bucket{}, err
	}
	if err := s.kv.PutIfAbsent(ctx, bucketPrefix+name, raw); err != nil {
		return Bucket{}, err
	}
	s.metrics.Counter("fos_meta_buckets_created_total").Add(1)
	return b, nil
}

func (s *Service) GetBucket(ctx context.Context, name string) (Bucket, bool, error) {
	raw, ok, err := s.kv.Get(ctx, bucketPrefix+name)
	if err != nil || !ok {
		return Bucket{}, ok, err
	}
	var b Bucket
	if err := json.Unmarshal(raw, &b); err != nil {
		return Bucket{}, false, err
	}
	return b, true, nil
}

func (s *Service) ListBuckets(ctx context.Context) ([]Bucket, error) {
	entries, _, err := s.kv.Scan(ctx, bucketPrefix, "", 1000)
	if err != nil {
		return nil, err
	}
	out := make([]Bucket, 0, len(entries))
	for _, e := range entries {
		var b Bucket
		if err := json.Unmarshal(e.Value, &b); err == nil {
			out = append(out, b)
		}
	}
	return out, nil
}

func (s *Service) DeleteBucket(ctx context.Context, name string) error {
	if _, ok, err := s.GetBucket(ctx, name); err != nil {
		return err
	} else if !ok {
		return storage.ErrNotFound
	}
	objs, _, err := s.kv.Scan(ctx, objectPrefix+name+"/", "", 1)
	if err != nil {
		return err
	}
	if len(objs) > 0 {
		return storage.ErrConflict
	}
	return s.kv.Delete(ctx, bucketPrefix+name)
}

func (s *Service) enqueueGCBlobs(ctx context.Context, extents []BlobExtent) {
	for _, ext := range extents {
		if ext.BlobID == "" {
			continue
		}
		poolPart := ext.PoolID
		if poolPart == "" {
			poolPart = "default"
		}
		gcKey := fmt.Sprintf("%s%s/%s", gcBlobPrefix, poolPart, ext.BlobID)
		if ext.Packed {
			// Packed extents share a pack blob; record dead bytes per extent under a unique key.
			gcKey = fmt.Sprintf("%spack/%s/%s/%d-%d", gcBlobPrefix, poolPart, ext.BlobID, ext.Offset, ext.Length)
		}
		entry := GCBatchEntry{
			GCKey:     gcKey,
			BlobID:    ext.BlobID,
			ClusterID: ext.ClusterID,
			PoolID:    ext.PoolID,
			Packed:    ext.Packed,
			DeadBytes: ext.Length,
		}
		raw, _ := json.Marshal(entry)
		_ = s.kv.Put(ctx, gcKey, raw)
	}
}

func (s *Service) PutObject(ctx context.Context, req PutObjectRequest) (ObjectMeta, error) {
	obj := req.Object
	b, ok, err := s.GetBucket(ctx, obj.Bucket)
	if err != nil {
		return ObjectMeta{}, err
	} else if !ok {
		return ObjectMeta{}, storage.ErrNotFound
	}
	if obj.LastModified == "" {
		obj.LastModified = time.Now().UTC().Format(time.RFC3339)
	}
	if obj.StorageClass == "" {
		obj.StorageClass = "STANDARD"
	}
	if b.Versioning == "Enabled" {
		obj.VersionID = fmt.Sprintf("v-%d-%d", time.Now().UnixNano(), s.verSeq.Add(1))
	}
	k := objectKey(obj.Bucket, obj.Key)
	prevRaw, prevExists, err := s.kv.Get(ctx, k)
	if err != nil {
		return ObjectMeta{}, err
	}
	var prevObj ObjectMeta
	if prevExists {
		_ = json.Unmarshal(prevRaw, &prevObj)
	}
	if prevExists && !prevObj.IsDeleteMarker && isObjectLocked(prevObj) && b.Versioning != "Enabled" {
		return ObjectMeta{}, storage.ErrLocked
	}
	if req.IfNoneMatch == "*" && prevExists && !prevObj.IsDeleteMarker {
		return ObjectMeta{}, storage.ErrConflict
	}
	if req.IfMatch != "" {
		want := strings.Trim(req.IfMatch, `"`)
		if !prevExists || prevObj.IsDeleteMarker || strings.Trim(prevObj.ETag, `"`) != want {
			return ObjectMeta{}, storage.ErrConflict
		}
	}
	// Enforce Bucket Quota (MaxBytes / MaxObjects).
	deltaBytes := obj.Size
	deltaObjs := int64(1)
	if prevExists && !prevObj.IsDeleteMarker && b.Versioning != "Enabled" {
		deltaBytes -= prevObj.Size
		deltaObjs = 0
	}
	if b.Quota.MaxBytes > 0 && b.Quota.UsedBytes+deltaBytes > b.Quota.MaxBytes {
		return ObjectMeta{}, storage.ErrQuotaExceeded
	}
	if b.Quota.MaxObjects > 0 && b.Quota.ObjectCount+deltaObjs > b.Quota.MaxObjects {
		return ObjectMeta{}, storage.ErrQuotaExceeded
	}
	nextRaw, err := json.Marshal(obj)
	if err != nil {
		return ObjectMeta{}, err
	}
	if b.Versioning == "Enabled" {
		if err := s.kv.Put(ctx, versionKey(obj.Bucket, obj.Key, obj.VersionID), nextRaw); err != nil {
			return ObjectMeta{}, err
		}
	}
	var expected []byte
	if prevExists {
		expected = prevRaw
	}
	if err := s.kv.CompareAndSwap(ctx, k, expected, nextRaw); err != nil {
		return ObjectMeta{}, err
	}
	if b.Quota.MaxBytes > 0 || b.Quota.MaxObjects > 0 {
		b.Quota.UsedBytes += deltaBytes
		b.Quota.ObjectCount += deltaObjs
		if b.Quota.UsedBytes < 0 {
			b.Quota.UsedBytes = 0
		}
		if b.Quota.ObjectCount < 0 {
			b.Quota.ObjectCount = 0
		}
		if bRaw, merr := json.Marshal(b); merr == nil {
			_ = s.kv.Put(ctx, bucketPrefix+b.Name, bRaw)
		}
	}
	if prevExists && b.Versioning != "Enabled" {
		s.enqueueGCBlobs(ctx, prevObj.Extents)
	}
	s.metrics.Counter("fos_meta_objects_put_total").Add(1)
	s.recordChangeEvent(ctx, "PUT", obj)
	s.emitEvent(ctx, obj.Bucket, "s3:ObjectCreated:Put", obj)
	return obj, nil
}

func (s *Service) GetObject(ctx context.Context, bucket, key string) (ObjectMeta, bool, error) {
	raw, ok, err := s.kv.Get(ctx, objectKey(bucket, key))
	if err != nil || !ok {
		return ObjectMeta{}, ok, err
	}
	var obj ObjectMeta
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ObjectMeta{}, false, err
	}
	if obj.IsDeleteMarker {
		return ObjectMeta{}, false, nil
	}
	return obj, true, nil
}

func (s *Service) DeleteObject(ctx context.Context, bucket, key string) (bool, error) {
	b, ok, err := s.GetBucket(ctx, bucket)
	if err != nil || !ok {
		return false, err
	}
	if b.Versioning == "Enabled" {
		dm := ObjectMeta{
			Bucket:         bucket,
			Key:            key,
			VersionID:      fmt.Sprintf("dm-%d-%d", time.Now().UnixNano(), s.verSeq.Add(1)),
			IsDeleteMarker: true,
			LastModified:   time.Now().UTC().Format(time.RFC3339),
		}
		raw, _ := json.Marshal(dm)
		_ = s.kv.Put(ctx, versionKey(bucket, key, dm.VersionID), raw)
		if err := s.kv.Put(ctx, objectKey(bucket, key), raw); err != nil {
			return false, err
		}
		s.metrics.Counter("fos_meta_objects_deleted_total").Add(1)
		s.recordChangeEvent(ctx, "DELETE", dm)
		s.emitEvent(ctx, bucket, "s3:ObjectRemoved:DeleteMarkerCreated", dm)
		return true, nil
	}
	obj, ok, err := s.GetObject(ctx, bucket, key)
	if err != nil || !ok {
		return false, err
	}
	if isObjectLocked(obj) {
		return false, storage.ErrLocked
	}
	if err := s.kv.Delete(ctx, objectKey(bucket, key)); err != nil {
		return false, err
	}
	if b.Quota.MaxBytes > 0 || b.Quota.MaxObjects > 0 {
		b.Quota.UsedBytes -= obj.Size
		b.Quota.ObjectCount--
		if b.Quota.UsedBytes < 0 {
			b.Quota.UsedBytes = 0
		}
		if b.Quota.ObjectCount < 0 {
			b.Quota.ObjectCount = 0
		}
		if bRaw, merr := json.Marshal(b); merr == nil {
			_ = s.kv.Put(ctx, bucketPrefix+b.Name, bRaw)
		}
	}
	s.enqueueGCBlobs(ctx, obj.Extents)
	s.metrics.Counter("fos_meta_objects_deleted_total").Add(1)
	s.recordChangeEvent(ctx, "DELETE", obj)
	s.emitEvent(ctx, bucket, "s3:ObjectRemoved:Delete", obj)
	return true, nil
}

func (s *Service) ListObjects(ctx context.Context, bucket, prefix, delimiter, after string, maxKeys int) (ListObjectsResponse, error) {
	if _, ok, err := s.GetBucket(ctx, bucket); err != nil {
		return ListObjectsResponse{}, err
	} else if !ok {
		return ListObjectsResponse{}, storage.ErrNotFound
	}
	if maxKeys <= 0 || maxKeys > 1000 {
		maxKeys = 1000
	}
	base := objectPrefix + bucket + "/"
	scanPrefix := base + prefix
	scanAfter := ""
	if after != "" {
		scanAfter = base + after
	}
	entries, more, err := s.kv.Scan(ctx, scanPrefix, scanAfter, maxKeys*2+16)
	if err != nil {
		return ListObjectsResponse{}, err
	}
	var resp ListObjectsResponse
	seenPrefix := make(map[string]struct{})
	count := 0
	lastKey := ""
	for _, e := range entries {
		var obj ObjectMeta
		if err := json.Unmarshal(e.Value, &obj); err != nil {
			continue
		}
		if delimiter != "" {
			rel := strings.TrimPrefix(obj.Key, prefix)
			if idx := strings.Index(rel, delimiter); idx >= 0 {
				cp := prefix + rel[:idx+len(delimiter)]
				if _, dup := seenPrefix[cp]; !dup {
					if count >= maxKeys {
						resp.IsTruncated = true
						resp.NextContinuationToken = lastKey
						break
					}
					seenPrefix[cp] = struct{}{}
					resp.CommonPrefixes = append(resp.CommonPrefixes, cp)
					count++
					lastKey = obj.Key
				}
				continue
			}
		}
		if count >= maxKeys {
			resp.IsTruncated = true
			resp.NextContinuationToken = lastKey
			break
		}
		resp.Objects = append(resp.Objects, obj)
		count++
		lastKey = obj.Key
	}
	if !resp.IsTruncated && more && lastKey != "" {
		resp.IsTruncated = true
		resp.NextContinuationToken = lastKey
	}
	sort.Strings(resp.CommonPrefixes)
	return resp, nil
}

func (s *Service) InitMultipart(ctx context.Context, bucket, key, contentType string, userMeta map[string]string) (MultipartUpload, error) {
	if _, ok, err := s.GetBucket(ctx, bucket); err != nil {
		return MultipartUpload{}, err
	} else if !ok {
		return MultipartUpload{}, storage.ErrNotFound
	}
	uploadID := fmt.Sprintf("mpu-%d-%d", time.Now().UnixNano(), s.mpuSeq.Add(1))
	u := MultipartUpload{
		UploadID:     uploadID,
		Bucket:       bucket,
		Key:          key,
		ContentType:  contentType,
		UserMetadata: userMeta,
		CreatedAt:    time.Now().Unix(),
	}
	raw, err := json.Marshal(u)
	if err != nil {
		return MultipartUpload{}, err
	}
	if err := s.kv.Put(ctx, mpuPrefix+uploadID, raw); err != nil {
		return MultipartUpload{}, err
	}
	return u, nil
}

func (s *Service) PutPart(ctx context.Context, uploadID string, part MultipartPart) error {
	if _, ok, err := s.kv.Get(ctx, mpuPrefix+uploadID); err != nil {
		return err
	} else if !ok {
		return storage.ErrNotFound
	}
	raw, err := json.Marshal(part)
	if err != nil {
		return err
	}
	partKey := fmt.Sprintf("%s%s/%05d", mpuPartPrefix, uploadID, part.PartNumber)
	return s.kv.Put(ctx, partKey, raw)
}

func (s *Service) CompleteMultipart(ctx context.Context, uploadID string, req CompleteMultipartRequest) (ObjectMeta, error) {
	raw, ok, err := s.kv.Get(ctx, mpuPrefix+uploadID)
	if err != nil {
		return ObjectMeta{}, err
	}
	if !ok {
		return ObjectMeta{}, storage.ErrNotFound
	}
	var u MultipartUpload
	if err := json.Unmarshal(raw, &u); err != nil {
		return ObjectMeta{}, err
	}
	entries, _, err := s.kv.Scan(ctx, mpuPartPrefix+uploadID+"/", "", 10000)
	if err != nil {
		return ObjectMeta{}, err
	}
	byNum := make(map[int]MultipartPart, len(entries))
	for _, e := range entries {
		var p MultipartPart
		if err := json.Unmarshal(e.Value, &p); err == nil {
			byNum[p.PartNumber] = p
		}
	}

	var ordered []MultipartPart
	if len(req.Parts) > 0 {
		for _, want := range req.Parts {
			p, exists := byNum[want.PartNumber]
			if !exists {
				return ObjectMeta{}, fmt.Errorf("missing part %d", want.PartNumber)
			}
			ordered = append(ordered, p)
		}
	} else {
		nums := make([]int, 0, len(byNum))
		for n := range byNum {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		for _, n := range nums {
			ordered = append(ordered, byNum[n])
		}
	}

	// Zero-copy manifest stitch: compose part Blobs into one logical ObjectMeta!
	extents := make([]BlobExtent, 0, len(ordered))
	etagHasher := md5.New()
	var totalSize int64
	for _, p := range ordered {
		extents = append(extents, BlobExtent{
			BlobID:    p.BlobID,
			ClusterID: p.ClusterID,
			PoolID:    p.PoolID,
			Offset:    0,
			Length:    p.Size,
			ETag:      p.ETag,
		})
		totalSize += p.Size
		if rawMD5, err := hex.DecodeString(strings.Trim(p.ETag, `"`)); err == nil {
			_, _ = etagHasher.Write(rawMD5)
		} else {
			_, _ = etagHasher.Write([]byte(p.ETag))
		}
	}
	compositeETag := fmt.Sprintf("%s-%d", hex.EncodeToString(etagHasher.Sum(nil)), len(ordered))
	obj, err := s.PutObject(ctx, PutObjectRequest{
		Object: ObjectMeta{
			Bucket:       u.Bucket,
			Key:          u.Key,
			Size:         totalSize,
			ETag:         compositeETag,
			ContentType:  u.ContentType,
			UserMetadata: u.UserMetadata,
			Extents:      extents,
		},
	})
	if err != nil {
		return ObjectMeta{}, err
	}
	// Clean up MPU metadata (parts are now owned by the finalized object).
	for _, e := range entries {
		_ = s.kv.Delete(ctx, e.Key)
	}
	_ = s.kv.Delete(ctx, mpuPrefix+uploadID)
	return obj, nil
}

func (s *Service) AbortMultipart(ctx context.Context, uploadID string) error {
	if _, ok, err := s.kv.Get(ctx, mpuPrefix+uploadID); err != nil {
		return err
	} else if !ok {
		return storage.ErrNotFound
	}
	entries, _, err := s.kv.Scan(ctx, mpuPartPrefix+uploadID+"/", "", 10000)
	if err != nil {
		return err
	}
	for _, e := range entries {
		var p MultipartPart
		if err := json.Unmarshal(e.Value, &p); err == nil && p.BlobID != "" {
			_ = s.kv.Put(ctx, gcBlobPrefix+p.BlobID, []byte(p.BlobID))
		}
		_ = s.kv.Delete(ctx, e.Key)
	}
	return s.kv.Delete(ctx, mpuPrefix+uploadID)
}

func (s *Service) ListGCBlobs(ctx context.Context, limit int) ([]GCBatchEntry, error) {
	if limit <= 0 {
		limit = 64
	}
	entries, _, err := s.kv.Scan(ctx, gcBlobPrefix, "", limit)
	if err != nil {
		return nil, err
	}
	out := make([]GCBatchEntry, 0, len(entries))
	for _, e := range entries {
		var item GCBatchEntry
		if err := json.Unmarshal(e.Value, &item); err == nil && item.BlobID != "" {
			item.GCKey = e.Key
			out = append(out, item)
		} else {
			out = append(out, GCBatchEntry{GCKey: e.Key, BlobID: string(e.Value)})
		}
	}
	return out, nil
}

func (s *Service) AckGCBlob(ctx context.Context, gcKey string) error {
	return s.kv.Delete(ctx, gcKey)
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-meta"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())

	mux.HandleFunc("GET /v1/buckets", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListBuckets(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"buckets": list})
	})
	mux.HandleFunc("PUT /v1/buckets/{bucket}", func(w http.ResponseWriter, r *http.Request) {
		b, err := s.CreateBucket(r.Context(), r.PathValue("bucket"), r.Header.Get("X-FOS-Owner"))
		if errors.Is(err, storage.ErrConflict) {
			http.Error(w, "bucket already exists", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusCreated, b)
	})
	mux.HandleFunc("GET /v1/buckets/{bucket}", func(w http.ResponseWriter, r *http.Request) {
		b, ok, err := s.GetBucket(r.Context(), r.PathValue("bucket"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, b)
	})
	mux.HandleFunc("DELETE /v1/buckets/{bucket}", func(w http.ResponseWriter, r *http.Request) {
		err := s.DeleteBucket(r.Context(), r.PathValue("bucket"))
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, storage.ErrConflict) {
			http.Error(w, "bucket not empty", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /v1/objects", func(w http.ResponseWriter, r *http.Request) {
		var req PutObjectRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		obj, err := s.PutObject(r.Context(), req)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, storage.ErrConflict) {
			http.Error(w, "precondition failed", http.StatusPreconditionFailed)
			return
		}
		if errors.Is(err, storage.ErrQuotaExceeded) {
			http.Error(w, "bucket quota exceeded", http.StatusInsufficientStorage)
			return
		}
		if errors.Is(err, storage.ErrLocked) {
			http.Error(w, "object is locked (WORM)", http.StatusForbidden)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, obj)
	})
	mux.HandleFunc("GET /v1/objects/{bucket}/{key...}", func(w http.ResponseWriter, r *http.Request) {
		obj, ok, err := s.GetObject(r.Context(), r.PathValue("bucket"), r.PathValue("key"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, obj)
	})
	mux.HandleFunc("DELETE /v1/objects/{bucket}/{key...}", func(w http.ResponseWriter, r *http.Request) {
		_, err := s.DeleteObject(r.Context(), r.PathValue("bucket"), r.PathValue("key"))
		if errors.Is(err, storage.ErrLocked) {
			http.Error(w, "object is locked (WORM)", http.StatusForbidden)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/list/{bucket}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		maxKeys, _ := strconv.Atoi(q.Get("max-keys"))
		res, err := s.ListObjects(r.Context(), r.PathValue("bucket"), q.Get("prefix"), q.Get("delimiter"), q.Get("continuation-token"), maxKeys)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /v1/mpu/init", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Bucket       string            `json:"bucket"`
			Key          string            `json:"key"`
			ContentType  string            `json:"content_type"`
			UserMetadata map[string]string `json:"user_metadata"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		u, err := s.InitMultipart(r.Context(), body.Bucket, body.Key, body.ContentType, body.UserMetadata)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, u)
	})
	mux.HandleFunc("PUT /v1/mpu/{uploadID}/parts", func(w http.ResponseWriter, r *http.Request) {
		var p MultipartPart
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		err := s.PutPart(r.Context(), r.PathValue("uploadID"), p)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "upload not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /v1/mpu/{uploadID}/complete", func(w http.ResponseWriter, r *http.Request) {
		var req CompleteMultipartRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		obj, err := s.CompleteMultipart(r.Context(), r.PathValue("uploadID"), req)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "upload not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, obj)
	})
	mux.HandleFunc("DELETE /v1/mpu/{uploadID}", func(w http.ResponseWriter, r *http.Request) {
		err := s.AbortMultipart(r.Context(), r.PathValue("uploadID"))
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "upload not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /v1/gc/blobs", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items, err := s.ListGCBlobs(r.Context(), limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	mux.HandleFunc("POST /v1/gc/ack", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			GCKey string `json:"gc_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.GCKey == "" {
			http.Error(w, "gc_key required", http.StatusBadRequest)
			return
		}
		if err := s.AckGCBlob(r.Context(), body.GCKey); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	s.registerExtensions(mux)
	return auth.Wrap("", mux)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
