package meta

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/internal/cluster"
	"github.com/youyou-myheart/fos/pkg/storage"
)

// LifecycleRule defines automatic expiration, cold-EC tiering, and orphan MPU cleanup.
type LifecycleRule struct {
	ID                     string `json:"id"`
	Prefix                 string `json:"prefix,omitempty"`
	Enabled                bool   `json:"enabled"`
	ExpireDays             int    `json:"expire_days,omitempty"`
	TransitionDays         int    `json:"transition_days,omitempty"`
	TransitionStorageClass string `json:"transition_storage_class,omitempty"` // STANDARD_IA | GLACIER_EC
	AbortIncompleteMPUDays int    `json:"abort_incomplete_mpu_days,omitempty"`
}

type LifecycleConfig struct {
	Bucket string          `json:"bucket"`
	Rules  []LifecycleRule `json:"rules"`
}

// NotificationConfig configures async webhook event pushes for a bucket.
type NotificationConfig struct {
	Bucket     string   `json:"bucket"`
	WebhookURL string   `json:"webhook_url"`
	Events     []string `json:"events,omitempty"` // empty = all events
}

type BatchDeleteRequest struct {
	Bucket string `json:"bucket"`
	Items  []struct {
		Key       string `json:"key"`
		VersionID string `json:"version_id,omitempty"`
	} `json:"items"`
}

type BatchDeleteResult struct {
	Deleted []struct {
		Key       string `json:"key"`
		VersionID string `json:"version_id,omitempty"`
	} `json:"deleted"`
	Errors []struct {
		Key     string `json:"key"`
		Message string `json:"message"`
	} `json:"errors,omitempty"`
}

type RewriteExtentsRequest struct {
	Bucket       string       `json:"bucket"`
	Key          string       `json:"key"`
	ExpectedETag string       `json:"expected_etag"`
	NewExtents   []BlobExtent `json:"new_extents"`
	StorageClass string       `json:"storage_class,omitempty"`
}

func isObjectLocked(obj ObjectMeta) bool {
	if obj.RetainUntil == "" {
		return false
	}
	until, err := time.Parse(time.RFC3339, obj.RetainUntil)
	if err != nil {
		return false
	}
	return time.Now().UTC().Before(until)
}

func (s *Service) SetBucketQuota(ctx context.Context, bucket string, maxBytes, maxObjects int64) (Bucket, error) {
	b, ok, err := s.GetBucket(ctx, bucket)
	if err != nil {
		return Bucket{}, err
	}
	if !ok {
		return Bucket{}, storage.ErrNotFound
	}
	b.Quota.MaxBytes = maxBytes
	b.Quota.MaxObjects = maxObjects
	raw, err := json.Marshal(b)
	if err != nil {
		return Bucket{}, err
	}
	if err := s.kv.Put(ctx, bucketPrefix+bucket, raw); err != nil {
		return Bucket{}, err
	}
	return b, nil
}

func versionKey(bucket, key, versionID string) string {
	return versionPrefix + bucket + "/" + key + "/" + versionID
}

// SetBucketVersioning enables or suspends versioning on a bucket.
func (s *Service) SetBucketVersioning(ctx context.Context, bucket, status string) (Bucket, error) {
	if status != "Enabled" && status != "Suspended" && status != "" {
		return Bucket{}, errors.New("versioning status must be Enabled or Suspended")
	}
	b, ok, err := s.GetBucket(ctx, bucket)
	if err != nil {
		return Bucket{}, err
	}
	if !ok {
		return Bucket{}, storage.ErrNotFound
	}
	b.Versioning = status
	raw, err := json.Marshal(b)
	if err != nil {
		return Bucket{}, err
	}
	if err := s.kv.Put(ctx, bucketPrefix+bucket, raw); err != nil {
		return Bucket{}, err
	}
	return b, nil
}

func (s *Service) GetObjectVersion(ctx context.Context, bucket, key, versionID string) (ObjectMeta, bool, error) {
	if versionID == "" {
		return s.GetObject(ctx, bucket, key)
	}
	raw, ok, err := s.kv.Get(ctx, versionKey(bucket, key, versionID))
	if err != nil || !ok {
		return ObjectMeta{}, ok, err
	}
	var obj ObjectMeta
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ObjectMeta{}, false, err
	}
	return obj, true, nil
}

func (s *Service) DeleteObjectVersion(ctx context.Context, bucket, key, versionID string) (bool, error) {
	if versionID == "" {
		return s.DeleteObject(ctx, bucket, key)
	}
	obj, ok, err := s.GetObjectVersion(ctx, bucket, key, versionID)
	if err != nil || !ok {
		return false, err
	}
	if err := s.kv.Delete(ctx, versionKey(bucket, key, versionID)); err != nil {
		return false, err
	}
	if !obj.IsDeleteMarker {
		s.enqueueGCBlobs(ctx, obj.Extents)
	}
	// If this was the current head, promote the next latest surviving version or delete head.
	if headRaw, headOK, _ := s.kv.Get(ctx, objectKey(bucket, key)); headOK {
		var head ObjectMeta
		if json.Unmarshal(headRaw, &head) == nil && head.VersionID == versionID {
			entries, _, _ := s.kv.Scan(ctx, versionPrefix+bucket+"/"+key+"/", "", 1000)
			if len(entries) == 0 {
				_ = s.kv.Delete(ctx, objectKey(bucket, key))
			} else {
				_ = s.kv.Put(ctx, objectKey(bucket, key), entries[len(entries)-1].Value)
			}
		}
	}
	return true, nil
}

func (s *Service) ListObjectVersions(ctx context.Context, bucket, prefix string, maxKeys int) ([]ObjectMeta, error) {
	if _, ok, err := s.GetBucket(ctx, bucket); err != nil {
		return nil, err
	} else if !ok {
		return nil, storage.ErrNotFound
	}
	if maxKeys <= 0 || maxKeys > 1000 {
		maxKeys = 1000
	}
	entries, _, err := s.kv.Scan(ctx, versionPrefix+bucket+"/"+prefix, "", maxKeys)
	if err != nil {
		return nil, err
	}
	out := make([]ObjectMeta, 0, len(entries))
	for _, e := range entries {
		var obj ObjectMeta
		if json.Unmarshal(e.Value, &obj) == nil {
			out = append(out, obj)
		}
	}
	return out, nil
}

func (s *Service) BatchDelete(ctx context.Context, req BatchDeleteRequest) (BatchDeleteResult, error) {
	var res BatchDeleteResult
	for _, item := range req.Items {
		var err error
		if item.VersionID != "" {
			_, err = s.DeleteObjectVersion(ctx, req.Bucket, item.Key, item.VersionID)
		} else {
			_, err = s.DeleteObject(ctx, req.Bucket, item.Key)
		}
		if err != nil {
			res.Errors = append(res.Errors, struct {
				Key     string `json:"key"`
				Message string `json:"message"`
			}{Key: item.Key, Message: err.Error()})
			continue
		}
		res.Deleted = append(res.Deleted, struct {
			Key       string `json:"key"`
			VersionID string `json:"version_id,omitempty"`
		}{Key: item.Key, VersionID: item.VersionID})
	}
	return res, nil
}

// --- Lifecycle Management ---

func (s *Service) PutLifecycle(ctx context.Context, cfg LifecycleConfig) error {
	if _, ok, err := s.GetBucket(ctx, cfg.Bucket); err != nil {
		return err
	} else if !ok {
		return storage.ErrNotFound
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.kv.Put(ctx, lifecyclePrefix+cfg.Bucket, raw)
}

func (s *Service) GetLifecycle(ctx context.Context, bucket string) (LifecycleConfig, bool, error) {
	raw, ok, err := s.kv.Get(ctx, lifecyclePrefix+bucket)
	if err != nil || !ok {
		return LifecycleConfig{}, ok, err
	}
	var cfg LifecycleConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return LifecycleConfig{}, false, err
	}
	return cfg, true, nil
}

func (s *Service) DeleteLifecycle(ctx context.Context, bucket string) error {
	return s.kv.Delete(ctx, lifecyclePrefix+bucket)
}

func (s *Service) ListAllLifecycles(ctx context.Context) ([]LifecycleConfig, error) {
	entries, _, err := s.kv.Scan(ctx, lifecyclePrefix, "", 1000)
	if err != nil {
		return nil, err
	}
	out := make([]LifecycleConfig, 0, len(entries))
	for _, e := range entries {
		var cfg LifecycleConfig
		if json.Unmarshal(e.Value, &cfg) == nil {
			out = append(out, cfg)
		}
	}
	return out, nil
}

// ListStaleMPUs returns incomplete multipart uploads older than maxAge.
func (s *Service) ListStaleMPUs(ctx context.Context, maxAge time.Duration, limit int) ([]MultipartUpload, error) {
	if limit <= 0 {
		limit = 256
	}
	entries, _, err := s.kv.Scan(ctx, mpuPrefix, "", limit)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-maxAge).Unix()
	var out []MultipartUpload
	for _, e := range entries {
		var u MultipartUpload
		if json.Unmarshal(e.Value, &u) == nil && u.CreatedAt <= cutoff {
			out = append(out, u)
		}
	}
	return out, nil
}

// --- Bucket Event Notifications ---

func (s *Service) PutNotification(ctx context.Context, cfg NotificationConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.kv.Put(ctx, notificationPrefix+cfg.Bucket, raw)
}

func (s *Service) GetNotification(ctx context.Context, bucket string) (NotificationConfig, bool, error) {
	raw, ok, err := s.kv.Get(ctx, notificationPrefix+bucket)
	if err != nil || !ok {
		return NotificationConfig{}, ok, err
	}
	var cfg NotificationConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return NotificationConfig{}, false, err
	}
	return cfg, true, nil
}

func (s *Service) emitEvent(ctx context.Context, bucket, eventName string, obj ObjectMeta) {
	cfg, ok, err := s.GetNotification(ctx, bucket)
	if err != nil || !ok || cfg.WebhookURL == "" {
		return
	}
	if len(cfg.Events) > 0 {
		matched := false
		for _, ev := range cfg.Events {
			if ev == eventName || ev == "*" {
				matched = true
				break
			}
		}
		if !matched {
			return
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"event":      eventName,
		"bucket":     bucket,
		"key":        obj.Key,
		"version_id": obj.VersionID,
		"size":       obj.Size,
		"etag":       obj.ETag,
		"timestamp":  time.Now().UTC().Format(time.RFC3339),
	})
	go func() {
		req, err := http.NewRequest(http.MethodPost, cfg.WebhookURL, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.notifyHTTP.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
}

// --- Atomic Extent Rewrite (for Rebalancing, Cold-EC Tiering, and Pack Compaction) ---

func (s *Service) RewriteObjectExtents(ctx context.Context, req RewriteExtentsRequest) (ObjectMeta, error) {
	k := objectKey(req.Bucket, req.Key)
	prevRaw, ok, err := s.kv.Get(ctx, k)
	if err != nil {
		return ObjectMeta{}, err
	}
	if !ok {
		return ObjectMeta{}, storage.ErrNotFound
	}
	var obj ObjectMeta
	if err := json.Unmarshal(prevRaw, &obj); err != nil {
		return ObjectMeta{}, err
	}
	if req.ExpectedETag != "" && strings.Trim(obj.ETag, `"`) != strings.Trim(req.ExpectedETag, `"`) {
		return ObjectMeta{}, storage.ErrConflict
	}
	oldExtents := obj.Extents
	obj.Extents = req.NewExtents
	if req.StorageClass != "" {
		obj.StorageClass = cluster.NormalizeStorageClass(req.StorageClass)
	}
	nextRaw, err := json.Marshal(obj)
	if err != nil {
		return ObjectMeta{}, err
	}
	if err := s.kv.CompareAndSwap(ctx, k, prevRaw, nextRaw); err != nil {
		return ObjectMeta{}, err
	}
	s.enqueueGCBlobs(ctx, oldExtents)
	s.metrics.Counter("fos_meta_objects_rewritten_total").Add(1)
	return obj, nil
}

// ListObjectsByBlob returns all live objects referencing a specific BlobID
// (used by fos-gc closed-loop Pack Blob compaction).
func (s *Service) ListObjectsByBlob(ctx context.Context, blobID string, limit int) ([]ObjectMeta, error) {
	if limit <= 0 {
		limit = 500
	}
	entries, _, err := s.kv.Scan(ctx, objectPrefix, "", 1000)
	if err != nil {
		return nil, err
	}
	var out []ObjectMeta
	for _, e := range entries {
		var obj ObjectMeta
		if json.Unmarshal(e.Value, &obj) != nil || obj.IsDeleteMarker {
			continue
		}
		for _, ext := range obj.Extents {
			if ext.BlobID == blobID {
				out = append(out, obj)
				break
			}
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// ListObjectsInPool returns objects that have at least one extent stored in poolID
// (or matching storageClass when poolID == ""). Used by fos-rebalancer & tiering.
func (s *Service) ListObjectsByPool(ctx context.Context, poolID, storageClass string, limit int) ([]ObjectMeta, error) {
	if limit <= 0 {
		limit = 256
	}
	entries, _, err := s.kv.Scan(ctx, objectPrefix, "", 1000)
	if err != nil {
		return nil, err
	}
	wantClass := ""
	if storageClass != "" {
		wantClass = cluster.NormalizeStorageClass(storageClass)
	}
	var out []ObjectMeta
	for _, e := range entries {
		var obj ObjectMeta
		if json.Unmarshal(e.Value, &obj) != nil || obj.IsDeleteMarker {
			continue
		}
		if wantClass != "" && cluster.NormalizeStorageClass(obj.StorageClass) != wantClass {
			continue
		}
		if poolID != "" {
			matched := false
			for _, ext := range obj.Extents {
				ep := ext.PoolID
				if ep == "" {
					ep = cluster.DefaultPoolID
				}
				if ep == poolID {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, obj)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// --- Multi-FStore Cluster & Multi-Pool Catalog ---

func (s *Service) PutCluster(ctx context.Context, cfg cluster.ClusterConfig) error {
	if cfg.ID == "" {
		return errors.New("cluster id required")
	}
	cfg.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.kv.Put(ctx, clusterPrefix+cfg.ID, raw)
}

func (s *Service) ListClusters(ctx context.Context) ([]cluster.ClusterConfig, error) {
	entries, _, err := s.kv.Scan(ctx, clusterPrefix, "", 1000)
	if err != nil {
		return nil, err
	}
	out := make([]cluster.ClusterConfig, 0, len(entries))
	for _, e := range entries {
		var c cluster.ClusterConfig
		if json.Unmarshal(e.Value, &c) == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Service) PutPool(ctx context.Context, cfg cluster.PoolConfig) error {
	if cfg.ID == "" {
		return errors.New("pool id required")
	}
	if cfg.ClusterID == "" {
		cfg.ClusterID = cluster.DefaultClusterID
	}
	cfg.StorageClass = cluster.NormalizeStorageClass(cfg.StorageClass)
	if cfg.Weight <= 0 {
		cfg.Weight = 100
	}
	if cfg.MaxUsedPercent <= 0 {
		cfg.MaxUsedPercent = 90.0
	}
	cfg.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.kv.Put(ctx, poolPrefix+cfg.ID, raw)
}

func (s *Service) ListPools(ctx context.Context) ([]cluster.PoolConfig, error) {
	entries, _, err := s.kv.Scan(ctx, poolPrefix, "", 1000)
	if err != nil {
		return nil, err
	}
	out := make([]cluster.PoolConfig, 0, len(entries))
	for _, e := range entries {
		var p cluster.PoolConfig
		if json.Unmarshal(e.Value, &p) == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Service) UpdatePoolMetrics(ctx context.Context, poolID string, m cluster.PoolMetrics) error {
	raw, ok, err := s.kv.Get(ctx, poolPrefix+poolID)
	if err != nil {
		return err
	}
	if !ok {
		return storage.ErrNotFound
	}
	var p cluster.PoolConfig
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	p.Metrics = m
	p.UpdatedAt = time.Now().Unix()
	next, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.kv.Put(ctx, poolPrefix+poolID, next)
}

func (s *Service) SelectPool(ctx context.Context, storageClass string, sizeBytes int64, exclude map[string]bool) (cluster.PoolConfig, error) {
	pools, err := s.ListPools(ctx)
	if err != nil {
		return cluster.PoolConfig{}, err
	}
	if len(pools) == 0 {
		return cluster.PoolConfig{
			ID:           cluster.DefaultPoolID,
			ClusterID:    cluster.DefaultClusterID,
			StorageClass: cluster.NormalizeStorageClass(storageClass),
			Healthy:      true,
			Weight:       100,
		}, nil
	}
	return cluster.SelectPool(pools, storageClass, sizeBytes, exclude)
}

// registerExtensions mounts all P0/P1 & multi-cluster/pool HTTP endpoints on fos-meta.
func (s *Service) registerExtensions(mux *http.ServeMux) {
	// Bucket Quota
	mux.HandleFunc("PUT /v1/buckets/{bucket}/quota", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxBytes   int64 `json:"max_bytes"`
			MaxObjects int64 `json:"max_objects"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b, err := s.SetBucketQuota(r.Context(), r.PathValue("bucket"), body.MaxBytes, body.MaxObjects)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, b)
	})
	mux.HandleFunc("GET /v1/buckets/{bucket}/quota", func(w http.ResponseWriter, r *http.Request) {
		b, ok, err := s.GetBucket(r.Context(), r.PathValue("bucket"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, b.Quota)
	})

	// Versioning
	mux.HandleFunc("PUT /v1/buckets/{bucket}/versioning", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Status string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b, err := s.SetBucketVersioning(r.Context(), r.PathValue("bucket"), body.Status)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, b)
	})
	mux.HandleFunc("GET /v1/versions/{bucket}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		maxKeys, _ := strconv.Atoi(q.Get("max-keys"))
		list, err := s.ListObjectVersions(r.Context(), r.PathValue("bucket"), q.Get("prefix"), maxKeys)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"versions": list})
	})
	mux.HandleFunc("GET /v1/version-object/{bucket}/{key...}", func(w http.ResponseWriter, r *http.Request) {
		vid := r.URL.Query().Get("versionId")
		obj, ok, err := s.GetObjectVersion(r.Context(), r.PathValue("bucket"), r.PathValue("key"), vid)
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
	mux.HandleFunc("DELETE /v1/version-object/{bucket}/{key...}", func(w http.ResponseWriter, r *http.Request) {
		vid := r.URL.Query().Get("versionId")
		_, err := s.DeleteObjectVersion(r.Context(), r.PathValue("bucket"), r.PathValue("key"), vid)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// Batch Delete
	mux.HandleFunc("POST /v1/objects/batch-delete", func(w http.ResponseWriter, r *http.Request) {
		var req BatchDeleteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := s.BatchDelete(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// Lifecycle
	mux.HandleFunc("PUT /v1/buckets/{bucket}/lifecycle", func(w http.ResponseWriter, r *http.Request) {
		var cfg LifecycleConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cfg.Bucket = r.PathValue("bucket")
		if err := s.PutLifecycle(r.Context(), cfg); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				http.Error(w, "bucket not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("GET /v1/buckets/{bucket}/lifecycle", func(w http.ResponseWriter, r *http.Request) {
		cfg, ok, err := s.GetLifecycle(r.Context(), r.PathValue("bucket"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("DELETE /v1/buckets/{bucket}/lifecycle", func(w http.ResponseWriter, r *http.Request) {
		_ = s.DeleteLifecycle(r.Context(), r.PathValue("bucket"))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/lifecycles", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListAllLifecycles(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"lifecycles": list})
	})

	// Notifications
	mux.HandleFunc("PUT /v1/buckets/{bucket}/notifications", func(w http.ResponseWriter, r *http.Request) {
		var cfg NotificationConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cfg.Bucket = r.PathValue("bucket")
		if err := s.PutNotification(r.Context(), cfg); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("GET /v1/buckets/{bucket}/notifications", func(w http.ResponseWriter, r *http.Request) {
		cfg, ok, err := s.GetNotification(r.Context(), r.PathValue("bucket"))
		if err != nil || !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	})

	// Atomic extent rewrite & pool object listing (for rebalancer, tiering, compaction)
	mux.HandleFunc("POST /v1/objects/rewrite-extents", func(w http.ResponseWriter, r *http.Request) {
		var req RewriteExtentsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		obj, err := s.RewriteObjectExtents(r.Context(), req)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, storage.ErrConflict) {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, obj)
	})
	mux.HandleFunc("GET /v1/objects-by-blob", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		objs, err := s.ListObjectsByBlob(r.Context(), q.Get("blob_id"), limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"objects": objs})
	})
	mux.HandleFunc("GET /v1/objects-by-pool", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		objs, err := s.ListObjectsByPool(r.Context(), q.Get("pool"), q.Get("storage_class"), limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"objects": objs})
	})
	mux.HandleFunc("GET /v1/mpu/stale", func(w http.ResponseWriter, r *http.Request) {
		sec, _ := strconv.ParseInt(r.URL.Query().Get("max_age_sec"), 10, 64)
		if sec <= 0 {
			sec = 86400
		}
		list, err := s.ListStaleMPUs(r.Context(), time.Duration(sec)*time.Second, 256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"uploads": list})
	})

	// Multi-FStore Cluster & Multi-Pool Catalog
	mux.HandleFunc("POST /v1/clusters", func(w http.ResponseWriter, r *http.Request) {
		var cfg cluster.ClusterConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.PutCluster(r.Context(), cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("GET /v1/clusters", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListClusters(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"clusters": list})
	})
	mux.HandleFunc("POST /v1/pools", func(w http.ResponseWriter, r *http.Request) {
		var cfg cluster.PoolConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.PutPool(r.Context(), cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("GET /v1/pools", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListPools(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"pools": list})
	})
	mux.HandleFunc("POST /v1/pools/{id}/metrics", func(w http.ResponseWriter, r *http.Request) {
		var m cluster.PoolMetrics
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.UpdatePoolMetrics(r.Context(), r.PathValue("id"), m); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				http.Error(w, "pool not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /v1/pools/select", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		sizeBytes, _ := strconv.ParseInt(q.Get("size"), 10, 64)
		var exclude map[string]bool
		if ex := q.Get("exclude"); ex != "" {
			exclude = make(map[string]bool)
			for _, id := range strings.Split(ex, ",") {
				if id != "" {
					exclude[id] = true
				}
			}
		}
		picked, err := s.SelectPool(r.Context(), q.Get("storage_class"), sizeBytes, exclude)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, picked)
	})
	s.registerFeatureRoutes(mux)
}
