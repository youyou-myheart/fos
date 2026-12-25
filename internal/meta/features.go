package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/youyou-myheart/fos/pkg/storage"
)

// CORSRule defines an S3 Bucket CORS rule.
type CORSRule struct {
	AllowedOrigins []string `json:"allowed_origins"`
	AllowedMethods []string `json:"allowed_methods"`
	AllowedHeaders []string `json:"allowed_headers,omitempty"`
	ExposeHeaders  []string `json:"expose_headers,omitempty"`
	MaxAgeSeconds  int      `json:"max_age_seconds,omitempty"`
}

// ReplicationRule configures Cross-Region / Cross-Cluster Async Replication (CRR/SRR).
type ReplicationRule struct {
	ID             string `json:"id"`
	SourceBucket   string `json:"source_bucket"`
	Prefix         string `json:"prefix,omitempty"`
	DestGatewayURL string `json:"dest_gateway_url"`
	DestBucket     string `json:"dest_bucket"`
	Enabled        bool   `json:"enabled"`
}

// ChangeEvent is a durable, monotonically ordered mutation event consumed by fos-replicator.
type ChangeEvent struct {
	Seq          uint64     `json:"seq"`
	EventType    string     `json:"event_type"` // "PUT" | "DELETE"
	Bucket       string     `json:"bucket"`
	Key          string     `json:"key"`
	VersionID    string     `json:"version_id,omitempty"`
	Object       ObjectMeta `json:"object"`
	TimestampUTC string     `json:"timestamp_utc"`
}

func (s *Service) recordChangeEvent(ctx context.Context, eventType string, obj ObjectMeta) {
	seq := s.eventSeq.Add(1)
	ev := ChangeEvent{
		Seq:          seq,
		EventType:    eventType,
		Bucket:       obj.Bucket,
		Key:          obj.Key,
		VersionID:    obj.VersionID,
		Object:       obj,
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_ = s.kv.Put(ctx, fmt.Sprintf("%s%020d", eventPrefix, seq), raw)
}

func (s *Service) ListChangeEvents(ctx context.Context, afterSeq uint64, limit int) ([]ChangeEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 256
	}
	after := ""
	if afterSeq > 0 {
		after = fmt.Sprintf("%s%020d", eventPrefix, afterSeq)
	}
	entries, _, err := s.kv.Scan(ctx, eventPrefix, after, limit)
	if err != nil {
		return nil, err
	}
	out := make([]ChangeEvent, 0, len(entries))
	for _, e := range entries {
		var ev ChangeEvent
		if json.Unmarshal(e.Value, &ev) == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (s *Service) SetBucketCORS(ctx context.Context, bucket string, rules []CORSRule) (Bucket, error) {
	b, ok, err := s.GetBucket(ctx, bucket)
	if err != nil {
		return Bucket{}, err
	}
	if !ok {
		return Bucket{}, storage.ErrNotFound
	}
	b.CORS = rules
	raw, err := json.Marshal(b)
	if err != nil {
		return Bucket{}, err
	}
	if err := s.kv.Put(ctx, bucketPrefix+bucket, raw); err != nil {
		return Bucket{}, err
	}
	return b, nil
}

func (s *Service) SetObjectTags(ctx context.Context, bucket, key string, tags map[string]string) (ObjectMeta, error) {
	obj, ok, err := s.GetObject(ctx, bucket, key)
	if err != nil {
		return ObjectMeta{}, err
	}
	if !ok {
		return ObjectMeta{}, storage.ErrNotFound
	}
	obj.Tags = tags
	raw, err := json.Marshal(obj)
	if err != nil {
		return ObjectMeta{}, err
	}
	if err := s.kv.Put(ctx, objectKey(bucket, key), raw); err != nil {
		return ObjectMeta{}, err
	}
	return obj, nil
}

func (s *Service) PutReplicationRule(ctx context.Context, rule ReplicationRule) error {
	if rule.ID == "" || rule.SourceBucket == "" || rule.DestGatewayURL == "" || rule.DestBucket == "" {
		return errors.New("id, source_bucket, dest_gateway_url, dest_bucket required")
	}
	raw, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	return s.kv.Put(ctx, replicationPrefix+rule.ID, raw)
}

func (s *Service) ListReplicationRules(ctx context.Context) ([]ReplicationRule, error) {
	entries, _, err := s.kv.Scan(ctx, replicationPrefix, "", 256)
	if err != nil {
		return nil, err
	}
	out := make([]ReplicationRule, 0, len(entries))
	for _, e := range entries {
		var r ReplicationRule
		if json.Unmarshal(e.Value, &r) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Service) DeleteReplicationRule(ctx context.Context, id string) error {
	return s.kv.Delete(ctx, replicationPrefix+id)
}

func (s *Service) registerFeatureRoutes(mux *http.ServeMux) {
	// Distributed Lease / Leader Election API (Item 2)
	mux.HandleFunc("POST /v1/leases/acquire", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name     string `json:"name"`
			HolderID string `json:"holder_id"`
			TTLMs    int64  `json:"ttl_ms"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" || req.HolderID == "" {
			http.Error(w, "name and holder_id required", http.StatusBadRequest)
			return
		}
		ttl := time.Duration(req.TTLMs) * time.Millisecond
		if ttl <= 0 {
			ttl = 10 * time.Second
		}
		rec, acquired, err := s.elector.Acquire(r.Context(), req.Name, req.HolderID, ttl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acquired": acquired, "lease": rec})
	})
	mux.HandleFunc("POST /v1/leases/release", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name     string `json:"name"`
			HolderID string `json:"holder_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" || req.HolderID == "" {
			http.Error(w, "name and holder_id required", http.StatusBadRequest)
			return
		}
		released, err := s.elector.Release(r.Context(), req.Name, req.HolderID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"released": released})
	})
	mux.HandleFunc("GET /v1/leases/{name}", func(w http.ResponseWriter, r *http.Request) {
		rec, ok, err := s.elector.Current(r.Context(), r.PathValue("name"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "lease not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})

	// Bucket CORS API (Item 5)
	mux.HandleFunc("PUT /v1/buckets/{bucket}/cors", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Rules []CORSRule `json:"rules"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b, err := s.SetBucketCORS(r.Context(), r.PathValue("bucket"), body.Rules)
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
	mux.HandleFunc("DELETE /v1/buckets/{bucket}/cors", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.SetBucketCORS(r.Context(), r.PathValue("bucket"), nil); errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		} else if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// Object Tagging API (Item 5)
	mux.HandleFunc("PUT /v1/tags/{bucket}/{key...}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Tags map[string]string `json:"tags"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		obj, err := s.SetObjectTags(r.Context(), r.PathValue("bucket"), r.PathValue("key"), body.Tags)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "object not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"tags": obj.Tags})
	})
	mux.HandleFunc("GET /v1/tags/{bucket}/{key...}", func(w http.ResponseWriter, r *http.Request) {
		obj, ok, err := s.GetObject(r.Context(), r.PathValue("bucket"), r.PathValue("key"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "object not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"tags": obj.Tags})
	})
	mux.HandleFunc("DELETE /v1/tags/{bucket}/{key...}", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.SetObjectTags(r.Context(), r.PathValue("bucket"), r.PathValue("key"), nil); errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "object not found", http.StatusNotFound)
			return
		} else if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// Durable Change Events & Replication Rules API (Item 7)
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		events, err := s.ListChangeEvents(r.Context(), after, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
	})
	mux.HandleFunc("POST /v1/replications", func(w http.ResponseWriter, r *http.Request) {
		var rule ReplicationRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.PutReplicationRule(r.Context(), rule); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusCreated, rule)
	})
	mux.HandleFunc("GET /v1/replications", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListReplicationRules(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": list})
	})
	mux.HandleFunc("DELETE /v1/replications/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.DeleteReplicationRule(r.Context(), r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
