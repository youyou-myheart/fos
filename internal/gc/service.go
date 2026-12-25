package gc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/lease"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/qos"
)

type RunSummary struct {
	Scanned        int   `json:"scanned"`
	Deleted        int   `json:"deleted"`
	PackedDeadAck  int   `json:"packed_dead_ack"`
	DeadPackBytes  int64 `json:"dead_pack_bytes"`
	CompactedPacks int   `json:"compacted_packs"`
	RewrittenObjs  int   `json:"rewritten_objects"`
	ExpiredObjects int   `json:"expired_objects"`
	AbortedMPUs    int   `json:"aborted_mpus"`
	SkippedStandby bool  `json:"skipped_standby,omitempty"`
	Errors         int   `json:"errors"`
}

// Service implements the fos-gc background garbage collection & lifecycle
// expiration microservice, throttled under P3 QoS priority so foreground S3
// latency is never impacted.
type Service struct {
	metaURL     string
	dataURL     string
	client      *http.Client
	qos         *qos.Scheduler
	metrics     *metrics.Registry
	leaseClient *lease.MetaClient
	holderID    string
	leaseTTL    time.Duration
}

func New(metaURL, dataURL string) *Service {
	reg := metrics.New("fos-gc")
	cl := auth.NewClient(15*time.Second, nil)
	return &Service{
		metaURL:     strings.TrimRight(metaURL, "/"),
		dataURL:     strings.TrimRight(dataURL, "/"),
		client:      cl,
		qos:         qos.New(qos.Config{MaxConcurrent: 16, MaxBackground: 4}, reg),
		metrics:     reg,
		leaseClient: lease.NewMetaClient(metaURL, cl),
	}
}

// EnableLeaderElection enables Active-Standby HA coordination via fos-meta distributed leases.
func (s *Service) EnableLeaderElection(holderID string, ttl time.Duration) {
	s.holderID = holderID
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	s.leaseTTL = ttl
}

func (s *Service) tryAcquireLeadership(ctx context.Context) (bool, error) {
	if s.holderID == "" || s.leaseClient == nil {
		return true, nil
	}
	_, ok, err := s.leaseClient.Acquire(ctx, "fos-gc-leader", s.holderID, s.leaseTTL)
	if err != nil {
		return false, err
	}
	if !ok {
		s.metrics.Counter("fos_gc_standby_skips_total").Add(1)
	}
	return ok, nil
}

func (s *Service) QoS() *qos.Scheduler { return s.qos }

func (s *Service) RunOnce(ctx context.Context, limit int) (RunSummary, error) {
	if isLeader, err := s.tryAcquireLeadership(ctx); err != nil {
		return RunSummary{}, err
	} else if !isLeader {
		return RunSummary{SkippedStandby: true}, nil
	}
	if limit <= 0 {
		limit = 64
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/gc/blobs?limit=%d", s.metaURL, limit), nil)
	if err != nil {
		return RunSummary{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return RunSummary{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return RunSummary{}, fmt.Errorf("fos-meta gc list failed: %d", resp.StatusCode)
	}
	var payload struct {
		Items []meta.GCBatchEntry `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return RunSummary{}, err
	}
	summary := RunSummary{Scanned: len(payload.Items)}
	for _, item := range payload.Items {
		release, qerr := s.qos.Acquire(ctx, qos.PriorityBackground, item.DeadBytes)
		if qerr != nil {
			summary.Errors++
			break
		}
		if !item.Packed {
			u := fmt.Sprintf("%s/v1/blobs/%s", s.dataURL, url.PathEscape(item.BlobID))
			if item.PoolID != "" {
				u += "?pool=" + url.QueryEscape(item.PoolID)
			}
			dreq, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
			if err != nil {
				release()
				summary.Errors++
				continue
			}
			dreq.Header.Set("X-Fos-Priority", "p3")
			dresp, err := s.client.Do(dreq)
			if err != nil {
				release()
				summary.Errors++
				continue
			}
			_ = dresp.Body.Close()
			if dresp.StatusCode != http.StatusNoContent && dresp.StatusCode != http.StatusNotFound {
				release()
				summary.Errors++
				continue
			}
		} else {
			summary.PackedDeadAck++
			summary.DeadPackBytes += item.DeadBytes
		}

		ackBody, _ := json.Marshal(map[string]string{"gc_key": item.GCKey})
		areq, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.metaURL+"/v1/gc/ack", bytes.NewReader(ackBody))
		areq.Header.Set("Content-Type", "application/json")
		aresp, err := s.client.Do(areq)
		release()
		if err != nil {
			summary.Errors++
			continue
		}
		_ = aresp.Body.Close()
		if aresp.StatusCode != http.StatusOK {
			summary.Errors++
			continue
		}
		summary.Deleted++
		s.metrics.Counter("fos_gc_blobs_reclaimed_total").Add(1)
	}
	s.metrics.Counter("fos_gc_runs_total").Add(1)
	return summary, nil
}

// RunLifecycleOnce evaluates bucket lifecycle expiration rules and aborts stale MPUs.
func (s *Service) RunLifecycleOnce(ctx context.Context, now time.Time) (RunSummary, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.metaURL+"/v1/lifecycles", nil)
	if err != nil {
		return RunSummary{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return RunSummary{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return RunSummary{}, fmt.Errorf("fos-meta lifecycles failed: %d", resp.StatusCode)
	}
	var lcPayload struct {
		Lifecycles []meta.LifecycleConfig `json:"lifecycles"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&lcPayload); err != nil {
		return RunSummary{}, err
	}
	var summary RunSummary
	for _, cfg := range lcPayload.Lifecycles {
		for _, rule := range cfg.Rules {
			if !rule.Enabled {
				continue
			}
			if rule.ExpireDays > 0 {
				listURL := fmt.Sprintf("%s/v1/list/%s?prefix=%s&max-keys=500",
					s.metaURL, url.PathEscape(cfg.Bucket), url.QueryEscape(rule.Prefix))
				lreq, _ := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
				lresp, lerr := s.client.Do(lreq)
				if lerr != nil {
					summary.Errors++
					continue
				}
				var listed meta.ListObjectsResponse
				_ = json.NewDecoder(lresp.Body).Decode(&listed)
				_ = lresp.Body.Close()

				cutoff := now.Add(-time.Duration(rule.ExpireDays) * 24 * time.Hour)
				for _, obj := range listed.Objects {
					lm, perr := time.Parse(time.RFC3339, obj.LastModified)
					if perr != nil || lm.After(cutoff) {
						continue
					}
					release, qerr := s.qos.Acquire(ctx, qos.PriorityBackground, 0)
					if qerr != nil {
						summary.Errors++
						break
					}
					delURL := fmt.Sprintf("%s/v1/objects/%s/%s", s.metaURL, url.PathEscape(cfg.Bucket), obj.Key)
					dreq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
					dresp, derr := s.client.Do(dreq)
					release()
					if derr != nil {
						summary.Errors++
						continue
					}
					_ = dresp.Body.Close()
					summary.ExpiredObjects++
					s.metrics.Counter("fos_gc_lifecycle_expired_total").Add(1)
				}
			}
			if rule.AbortIncompleteMPUDays > 0 {
				sec := int64(rule.AbortIncompleteMPUDays) * 86400
				mreq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/mpu/stale?max_age_sec=%d", s.metaURL, sec), nil)
				mresp, merr := s.client.Do(mreq)
				if merr != nil {
					summary.Errors++
					continue
				}
				var stale struct {
					Uploads []meta.MultipartUpload `json:"uploads"`
				}
				_ = json.NewDecoder(mresp.Body).Decode(&stale)
				_ = mresp.Body.Close()
				for _, u := range stale.Uploads {
					if u.Bucket != cfg.Bucket || !strings.HasPrefix(u.Key, rule.Prefix) {
						continue
					}
					areq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, s.metaURL+"/v1/mpu/"+url.PathEscape(u.UploadID), nil)
					aresp, aerr := s.client.Do(areq)
					if aerr == nil {
						_ = aresp.Body.Close()
						summary.AbortedMPUs++
						s.metrics.Counter("fos_gc_stale_mpus_aborted_total").Add(1)
					}
				}
			}
		}
	}
	return summary, nil
}

// RunPackCompactionOnce finds fragmented Pack Blobs with dead bytes >= minDeadBytes,
// copies all surviving objects into fresh blobs via fos-data under P3 QoS,
// atomically swaps their extents in fos-meta (CAS on ETag), deletes the old
// fragmented Pack Blob, and acks the dead-extent GC markers.
func (s *Service) RunPackCompactionOnce(ctx context.Context, minDeadBytes int64) (RunSummary, error) {
	if minDeadBytes <= 0 {
		minDeadBytes = 1
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.metaURL+"/v1/gc/blobs?limit=512", nil)
	if err != nil {
		return RunSummary{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return RunSummary{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return RunSummary{}, fmt.Errorf("fos-meta gc list failed: %d", resp.StatusCode)
	}
	var payload struct {
		Items []meta.GCBatchEntry `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return RunSummary{}, err
	}

	type packGroup struct {
		poolID    string
		blobID    string
		deadBytes int64
		gcKeys    []string
	}
	packs := make(map[string]*packGroup)
	for _, it := range payload.Items {
		if !it.Packed || it.BlobID == "" {
			continue
		}
		k := it.PoolID + "/" + it.BlobID
		pg := packs[k]
		if pg == nil {
			pg = &packGroup{poolID: it.PoolID, blobID: it.BlobID}
			packs[k] = pg
		}
		pg.deadBytes += it.DeadBytes
		pg.gcKeys = append(pg.gcKeys, it.GCKey)
	}

	var summary RunSummary
	for _, pg := range packs {
		if pg.deadBytes < minDeadBytes {
			continue
		}
		// 1. Fetch all surviving objects referencing this Pack Blob.
		lreq, _ := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("%s/v1/objects-by-blob?blob_id=%s", s.metaURL, url.QueryEscape(pg.blobID)), nil)
		lresp, lerr := s.client.Do(lreq)
		if lerr != nil {
			summary.Errors++
			continue
		}
		var live struct {
			Objects []meta.ObjectMeta `json:"objects"`
		}
		_ = json.NewDecoder(lresp.Body).Decode(&live)
		_ = lresp.Body.Close()

		// 2. Rewrite each surviving object into a fresh packed/standalone blob under P3 QoS.
		allRewritten := true
		for _, obj := range live.Objects {
			release, qerr := s.qos.Acquire(ctx, qos.PriorityBackground, obj.Size)
			if qerr != nil {
				allRewritten = false
				summary.Errors++
				break
			}
			newExtents := make([]meta.BlobExtent, 0, len(obj.Extents))
			okObj := true
			for _, ext := range obj.Extents {
				if ext.BlobID != pg.blobID {
					newExtents = append(newExtents, ext)
					continue
				}
				copyReq, _ := json.Marshal(map[string]any{
					"source_pool":    ext.PoolID,
					"source_blob_id": ext.BlobID,
					"source_offset":  ext.Offset,
					"length":         ext.Length,
					"target_pool":    ext.PoolID,
				})
				creq, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.dataURL+"/v1/blobs/copy", bytes.NewReader(copyReq))
				creq.Header.Set("Content-Type", "application/json")
				creq.Header.Set("X-Fos-Priority", "p3")
				cresp, cerr := s.client.Do(creq)
				if cerr != nil || cresp.StatusCode >= 300 {
					if cresp != nil {
						_ = cresp.Body.Close()
					}
					okObj = false
					break
				}
				var copied struct {
					ID     string `json:"id"`
					PoolID string `json:"pool_id"`
					Size   int64  `json:"size"`
					ETag   string `json:"etag"`
				}
				_ = json.NewDecoder(cresp.Body).Decode(&copied)
				_ = cresp.Body.Close()
				newExtents = append(newExtents, meta.BlobExtent{
					BlobID:    copied.ID,
					ClusterID: ext.ClusterID,
					PoolID:    copied.PoolID,
					Offset:    0,
					Length:    copied.Size,
					ETag:      copied.ETag,
				})
			}
			release()
			if !okObj {
				allRewritten = false
				summary.Errors++
				continue
			}
			rwBody, _ := json.Marshal(meta.RewriteExtentsRequest{
				Bucket:       obj.Bucket,
				Key:          obj.Key,
				ExpectedETag: obj.ETag,
				NewExtents:   newExtents,
				StorageClass: obj.StorageClass,
			})
			rreq, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.metaURL+"/v1/objects/rewrite-extents", bytes.NewReader(rwBody))
			rreq.Header.Set("Content-Type", "application/json")
			rresp, rerr := s.client.Do(rreq)
			if rerr != nil || rresp.StatusCode != http.StatusOK {
				if rresp != nil {
					_ = rresp.Body.Close()
				}
				allRewritten = false
				summary.Errors++
				continue
			}
			_ = rresp.Body.Close()
			summary.RewrittenObjs++
		}
		if !allRewritten {
			continue
		}

		// 3. Physically delete the old fragmented Pack Blob and ack its dead GC markers!
		delURL := fmt.Sprintf("%s/v1/blobs/%s", s.dataURL, url.PathEscape(pg.blobID))
		if pg.poolID != "" {
			delURL += "?pool=" + url.QueryEscape(pg.poolID)
		}
		dreq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
		dreq.Header.Set("X-Fos-Priority", "p3")
		dresp, derr := s.client.Do(dreq)
		if derr != nil {
			summary.Errors++
			continue
		}
		_ = dresp.Body.Close()

		for _, gk := range pg.gcKeys {
			ackBody, _ := json.Marshal(map[string]string{"gc_key": gk})
			areq, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.metaURL+"/v1/gc/ack", bytes.NewReader(ackBody))
			areq.Header.Set("Content-Type", "application/json")
			if aresp, aerr := s.client.Do(areq); aerr == nil {
				_ = aresp.Body.Close()
			}
		}
		summary.CompactedPacks++
		summary.DeadPackBytes += pg.deadBytes
		s.metrics.Counter("fos_gc_packs_compacted_total").Add(1)
	}
	return summary, nil
}

func (s *Service) StartLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.RunOnce(ctx, 64)
				_, _ = s.RunLifecycleOnce(ctx, time.Now().UTC())
			}
		}
	}()
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-gc"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())
	s.qos.RegisterHTTP(mux)

	mux.HandleFunc("POST /v1/run-once", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.RunOnce(r.Context(), 128)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST /v1/lifecycle/run-once", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		if sNow := r.URL.Query().Get("now"); sNow != "" {
			if parsed, err := time.Parse(time.RFC3339, sNow); err == nil {
				now = parsed
			}
		}
		res, err := s.RunLifecycleOnce(r.Context(), now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST /v1/compaction/run-once", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.RunPackCompactionOnce(r.Context(), 1)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	return auth.Wrap("", mux)
}
