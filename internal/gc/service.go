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

	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/qos"
)

type RunSummary struct {
	Scanned        int   `json:"scanned"`
	Deleted        int   `json:"deleted"`
	PackedDeadAck  int   `json:"packed_dead_ack"`
	DeadPackBytes  int64 `json:"dead_pack_bytes"`
	ExpiredObjects int   `json:"expired_objects"`
	AbortedMPUs    int   `json:"aborted_mpus"`
	Errors         int   `json:"errors"`
}

// Service implements the fos-gc background garbage collection & lifecycle
// expiration microservice, throttled under P3 QoS priority so foreground S3
// latency is never impacted.
type Service struct {
	metaURL string
	dataURL string
	client  *http.Client
	qos     *qos.Scheduler
	metrics *metrics.Registry
}

func New(metaURL, dataURL string) *Service {
	reg := metrics.New("fos-gc")
	return &Service{
		metaURL: strings.TrimRight(metaURL, "/"),
		dataURL: strings.TrimRight(dataURL, "/"),
		client:  &http.Client{Timeout: 15 * time.Second},
		qos:     qos.New(qos.Config{MaxConcurrent: 16, MaxBackground: 4}, reg),
		metrics: reg,
	}
}

func (s *Service) QoS() *qos.Scheduler { return s.qos }

func (s *Service) RunOnce(ctx context.Context, limit int) (RunSummary, error) {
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
	return mux
}
