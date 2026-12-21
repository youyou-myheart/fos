package gc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/metrics"
)

type RunSummary struct {
	Scanned int `json:"scanned"`
	Deleted int `json:"deleted"`
	Errors  int `json:"errors"`
}

// Service implements the fos-gc background garbage collection microservice.
type Service struct {
	metaURL string
	dataURL string
	client  *http.Client
	metrics *metrics.Registry
}

func New(metaURL, dataURL string) *Service {
	return &Service{
		metaURL: strings.TrimRight(metaURL, "/"),
		dataURL: strings.TrimRight(dataURL, "/"),
		client:  &http.Client{Timeout: 10 * time.Second},
		metrics: metrics.New("fos-gc"),
	}
}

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
		dreq, err := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("%s/v1/blobs/%s", s.dataURL, item.BlobID), nil)
		if err != nil {
			summary.Errors++
			continue
		}
		dresp, err := s.client.Do(dreq)
		if err != nil {
			summary.Errors++
			continue
		}
		_ = dresp.Body.Close()
		if dresp.StatusCode != http.StatusNoContent && dresp.StatusCode != http.StatusNotFound {
			summary.Errors++
			continue
		}
		ackBody, _ := json.Marshal(map[string]string{"gc_key": item.GCKey})
		areq, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.metaURL+"/v1/gc/ack", bytes.NewReader(ackBody))
		areq.Header.Set("Content-Type", "application/json")
		aresp, err := s.client.Do(areq)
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
	mux.HandleFunc("POST /v1/run-once", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.RunOnce(r.Context(), 128)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	return mux
}
