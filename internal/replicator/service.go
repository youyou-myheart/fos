package replicator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/lease"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/metrics"
)

type RunSummary struct {
	EventsScanned  int    `json:"events_scanned"`
	ReplicatedPuts int    `json:"replicated_puts"`
	ReplicatedDels int    `json:"replicated_deletes"`
	LastSeq        uint64 `json:"last_seq"`
	SkippedStandby bool   `json:"skipped_standby,omitempty"`
	Errors         int    `json:"errors"`
}

// Service implements the fos-replicator microservice for Cross-Region / Cross-Cluster
// Async Replication (CRR / SRR) driven by fos-meta's durable change event log.
type Service struct {
	sourceMetaURL    string
	sourceGatewayURL string
	client           *http.Client
	metrics          *metrics.Registry
	holderID         string
	leaseTTL         time.Duration

	mu      sync.Mutex
	cursors map[string]uint64 // ruleID -> last replicated seq
}

func New(sourceMetaURL, sourceGatewayURL string) *Service {
	return &Service{
		sourceMetaURL:    strings.TrimRight(sourceMetaURL, "/"),
		sourceGatewayURL: strings.TrimRight(sourceGatewayURL, "/"),
		client:           auth.NewClient(30*time.Second, nil),
		metrics:          metrics.New("fos-replicator"),
		cursors:          make(map[string]uint64),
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

func (s *Service) RunOnce(ctx context.Context, limit int) (RunSummary, error) {
	if s.holderID != "" {
		lc := lease.NewMetaClient(s.sourceMetaURL, s.client)
		_, ok, err := lc.Acquire(ctx, "fos-replicator-leader", s.holderID, s.leaseTTL)
		if err != nil {
			return RunSummary{}, err
		}
		if !ok {
			s.metrics.Counter("fos_replicator_standby_skips_total").Add(1)
			return RunSummary{SkippedStandby: true}, nil
		}
	}
	if limit <= 0 {
		limit = 256
	}

	// 1. Fetch active replication rules from source fos-meta.
	rreq, err := http.NewRequestWithContext(ctx, http.MethodGet, s.sourceMetaURL+"/v1/replications", nil)
	if err != nil {
		return RunSummary{}, err
	}
	rresp, err := s.client.Do(rreq)
	if err != nil {
		return RunSummary{}, err
	}
	var rPayload struct {
		Rules []meta.ReplicationRule `json:"rules"`
	}
	_ = json.NewDecoder(rresp.Body).Decode(&rPayload)
	_ = rresp.Body.Close()

	var summary RunSummary
	for _, rule := range rPayload.Rules {
		if !rule.Enabled {
			continue
		}
		s.mu.Lock()
		cursor := s.cursors[rule.ID]
		s.mu.Unlock()

		evURL := fmt.Sprintf("%s/v1/events?after=%d&limit=%d", s.sourceMetaURL, cursor, limit)
		ereq, err := http.NewRequestWithContext(ctx, http.MethodGet, evURL, nil)
		if err != nil {
			summary.Errors++
			continue
		}
		eresp, err := s.client.Do(ereq)
		if err != nil {
			summary.Errors++
			continue
		}
		var evPayload struct {
			Events []meta.ChangeEvent `json:"events"`
		}
		_ = json.NewDecoder(eresp.Body).Decode(&evPayload)
		_ = eresp.Body.Close()

		for _, ev := range evPayload.Events {
			summary.EventsScanned++
			if ev.Bucket != rule.SourceBucket || (rule.Prefix != "" && !strings.HasPrefix(ev.Key, rule.Prefix)) {
				cursor = ev.Seq
				continue
			}
			destBase := strings.TrimRight(rule.DestGatewayURL, "/")
			destObjURL := fmt.Sprintf("%s/%s/%s", destBase, url.PathEscape(rule.DestBucket), ev.Key)

			switch ev.EventType {
			case "PUT":
				srcObjURL := fmt.Sprintf("%s/%s/%s", s.sourceGatewayURL, url.PathEscape(ev.Bucket), ev.Key)
				greq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srcObjURL, nil)
				gresp, gerr := s.client.Do(greq)
				if gerr != nil || gresp.StatusCode >= 300 {
					if gresp != nil {
						_ = gresp.Body.Close()
					}
					summary.Errors++
					break
				}
				preq, _ := http.NewRequestWithContext(ctx, http.MethodPut, destObjURL, gresp.Body)
				preq.ContentLength = gresp.ContentLength
				if ct := gresp.Header.Get("Content-Type"); ct != "" {
					preq.Header.Set("Content-Type", ct)
				}
				presp, perr := s.client.Do(preq)
				_ = gresp.Body.Close()
				if perr != nil || presp.StatusCode >= 300 {
					if presp != nil {
						_ = presp.Body.Close()
					}
					summary.Errors++
					break
				}
				_ = presp.Body.Close()
				cursor = ev.Seq
				summary.ReplicatedPuts++
				s.metrics.Counter("fos_replicator_puts_total").Add(1)

			case "DELETE":
				dreq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, destObjURL, nil)
				dresp, derr := s.client.Do(dreq)
				if derr != nil || (dresp.StatusCode >= 300 && dresp.StatusCode != http.StatusNotFound) {
					if dresp != nil {
						_ = dresp.Body.Close()
					}
					summary.Errors++
					break
				}
				_ = dresp.Body.Close()
				cursor = ev.Seq
				summary.ReplicatedDels++
				s.metrics.Counter("fos_replicator_deletes_total").Add(1)
			default:
				cursor = ev.Seq
			}
		}

		s.mu.Lock()
		s.cursors[rule.ID] = cursor
		s.mu.Unlock()
		if cursor > summary.LastSeq {
			summary.LastSeq = cursor
		}
	}
	return summary, nil
}

func (s *Service) StartLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.RunOnce(ctx, 256)
			}
		}
	}()
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-replicator"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())
	mux.HandleFunc("GET /v1/replication/status", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		cp := make(map[string]uint64, len(s.cursors))
		for k, v := range s.cursors {
			cp[k] = v
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"cursors": cp})
	})
	mux.HandleFunc("POST /v1/replicate/run", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.RunOnce(r.Context(), 256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	return auth.Wrap("", mux)
}
