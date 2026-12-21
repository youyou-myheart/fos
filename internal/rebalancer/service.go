package rebalancer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/youyou-myheart/fos/internal/metrics"
)

type ServerUtilization struct {
	ServerID       string  `json:"server_id"`
	Endpoint       string  `json:"endpoint"`
	TotalBytes     uint64  `json:"total_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

type RebalanceAction struct {
	FromServer string  `json:"from_server"`
	ToServer   string  `json:"to_server"`
	SkewPct    float64 `json:"skew_percent"`
	Reason     string  `json:"reason"`
}

type Plan struct {
	Timestamp  string              `json:"timestamp"`
	SkewPct    float64             `json:"skew_percent"`
	Threshold  float64             `json:"threshold_percent"`
	Servers    []ServerUtilization `json:"servers"`
	Actions    []RebalanceAction   `json:"actions"`
}

// Service implements the fos-rebalancer microservice, scraping FStore FMaster
// admin status and producing rate-limited capacity/hotspot rebalance plans.
type Service struct {
	fmasterAdminURL string
	adminToken      string
	skewThreshold   float64
	client          *http.Client
	metrics         *metrics.Registry
	mu              sync.RWMutex
	lastPlan        Plan
}

func New(fmasterAdminURL, adminToken string, skewThreshold float64) *Service {
	if skewThreshold <= 0 {
		skewThreshold = 15.0
	}
	return &Service{
		fmasterAdminURL: strings.TrimRight(fmasterAdminURL, "/"),
		adminToken:      adminToken,
		skewThreshold:   skewThreshold,
		client:          &http.Client{Timeout: 5 * time.Second},
		metrics:         metrics.New("fos-rebalancer"),
	}
}

func (s *Service) EvaluateOnce(ctx context.Context) (Plan, error) {
	plan := Plan{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Threshold: s.skewThreshold,
	}
	if s.fmasterAdminURL == "" {
		s.mu.Lock()
		s.lastPlan = plan
		s.mu.Unlock()
		return plan, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.fmasterAdminURL+"/v1/cluster", nil)
	if err != nil {
		return plan, err
	}
	if s.adminToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.adminToken)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return plan, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return plan, fmt.Errorf("fmaster admin /v1/cluster returned %d", resp.StatusCode)
	}
	var cluster struct {
		Servers []struct {
			ID       string `json:"id"`
			Endpoint string `json:"endpoint"`
			Online   bool   `json:"online"`
			Total    uint64 `json:"total_bytes"`
			Avail    uint64 `json:"available_bytes"`
			Disks    []struct {
				Healthy bool   `json:"healthy"`
				Total   uint64 `json:"total_bytes"`
				Avail   uint64 `json:"available_bytes"`
			} `json:"disks"`
		} `json:"servers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cluster); err != nil {
		return plan, err
	}
	var maxSrv, minSrv *ServerUtilization
	for _, srv := range cluster.Servers {
		total := srv.Total
		avail := srv.Avail
		if total == 0 && len(srv.Disks) > 0 {
			for _, d := range srv.Disks {
				total += d.Total
				avail += d.Avail
			}
		}
		if !srv.Online || total == 0 {
			continue
		}
		usedPct := 100.0 * float64(total-avail) / float64(total)
		u := ServerUtilization{
			ServerID:       srv.ID,
			Endpoint:       srv.Endpoint,
			TotalBytes:     total,
			AvailableBytes: avail,
			UsedPercent:    usedPct,
		}
		plan.Servers = append(plan.Servers, u)
		cur := &plan.Servers[len(plan.Servers)-1]
		if maxSrv == nil || cur.UsedPercent > maxSrv.UsedPercent {
			maxSrv = cur
		}
		if minSrv == nil || cur.UsedPercent < minSrv.UsedPercent {
			minSrv = cur
		}
	}
	if maxSrv != nil && minSrv != nil {
		plan.SkewPct = maxSrv.UsedPercent - minSrv.UsedPercent
		s.metrics.Gauge("fos_rebalancer_skew_percent_x100").Store(int64(plan.SkewPct * 100))
		if plan.SkewPct >= s.skewThreshold {
			plan.Actions = append(plan.Actions, RebalanceAction{
				FromServer: maxSrv.ServerID,
				ToServer:   minSrv.ServerID,
				SkewPct:    plan.SkewPct,
				Reason:     "disk capacity skew exceeds threshold",
			})
			s.metrics.Counter("fos_rebalancer_actions_planned_total").Add(1)
		}
	}
	s.metrics.Counter("fos_rebalancer_evaluations_total").Add(1)
	s.mu.Lock()
	s.lastPlan = plan
	s.mu.Unlock()
	return plan, nil
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-rebalancer"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())
	mux.HandleFunc("GET /v1/plan", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		p := s.lastPlan
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	})
	mux.HandleFunc("POST /v1/run-once", func(w http.ResponseWriter, r *http.Request) {
		p, err := s.EvaluateOnce(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	})
	return mux
}
