package qos

import (
	"container/heap"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/youyou-myheart/fos/internal/metrics"
)

// Priority defines the 4-tier request priority hierarchy in fos.
// Lower numeric value = higher scheduling priority.
type Priority int

const (
	PriorityCritical   Priority = 0 // P0: Foreground S3 GET/HEAD/meta & interactive ops
	PriorityBulk       Priority = 1 // P1: Foreground large uploads / multipart / batch delete
	PriorityRepair     Priority = 2 // P2: Background rebalance / EC repair
	PriorityBackground Priority = 3 // P3: Background GC / compaction / lifecycle / cold tiering
)

func (p Priority) String() string {
	switch p {
	case PriorityCritical:
		return "p0_critical"
	case PriorityBulk:
		return "p1_bulk"
	case PriorityRepair:
		return "p2_repair"
	default:
		return "p3_background"
	}
}

// ParsePriority parses an HTTP header value like "p0", "p1", "p2", "p3".
func ParsePriority(s string) Priority {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "p0", "critical", "p0_critical":
		return PriorityCritical
	case "p1", "bulk", "p1_bulk":
		return PriorityBulk
	case "p2", "repair", "p2_repair":
		return PriorityRepair
	case "p3", "bg", "background", "p3_background":
		return PriorityBackground
	default:
		return PriorityCritical
	}
}

// Config configures the QoS concurrency, foreground-pressure yielding, and
// background bandwidth token buckets.
type Config struct {
	MaxConcurrent          int   `json:"max_concurrent"`             // Total concurrent slots (default 64)
	MaxBackground          int   `json:"max_background"`             // Max P2+P3 concurrent slots (default 8)
	ForegroundYieldAt      int   `json:"foreground_yield_at"`        // Pause/yield P2+P3 when P0+P1 inflight >= N (default 8)
	RepairBytesPerSec      int64 `json:"repair_bytes_per_sec"`       // P2 byte budget/sec (0 = unlimited)
	BackgroundBytesPerSec  int64 `json:"background_bytes_per_sec"`   // P3 byte budget/sec (0 = unlimited)
	BackgroundYieldBackoff int   `json:"background_yield_backoff_ms"` // Yield sleep ms under fg pressure (default 10ms)
}

func (c Config) withDefaults() Config {
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 64
	}
	if c.MaxBackground <= 0 {
		c.MaxBackground = 8
	}
	if c.ForegroundYieldAt <= 0 {
		c.ForegroundYieldAt = 8
	}
	if c.BackgroundYieldBackoff <= 0 {
		c.BackgroundYieldBackoff = 10
	}
	return c
}

type waiter struct {
	priority Priority
	seq      uint64
	ready    chan struct{}
	canceled bool
	index    int
}

type waiterHeap []*waiter

func (h waiterHeap) Len() int { return len(h) }
func (h waiterHeap) Less(i, j int) bool {
	if h[i].priority != h[j].priority {
		return h[i].priority < h[j].priority
	}
	return h[i].seq < h[j].seq
}
func (h waiterHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *waiterHeap) Push(x any) {
	w := x.(*waiter)
	w.index = len(*h)
	*h = append(*h, w)
}
func (h *waiterHeap) Pop() any {
	old := *h
	n := len(old)
	w := old[n-1]
	old[n-1] = nil
	w.index = -1
	*h = old[:n-1]
	return w
}

type tokenBucket struct {
	mu       sync.Mutex
	rate     int64 // bytes/sec, 0 = unlimited
	tokens   float64
	burst    float64
	lastTime time.Time
}

func newTokenBucket(rate int64) *tokenBucket {
	burst := float64(rate)
	if burst < 256*1024 {
		burst = 256 * 1024
	}
	return &tokenBucket{
		rate:     rate,
		tokens:   burst,
		burst:    burst,
		lastTime: time.Now(),
	}
}

func (tb *tokenBucket) setRate(rate int64) {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.rate = rate
	burst := float64(rate)
	if burst < 256*1024 {
		burst = 256 * 1024
	}
	tb.burst = burst
	if tb.tokens > tb.burst {
		tb.tokens = tb.burst
	}
}

func (tb *tokenBucket) consume(ctx context.Context, bytes int64) (throttled bool, err error) {
	if bytes <= 0 {
		return false, nil
	}
	for {
		tb.mu.Lock()
		if tb.rate <= 0 {
			tb.mu.Unlock()
			return throttled, nil
		}
		now := time.Now()
		elapsed := now.Sub(tb.lastTime).Seconds()
		tb.lastTime = now
		tb.tokens += elapsed * float64(tb.rate)
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		need := float64(bytes)
		if need > tb.burst {
			need = tb.burst
		}
		if tb.tokens >= need {
			tb.tokens -= need
			tb.mu.Unlock()
			return throttled, nil
		}
		deficit := need - tb.tokens
		waitDur := time.Duration(deficit/float64(tb.rate)*float64(time.Second)) + time.Millisecond
		tb.mu.Unlock()

		throttled = true
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return throttled, ctx.Err()
		case <-timer.C:
		}
	}
}

// Snapshot exposes current QoS scheduler telemetry.
type Snapshot struct {
	Config          Config   `json:"config"`
	Inflight        [4]int64 `json:"inflight"`
	Acquired        [4]int64 `json:"acquired"`
	Throttled       [4]int64 `json:"throttled"`
	GrantedBytes    [4]int64 `json:"granted_bytes"`
	TotalWaitMicros [4]int64 `json:"total_wait_us"`
	QueueDepth      int      `json:"queue_depth"`
}

// Scheduler coordinates 4-tier priority admission, foreground-pressure yielding,
// and background byte-rate limiting across fos microservices.
type Scheduler struct {
	mu           sync.Mutex
	cfg          Config
	inflight     [4]int
	waiters      waiterHeap
	seq          uint64
	repairBucket *tokenBucket
	bgBucket     *tokenBucket
	metrics      *metrics.Registry

	acquired     [4]atomic.Int64
	throttled    [4]atomic.Int64
	grantedBytes [4]atomic.Int64
	waitMicros   [4]atomic.Int64
}

func New(cfg Config, reg *metrics.Registry) *Scheduler {
	cfg = cfg.withDefaults()
	s := &Scheduler{
		cfg:          cfg,
		repairBucket: newTokenBucket(cfg.RepairBytesPerSec),
		bgBucket:     newTokenBucket(cfg.BackgroundBytesPerSec),
		metrics:      reg,
	}
	heap.Init(&s.waiters)
	return s
}

func (s *Scheduler) UpdateConfig(cfg Config) {
	cfg = cfg.withDefaults()
	s.mu.Lock()
	s.cfg = cfg
	s.repairBucket.setRate(cfg.RepairBytesPerSec)
	s.bgBucket.setRate(cfg.BackgroundBytesPerSec)
	s.dispatchLocked()
	s.mu.Unlock()
}

func (s *Scheduler) totalInflightLocked() int {
	return s.inflight[0] + s.inflight[1] + s.inflight[2] + s.inflight[3]
}

func (s *Scheduler) fgInflightLocked() int {
	return s.inflight[0] + s.inflight[1]
}

func (s *Scheduler) bgInflightLocked() int {
	return s.inflight[2] + s.inflight[3]
}

func (s *Scheduler) canAdmitLocked(p Priority) bool {
	if s.totalInflightLocked() >= s.cfg.MaxConcurrent {
		return false
	}
	if p >= PriorityRepair {
		if s.bgInflightLocked() >= s.cfg.MaxBackground {
			return false
		}
		if s.fgInflightLocked() >= s.cfg.ForegroundYieldAt {
			return false
		}
	}
	return true
}

func (s *Scheduler) dispatchLocked() {
	for s.waiters.Len() > 0 {
		w := s.waiters[0]
		if w.canceled {
			heap.Pop(&s.waiters)
			continue
		}
		if !s.canAdmitLocked(w.priority) {
			break
		}
		heap.Pop(&s.waiters)
		s.inflight[w.priority]++
		close(w.ready)
	}
}

// Acquire blocks until a slot and byte budget are granted for priority p.
// The returned release func MUST be called when the operation completes.
func (s *Scheduler) Acquire(ctx context.Context, p Priority, estimatedBytes int64) (func(), error) {
	if p < PriorityCritical || p > PriorityBackground {
		p = PriorityBackground
	}
	start := time.Now()

	// Step 1: Background bandwidth token bucket check before occupying a slot.
	if p == PriorityRepair {
		if th, err := s.repairBucket.consume(ctx, estimatedBytes); err != nil {
			return nil, err
		} else if th {
			s.recordThrottled(p)
		}
	} else if p == PriorityBackground {
		if th, err := s.bgBucket.consume(ctx, estimatedBytes); err != nil {
			return nil, err
		} else if th {
			s.recordThrottled(p)
		}
	}

	// Step 2: Priority-ordered concurrency admission + foreground-pressure yield.
	s.mu.Lock()
	if s.waiters.Len() == 0 && s.canAdmitLocked(p) {
		s.inflight[p]++
		s.updateInflightMetricLocked(p)
		s.mu.Unlock()
		return s.finalizeAcquire(p, estimatedBytes, start), nil
	}
	if p >= PriorityRepair && s.fgInflightLocked() >= s.cfg.ForegroundYieldAt {
		s.recordThrottled(p)
	}
	s.seq++
	w := &waiter{priority: p, seq: s.seq, ready: make(chan struct{})}
	heap.Push(&s.waiters, w)
	s.mu.Unlock()

	select {
	case <-w.ready:
		s.mu.Lock()
		s.updateInflightMetricLocked(p)
		s.mu.Unlock()
		return s.finalizeAcquire(p, estimatedBytes, start), nil
	case <-ctx.Done():
		s.mu.Lock()
		select {
		case <-w.ready:
			// Already granted right as ctx canceled; release immediately.
			s.inflight[p]--
			s.updateInflightMetricLocked(p)
			s.dispatchLocked()
		default:
			w.canceled = true
			if w.index >= 0 {
				heap.Remove(&s.waiters, w.index)
			}
		}
		s.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (s *Scheduler) recordThrottled(p Priority) {
	s.throttled[p].Add(1)
	if s.metrics != nil {
		s.metrics.Counter("fos_qos_throttled_" + p.String() + "_total").Add(1)
	}
}

func (s *Scheduler) updateInflightMetricLocked(p Priority) {
	if s.metrics != nil {
		s.metrics.Gauge("fos_qos_inflight_" + p.String()).Store(int64(s.inflight[p]))
	}
}

func (s *Scheduler) finalizeAcquire(p Priority, bytes int64, start time.Time) func() {
	waitUs := time.Since(start).Microseconds()
	s.acquired[p].Add(1)
	s.waitMicros[p].Add(waitUs)
	if bytes > 0 {
		s.grantedBytes[p].Add(bytes)
	}
	if s.metrics != nil {
		s.metrics.Counter("fos_qos_acquired_" + p.String() + "_total").Add(1)
		s.metrics.Counter("fos_qos_wait_us_" + p.String() + "_total").Add(waitUs)
		if bytes > 0 {
			s.metrics.Counter("fos_qos_granted_bytes_" + p.String() + "_total").Add(bytes)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.inflight[p]--
			s.updateInflightMetricLocked(p)
			s.dispatchLocked()
			s.mu.Unlock()
		})
	}
}

func (s *Scheduler) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := Snapshot{
		Config:     s.cfg,
		QueueDepth: s.waiters.Len(),
	}
	for i := 0; i < 4; i++ {
		snap.Inflight[i] = int64(s.inflight[i])
		snap.Acquired[i] = s.acquired[i].Load()
		snap.Throttled[i] = s.throttled[i].Load()
		snap.GrantedBytes[i] = s.grantedBytes[i].Load()
		snap.TotalWaitMicros[i] = s.waitMicros[i].Load()
	}
	return snap
}

// RegisterHTTP mounts GET/POST /v1/qos for live QoS inspection and dynamic tuning.
func (s *Scheduler) RegisterHTTP(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/qos", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Snapshot())
	})
	mux.HandleFunc("POST /v1/qos", func(w http.ResponseWriter, r *http.Request) {
		var cfg Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "invalid qos config", http.StatusBadRequest)
			return
		}
		s.UpdateConfig(cfg)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Snapshot())
	})
}
