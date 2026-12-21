package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Registry struct {
	service string
	start   time.Time
	mu      sync.RWMutex
	counter map[string]*atomic.Int64
	gauge   map[string]*atomic.Int64
}

func New(service string) *Registry {
	return &Registry{
		service: service,
		start:   time.Now(),
		counter: make(map[string]*atomic.Int64),
		gauge:   make(map[string]*atomic.Int64),
	}
}

func (r *Registry) Counter(name string) *atomic.Int64 {
	r.mu.RLock()
	c, ok := r.counter[name]
	r.mu.RUnlock()
	if ok {
		return c
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok = r.counter[name]; ok {
		return c
	}
	c = &atomic.Int64{}
	r.counter[name] = c
	return c
}

func (r *Registry) Gauge(name string) *atomic.Int64 {
	r.mu.RLock()
	g, ok := r.gauge[name]
	r.mu.RUnlock()
	if ok {
		return g
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if g, ok = r.gauge[name]; ok {
		return g
	}
	g = &atomic.Int64{}
	r.gauge[name] = g
	return g
}

func (r *Registry) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		var b strings.Builder
		r.mu.RLock()
		cNames := make([]string, 0, len(r.counter))
		for k := range r.counter {
			cNames = append(cNames, k)
		}
		sort.Strings(cNames)
		for _, k := range cNames {
			fmt.Fprintf(&b, "# TYPE %s counter\n%s{service=%q} %d\n", k, k, r.service, r.counter[k].Load())
		}
		gNames := make([]string, 0, len(r.gauge))
		for k := range r.gauge {
			gNames = append(gNames, k)
		}
		sort.Strings(gNames)
		for _, k := range gNames {
			fmt.Fprintf(&b, "# TYPE %s gauge\n%s{service=%q} %d\n", k, k, r.service, r.gauge[k].Load())
		}
		r.mu.RUnlock()
		fmt.Fprintf(&b, "# TYPE fos_uptime_seconds gauge\nfos_uptime_seconds{service=%q} %.2f\n", r.service, time.Since(r.start).Seconds())
		_, _ = w.Write([]byte(b.String()))
	}
}
