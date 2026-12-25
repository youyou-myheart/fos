package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const TraceparentHeader = "Traceparent"

// Span represents a W3C OpenTelemetry-compatible distributed trace span.
type Span struct {
	TraceID      string            `json:"trace_id"`
	SpanID       string            `json:"span_id"`
	ParentSpanID string            `json:"parent_span_id,omitempty"`
	Service      string            `json:"service"`
	Operation    string            `json:"operation"`
	StartUnixUs  int64             `json:"start_unix_us"`
	DurationUs   int64             `json:"duration_us"`
	StatusCode   int               `json:"status_code,omitempty"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

// Tracer records recent distributed trace spans in a bounded ring buffer and
// propagates W3C traceparent headers across microservices.
type Tracer struct {
	service string
	mu      sync.Mutex
	spans   []Span
	maxLen  int
}

func NewTracer(service string, maxSpans int) *Tracer {
	if maxSpans <= 0 {
		maxSpans = 1024
	}
	return &Tracer{service: service, maxLen: maxSpans}
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ParseOrCreateTraceparent parses an incoming W3C traceparent ("00-<trace>-<parent>-01")
// or generates a fresh trace ID + span ID.
func ParseOrCreateTraceparent(hdr string) (traceID, parentSpanID, spanID, nextHeader string) {
	spanID = randHex(8)
	parts := strings.Split(strings.TrimSpace(hdr), "-")
	if len(parts) == 4 && len(parts[1]) == 32 && len(parts[2]) == 16 {
		traceID = parts[1]
		parentSpanID = parts[2]
	} else {
		traceID = randHex(16)
	}
	nextHeader = fmt.Sprintf("00-%s-%s-01", traceID, spanID)
	return traceID, parentSpanID, spanID, nextHeader
}

func (t *Tracer) Record(s Span) {
	if s.Service == "" {
		s.Service = t.service
	}
	t.mu.Lock()
	if len(t.spans) >= t.maxLen {
		t.spans = t.spans[1:]
	}
	t.spans = append(t.spans, s)
	t.mu.Unlock()
}

func (t *Tracer) Recent(limit int) []Span {
	t.mu.Lock()
	defer t.mu.Unlock()
	if limit <= 0 || limit > len(t.spans) {
		limit = len(t.spans)
	}
	out := make([]Span, limit)
	copy(out, t.spans[len(t.spans)-limit:])
	return out
}

// AuditEntry is a structured S3 access & control audit record.
type AuditEntry struct {
	Timestamp  string `json:"timestamp"`
	RequestID  string `json:"request_id"`
	TraceID    string `json:"trace_id,omitempty"`
	Tenant     string `json:"tenant,omitempty"`
	AccessKey  string `json:"access_key,omitempty"`
	Method     string `json:"method"`
	Bucket     string `json:"bucket,omitempty"`
	Key        string `json:"key,omitempty"`
	Status     int    `json:"status"`
	BytesIn    int64  `json:"bytes_in,omitempty"`
	BytesOut   int64  `json:"bytes_out,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	RemoteAddr string `json:"remote_addr,omitempty"`
}

// AuditLogger buffers recent audit entries in memory and optionally appends JSONL to disk.
type AuditLogger struct {
	mu      sync.Mutex
	entries []AuditEntry
	maxLen  int
	file    *os.File
}

func NewAuditLogger(maxEntries int, filePath string) *AuditLogger {
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	if filePath == "" {
		filePath = os.Getenv("FOS_AUDIT_LOG")
	}
	var f *os.File
	if filePath != "" {
		f, _ = os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	}
	return &AuditLogger{maxLen: maxEntries, file: f}
}

func (a *AuditLogger) Record(e AuditEntry) {
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	a.mu.Lock()
	if len(a.entries) >= a.maxLen {
		a.entries = a.entries[1:]
	}
	a.entries = append(a.entries, e)
	if a.file != nil {
		if raw, err := json.Marshal(e); err == nil {
			_, _ = a.file.Write(append(raw, '\n'))
		}
	}
	a.mu.Unlock()
}

func (a *AuditLogger) Recent(limit int) []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	if limit <= 0 || limit > len(a.entries) {
		limit = len(a.entries)
	}
	out := make([]AuditEntry, limit)
	copy(out, a.entries[len(a.entries)-limit:])
	return out
}

func (a *AuditLogger) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}

// TenantUsage tracks real-time billing/metering stats per tenant or bucket.
type TenantUsage struct {
	Tenant         string `json:"tenant"`
	PutRequests    int64  `json:"put_requests"`
	GetRequests    int64  `json:"get_requests"`
	DeleteRequests int64  `json:"delete_requests"`
	ListRequests   int64  `json:"list_requests"`
	BytesIn        int64  `json:"bytes_in"`
	BytesOut       int64  `json:"bytes_out"`
	StorageBytes   int64  `json:"storage_bytes"`
}

type Metering struct {
	mu      sync.RWMutex
	tenants map[string]*TenantUsage
	buckets map[string]*TenantUsage
}

func NewMetering() *Metering {
	return &Metering{
		tenants: make(map[string]*TenantUsage),
		buckets: make(map[string]*TenantUsage),
	}
}

func (m *Metering) Record(tenant, bucket, method string, bytesIn, bytesOut, storageDelta int64) {
	if tenant == "" {
		tenant = "anonymous"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	update := func(tbl map[string]*TenantUsage, k string) {
		if k == "" {
			return
		}
		u, ok := tbl[k]
		if !ok {
			u = &TenantUsage{Tenant: k}
			tbl[k] = u
		}
		switch method {
		case http.MethodPut, http.MethodPost:
			u.PutRequests++
		case http.MethodGet, http.MethodHead:
			u.GetRequests++
		case http.MethodDelete:
			u.DeleteRequests++
		}
		u.BytesIn += bytesIn
		u.BytesOut += bytesOut
		u.StorageBytes += storageDelta
		if u.StorageBytes < 0 {
			u.StorageBytes = 0
		}
	}
	update(m.tenants, tenant)
	update(m.buckets, bucket)
}

func (m *Metering) Snapshot() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tOut := make(map[string]TenantUsage, len(m.tenants))
	for k, v := range m.tenants {
		tOut[k] = *v
	}
	bOut := make(map[string]TenantUsage, len(m.buckets))
	for k, v := range m.buckets {
		bOut[k] = *v
	}
	return map[string]any{"tenants": tOut, "buckets": bOut}
}
