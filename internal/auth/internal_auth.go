package auth

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

const (
	InternalTokenHeader = "X-Fos-Internal-Token"
	RequestIDHeader     = "X-Amz-Request-Id"
)

var reqIDSeq atomic.Uint64

// NextRequestID returns a unique trace ID propagated across all fos microservices.
func NextRequestID() string {
	return fmt.Sprintf("fos-%x-%d", time.Now().UnixNano(), reqIDSeq.Add(1))
}

// Wrap enforces X-Fos-Internal-Token (when FOS_INTERNAL_TOKEN or token is non-empty)
// on internal microservice APIs (excluding health/metrics probes) and ensures
// every request/response carries X-Amz-Request-Id for distributed tracing.
func Wrap(token string, next http.Handler) http.Handler {
	if token == "" {
		token = os.Getenv("FOS_INTERNAL_TOKEN")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get(RequestIDHeader)
		if reqID == "" {
			reqID = NextRequestID()
			r.Header.Set(RequestIDHeader, reqID)
		}
		w.Header().Set(RequestIDHeader, reqID)

		if token != "" && r.URL.Path != "/healthz" && r.URL.Path != "/readyz" && r.URL.Path != "/metrics" {
			got := r.Header.Get(InternalTokenHeader)
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				http.Error(w, "unauthorized internal request", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type tokenRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (t *tokenRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.token != "" && r.Header.Get(InternalTokenHeader) == "" {
		r = r.Clone(r.Context())
		r.Header.Set(InternalTokenHeader, t.token)
	}
	return t.base.RoundTrip(r)
}

// NewClient wraps an *http.Client so outgoing inter-service calls automatically
// carry FOS_INTERNAL_TOKEN when configured.
func NewClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = http.DefaultTransport
	}
	tok := os.Getenv("FOS_INTERNAL_TOKEN")
	if tok != "" {
		transport = &tokenRoundTripper{base: transport, token: tok}
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}
