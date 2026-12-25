package iam

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/sigv4"
	"github.com/youyou-myheart/fos/pkg/storage"
)

const (
	keyPrefix    = "fos/iam/keys/"
	policyPrefix = "fos/iam/policies/"
	defaultTTL   = 30 * time.Second
)

type Credential struct {
	AccessKey string   `json:"access_key"`
	SecretKey string   `json:"secret_key"`
	Tenant    string   `json:"tenant"`
	Roles     []string `json:"roles"` // e.g. "admin", "read", "write"
	Disabled  bool     `json:"disabled,omitempty"`
	CreatedAt int64    `json:"created_at"`
}

type VerifyRequest struct {
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	RawQuery      string            `json:"raw_query"`
	Headers       map[string]string `json:"headers"`
	Authorization string            `json:"authorization"`
	Action        string            `json:"action"` // read | write | admin
	Bucket        string            `json:"bucket"`
}

type VerifyResponse struct {
	Allowed   bool   `json:"allowed"`
	AccessKey string `json:"access_key,omitempty"`
	Tenant    string `json:"tenant,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type cachedCred struct {
	cred      Credential
	found     bool
	expiresAt time.Time
}

// Service implements the fos-iam microservice with a TTL credential cache and
// instant push invalidation (for FStore Watch/Notify revocation).
type Service struct {
	kv            storage.KVStore
	allowAnon     bool
	cacheTTL      time.Duration
	cacheMu       sync.RWMutex
	cache         map[string]cachedCred
	metrics       *metrics.Registry
	verifyTotal   func()
	verifyAllowed func()
	verifyDenied  func()
	cacheHit      func()
	cacheMiss     func()
}

func New(kv storage.KVStore, allowAnonymous bool) *Service {
	reg := metrics.New("fos-iam")
	s := &Service{
		kv:        kv,
		allowAnon: allowAnonymous,
		cacheTTL:  defaultTTL,
		cache:     make(map[string]cachedCred),
		metrics:   reg,
	}
	cTotal := reg.Counter("fos_iam_verify_total")
	cAllow := reg.Counter("fos_iam_verify_allowed_total")
	cDeny := reg.Counter("fos_iam_verify_denied_total")
	cHit := reg.Counter("fos_iam_cache_hits_total")
	cMiss := reg.Counter("fos_iam_cache_misses_total")
	s.verifyTotal = func() { cTotal.Add(1) }
	s.verifyAllowed = func() { cAllow.Add(1) }
	s.verifyDenied = func() { cDeny.Add(1) }
	s.cacheHit = func() { cHit.Add(1) }
	s.cacheMiss = func() { cMiss.Add(1) }
	return s
}

func (s *Service) InvalidateCache(accessKey string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if accessKey == "" {
		clear(s.cache)
		return
	}
	delete(s.cache, accessKey)
}

func (s *Service) PutCredential(ctx context.Context, cred Credential) error {
	if cred.AccessKey == "" || cred.SecretKey == "" {
		return http.ErrNotSupported
	}
	if cred.CreatedAt == 0 {
		cred.CreatedAt = time.Now().Unix()
	}
	if len(cred.Roles) == 0 {
		cred.Roles = []string{"read", "write"}
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	if err := s.kv.Put(ctx, keyPrefix+cred.AccessKey, raw); err != nil {
		return err
	}
	s.InvalidateCache(cred.AccessKey)
	return nil
}

func (s *Service) GetCredential(ctx context.Context, accessKey string) (Credential, bool, error) {
	now := time.Now()
	s.cacheMu.RLock()
	if entry, ok := s.cache[accessKey]; ok && now.Before(entry.expiresAt) {
		s.cacheMu.RUnlock()
		s.cacheHit()
		return entry.cred, entry.found, nil
	}
	s.cacheMu.RUnlock()
	s.cacheMiss()

	raw, ok, err := s.kv.Get(ctx, keyPrefix+accessKey)
	if err != nil {
		return Credential{}, false, err
	}
	if !ok {
		s.cacheMu.Lock()
		s.cache[accessKey] = cachedCred{found: false, expiresAt: now.Add(5 * time.Second)}
		s.cacheMu.Unlock()
		return Credential{}, false, nil
	}
	var c Credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return Credential{}, false, err
	}
	s.cacheMu.Lock()
	if len(s.cache) > 4096 {
		clear(s.cache)
	}
	s.cache[accessKey] = cachedCred{cred: c, found: true, expiresAt: now.Add(s.cacheTTL)}
	s.cacheMu.Unlock()
	return c, true, nil
}

func (s *Service) Verify(ctx context.Context, req VerifyRequest) VerifyResponse {
	s.verifyTotal()

	// 1. Check AWS SigV4 Presigned URL query-string authentication first.
	if parsed, canonQuery, isPresigned, err := sigv4.ParsePresignedQuery(req.RawQuery); isPresigned {
		if err != nil {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, Reason: err.Error()}
		}
		cred, ok, gerr := s.GetCredential(ctx, parsed.AccessKey)
		if gerr != nil || !ok || cred.Disabled {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, Reason: "invalid or disabled access key"}
		}
		lower := make(map[string]string, len(req.Headers))
		for k, v := range req.Headers {
			lower[strings.ToLower(k)] = v
		}
		expected := sigv4.ComputeSignature(
			req.Method, req.Path, canonQuery, lower, parsed.SignedHeaders,
			parsed.AmzDate, parsed.Date, parsed.Region, parsed.Service, cred.SecretKey, "UNSIGNED-PAYLOAD",
		)
		if !hmac.Equal([]byte(expected), []byte(parsed.Signature)) {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, Reason: "presigned signature mismatch"}
		}
		if !roleAllows(cred.Roles, req.Action) {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, AccessKey: cred.AccessKey, Reason: "insufficient role"}
		}
		s.verifyAllowed()
		return VerifyResponse{Allowed: true, AccessKey: cred.AccessKey, Tenant: cred.Tenant}
	}

	if req.Authorization == "" {
		if s.allowAnon {
			s.verifyAllowed()
			return VerifyResponse{Allowed: true, Tenant: "anonymous"}
		}
		s.verifyDenied()
		return VerifyResponse{Allowed: false, Reason: "missing Authorization header"}
	}

	// 2. Standard AWS SigV4 Authorization header.
	if strings.HasPrefix(req.Authorization, sigv4.Algorithm+" ") {
		parsed, err := sigv4.ParseAuthorization(req.Authorization)
		if err != nil {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, Reason: err.Error()}
		}
		cred, ok, err := s.GetCredential(ctx, parsed.AccessKey)
		if err != nil || !ok || cred.Disabled {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, Reason: "invalid or disabled access key"}
		}
		lower := make(map[string]string, len(req.Headers))
		for k, v := range req.Headers {
			lower[strings.ToLower(k)] = v
		}
		amzDate := lower["x-amz-date"]
		if amzDate == "" {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, Reason: "missing x-amz-date"}
		}
		payloadHash := lower["x-amz-content-sha256"]
		expected := sigv4.ComputeSignature(
			req.Method, req.Path, req.RawQuery, lower, parsed.SignedHeaders,
			amzDate, parsed.Date, parsed.Region, parsed.Service, cred.SecretKey, payloadHash,
		)
		if !hmac.Equal([]byte(expected), []byte(parsed.Signature)) {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, Reason: "signature mismatch"}
		}
		if !roleAllows(cred.Roles, req.Action) {
			s.verifyDenied()
			return VerifyResponse{Allowed: false, AccessKey: cred.AccessKey, Reason: "insufficient role"}
		}
		s.verifyAllowed()
		return VerifyResponse{Allowed: true, AccessKey: cred.AccessKey, Tenant: cred.Tenant}
	}

	s.verifyDenied()
	return VerifyResponse{Allowed: false, Reason: "unsupported authorization scheme"}
}

func roleAllows(roles []string, action string) bool {
	if action == "" {
		return true
	}
	for _, r := range roles {
		if r == "admin" || r == action {
			return true
		}
	}
	return false
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-iam"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())
	mux.HandleFunc("POST /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		var cred Credential
		if err := json.NewDecoder(r.Body).Decode(&cred); err != nil || cred.AccessKey == "" || cred.SecretKey == "" {
			http.Error(w, "access_key and secret_key required", http.StatusBadRequest)
			return
		}
		if err := s.PutCredential(r.Context(), cred); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "access_key": cred.AccessKey})
	})
	mux.HandleFunc("POST /v1/cache/invalidate", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AccessKey string `json:"access_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.InvalidateCache(body.AccessKey)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /v1/auth/verify", func(w http.ResponseWriter, r *http.Request) {
		var req VerifyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid verify payload", http.StatusBadRequest)
			return
		}
		resp := s.Verify(r.Context(), req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	return auth.Wrap("", mux)
}
