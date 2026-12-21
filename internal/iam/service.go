package iam

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/sigv4"
	"github.com/youyou-myheart/fos/pkg/storage"
)

const (
	keyPrefix    = "fos/iam/keys/"
	policyPrefix = "fos/iam/policies/"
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

// Service implements the fos-iam microservice.
type Service struct {
	kv            storage.KVStore
	allowAnon     bool
	metrics       *metrics.Registry
	verifyTotal   func()
	verifyAllowed func()
	verifyDenied  func()
}

func New(kv storage.KVStore, allowAnonymous bool) *Service {
	reg := metrics.New("fos-iam")
	s := &Service{
		kv:        kv,
		allowAnon: allowAnonymous,
		metrics:   reg,
	}
	cTotal := reg.Counter("fos_iam_verify_total")
	cAllow := reg.Counter("fos_iam_verify_allowed_total")
	cDeny := reg.Counter("fos_iam_verify_denied_total")
	s.verifyTotal = func() { cTotal.Add(1) }
	s.verifyAllowed = func() { cAllow.Add(1) }
	s.verifyDenied = func() { cDeny.Add(1) }
	return s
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
	return s.kv.Put(ctx, keyPrefix+cred.AccessKey, raw)
}

func (s *Service) GetCredential(ctx context.Context, accessKey string) (Credential, bool, error) {
	raw, ok, err := s.kv.Get(ctx, keyPrefix+accessKey)
	if err != nil || !ok {
		return Credential{}, ok, err
	}
	var c Credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return Credential{}, false, err
	}
	return c, true, nil
}

func (s *Service) Verify(ctx context.Context, req VerifyRequest) VerifyResponse {
	s.verifyTotal()
	if req.Authorization == "" {
		if s.allowAnon {
			s.verifyAllowed()
			return VerifyResponse{Allowed: true, Tenant: "anonymous"}
		}
		s.verifyDenied()
		return VerifyResponse{Allowed: false, Reason: "missing Authorization header"}
	}

	// Support AWS SigV4 (AWS4-HMAC-SHA256) as primary S3 auth protocol.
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
	return mux
}
