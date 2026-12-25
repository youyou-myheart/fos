package gateway

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/internal/crypto"
	"github.com/youyou-myheart/fos/internal/meta"
)

// extractVirtualHostBucket checks Host against BaseDomain (e.g. "s3.fos.local")
// so "<bucket>.s3.fos.local/<key>" routes cleanly in Virtual-Hosted Style.
func (s *Service) extractVirtualHostBucket(host string) string {
	if s.baseDomain == "" || host == "" {
		return ""
	}
	h := host
	if stripped, _, err := net.SplitHostPort(host); err == nil {
		h = stripped
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	suffix := "." + strings.ToLower(strings.TrimPrefix(s.baseDomain, "."))
	if strings.HasSuffix(h, suffix) {
		sub := strings.TrimSuffix(h, suffix)
		if sub != "" && !strings.Contains(sub, "/") {
			return sub
		}
	}
	return ""
}

// checkGetConditions evaluates S3 conditional GET/HEAD headers:
// If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since.
// Returns (statusCode, code, message) if short-circuited, or (0, "", "") to proceed.
func checkGetConditions(r *http.Request, obj meta.ObjectMeta) (int, string, string) {
	etag := `"` + obj.ETag + `"`
	if im := strings.TrimSpace(r.Header.Get("If-Match")); im != "" && im != "*" && im != etag && strings.Trim(im, `"`) != obj.ETag {
		return http.StatusPreconditionFailed, "PreconditionFailed", "If-Match precondition failed"
	}
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" && (inm == "*" || inm == etag || strings.Trim(inm, `"`) == obj.ETag) {
		return http.StatusNotModified, "", ""
	}
	lm, lmErr := time.Parse(time.RFC3339, obj.LastModified)
	if lmErr == nil {
		lmSec := lm.Truncate(time.Second)
		if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" {
			if t, err := http.ParseTime(ims); err == nil && !lmSec.After(t) {
				return http.StatusNotModified, "", ""
			}
		}
		if ius := strings.TrimSpace(r.Header.Get("If-Unmodified-Since")); ius != "" {
			if t, err := http.ParseTime(ius); err == nil && lmSec.After(t) {
				return http.StatusPreconditionFailed, "PreconditionFailed", "If-Unmodified-Since precondition failed"
			}
		}
	}
	return 0, "", ""
}

// parsePutSSE parses S3 SSE-S3, SSE-KMS, or SSE-C headers on PutObject.
func (s *Service) parsePutSSE(r *http.Request) (mode, kmsKeyID string, custKey []byte, err error) {
	if algo := strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm")); algo != "" {
		if !strings.EqualFold(algo, crypto.AlgoAES256) {
			return "", "", nil, fmt.Errorf("unsupported SSE-C algorithm %q", algo)
		}
		ck, _, perr := crypto.ParseCustomerKey(
			strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Key")),
			strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Key-Md5")),
		)
		if perr != nil {
			return "", "", nil, perr
		}
		return "SSE-C", "", ck, nil
	}
	if sse := strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption")); sse != "" {
		switch {
		case strings.EqualFold(sse, crypto.AlgoAES256):
			return "SSE-S3", "", nil, nil
		case strings.EqualFold(sse, crypto.AlgoAWSKMS):
			return "SSE-KMS", strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id")), nil, nil
		default:
			return "", "", nil, fmt.Errorf("unsupported SSE algorithm %q", sse)
		}
	}
	return "", "", nil, nil
}

func writeSSEHeaders(w http.ResponseWriter, enc *crypto.EncryptionMeta) {
	if enc == nil || enc.Mode == "" {
		return
	}
	switch enc.Mode {
	case "SSE-C":
		w.Header().Set("X-Amz-Server-Side-Encryption-Customer-Algorithm", enc.Algorithm)
		if enc.KeyMD5 != "" {
			w.Header().Set("X-Amz-Server-Side-Encryption-Customer-Key-Md5", enc.KeyMD5)
		}
	case "SSE-KMS":
		w.Header().Set("X-Amz-Server-Side-Encryption", enc.Algorithm)
		if enc.KMSKeyID != "" {
			w.Header().Set("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", enc.KMSKeyID)
		}
	default:
		w.Header().Set("X-Amz-Server-Side-Encryption", enc.Algorithm)
	}
}

// findFirstOverlappingExtent performs O(log P) binary search over cumulative
// extent offsets so 10,000-part zero-copy MPU objects seek in microseconds.
func findFirstOverlappingExtent(extents []meta.BlobExtent, targetStart int64) (idx int, startPos int64) {
	n := len(extents)
	if n == 0 {
		return 0, 0
	}
	ends := make([]int64, n)
	var acc int64
	for i, e := range extents {
		acc += e.Length
		ends[i] = acc
	}
	idx = sort.Search(n, func(i int) bool { return ends[i] > targetStart })
	if idx > 0 {
		startPos = ends[idx-1]
	}
	return idx, startPos
}

// --- Object Tagging (?tagging) ---

type xmlTag struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}
type xmlTagging struct {
	XMLName xml.Name `xml:"Tagging"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Tags    []xmlTag `xml:"TagSet>Tag"`
}

func (s *Service) handlePutObjectTagging(w http.ResponseWriter, r *http.Request, bucket, key string) {
	var body xmlTagging
	if err := xml.NewDecoder(r.Body).Decode(&body); err != nil {
		writeS3Error(w, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}
	tags := make(map[string]string, len(body.Tags))
	for _, t := range body.Tags {
		tags[t.Key] = t.Value
	}
	payload, _ := json.Marshal(map[string]any{"tags": tags})
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPut, s.metaURL+"/v1/tags/"+url.PathEscape(bucket)+"/"+key, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchKey", "Object not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleGetObjectTagging(w http.ResponseWriter, r *http.Request, bucket, key string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.metaURL+"/v1/tags/"+url.PathEscape(bucket)+"/"+key, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchKey", "Object not found")
		return
	}
	var payload struct {
		Tags map[string]string `json:"tags"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	out := xmlTagging{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	keys := make([]string, 0, len(payload.Tags))
	for k := range payload.Tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out.Tags = append(out.Tags, xmlTag{Key: k, Value: payload.Tags[k]})
	}
	writeXML(w, http.StatusOK, out)
}

func (s *Service) handleDeleteObjectTagging(w http.ResponseWriter, r *http.Request, bucket, key string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodDelete, s.metaURL+"/v1/tags/"+url.PathEscape(bucket)+"/"+key, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	_ = resp.Body.Close()
	w.WriteHeader(http.StatusNoContent)
}

// --- Bucket CORS (?cors & OPTIONS preflight) ---

type xmlCORSRule struct {
	AllowedOrigin []string `xml:"AllowedOrigin"`
	AllowedMethod []string `xml:"AllowedMethod"`
	AllowedHeader []string `xml:"AllowedHeader,omitempty"`
	ExposeHeader  []string `xml:"ExposeHeader,omitempty"`
	MaxAgeSeconds int      `xml:"MaxAgeSeconds,omitempty"`
}
type xmlCORSConfig struct {
	XMLName xml.Name      `xml:"CORSConfiguration"`
	Xmlns   string        `xml:"xmlns,attr,omitempty"`
	Rules   []xmlCORSRule `xml:"CORSRule"`
}

func (s *Service) handlePutBucketCORS(w http.ResponseWriter, r *http.Request, bucket string) {
	var body xmlCORSConfig
	if err := xml.NewDecoder(r.Body).Decode(&body); err != nil {
		writeS3Error(w, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}
	rules := make([]meta.CORSRule, 0, len(body.Rules))
	for _, r := range body.Rules {
		rules = append(rules, meta.CORSRule{
			AllowedOrigins: r.AllowedOrigin,
			AllowedMethods: r.AllowedMethod,
			AllowedHeaders: r.AllowedHeader,
			ExposeHeaders:  r.ExposeHeader,
			MaxAgeSeconds:  r.MaxAgeSeconds,
		})
	}
	payload, _ := json.Marshal(map[string]any{"rules": rules})
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPut, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket)+"/cors", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleGetBucketCORS(w http.ResponseWriter, r *http.Request, bucket string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket), nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket not found")
		return
	}
	var b meta.Bucket
	_ = json.NewDecoder(resp.Body).Decode(&b)
	if len(b.CORS) == 0 {
		writeS3Error(w, http.StatusNotFound, "NoSuchCORSConfiguration", "The CORS configuration does not exist")
		return
	}
	out := xmlCORSConfig{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	for _, r := range b.CORS {
		out.Rules = append(out.Rules, xmlCORSRule{
			AllowedOrigin: r.AllowedOrigins,
			AllowedMethod: r.AllowedMethods,
			AllowedHeader: r.AllowedHeaders,
			ExposeHeader:  r.ExposeHeaders,
			MaxAgeSeconds: r.MaxAgeSeconds,
		})
	}
	writeXML(w, http.StatusOK, out)
}

func (s *Service) handleDeleteBucketCORS(w http.ResponseWriter, r *http.Request, bucket string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodDelete, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket)+"/cors", nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	_ = resp.Body.Close()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) applyCORSHeaders(w http.ResponseWriter, r *http.Request, bucket string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || bucket == "" {
		return false
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket), nil)
	resp, err := s.client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return false
	}
	var b meta.Bucket
	_ = json.NewDecoder(resp.Body).Decode(&b)
	_ = resp.Body.Close()

	wantMethod := r.Method
	if r.Method == http.MethodOptions {
		if m := r.Header.Get("Access-Control-Request-Method"); m != "" {
			wantMethod = m
		}
	}
	for _, rule := range b.CORS {
		originMatch := false
		for _, o := range rule.AllowedOrigins {
			if o == "*" || o == origin {
				originMatch = true
				break
			}
		}
		if !originMatch {
			continue
		}
		methodMatch := false
		for _, m := range rule.AllowedMethods {
			if m == "*" || strings.EqualFold(m, wantMethod) {
				methodMatch = true
				break
			}
		}
		if !methodMatch {
			continue
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", strings.Join(rule.AllowedMethods, ", "))
		if len(rule.AllowedHeaders) > 0 {
			w.Header().Set("Access-Control-Allow-Headers", strings.Join(rule.AllowedHeaders, ", "))
		}
		if len(rule.ExposeHeaders) > 0 {
			w.Header().Set("Access-Control-Expose-Headers", strings.Join(rule.ExposeHeaders, ", "))
		}
		if rule.MaxAgeSeconds > 0 {
			w.Header().Set("Access-Control-Max-Age", fmt.Sprintf("%d", rule.MaxAgeSeconds))
		}
		return true
	}
	return false
}

// statusRecorder wraps http.ResponseWriter to capture status code and bytes written
// for structured Audit Logging, OpenTelemetry Spans, and Tenant Metering.
type statusRecorder struct {
	http.ResponseWriter
	status   int
	bytesOut int64
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.status == 0 {
		sr.status = code
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytesOut += int64(n)
	return n, err
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
