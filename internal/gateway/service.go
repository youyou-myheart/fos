package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/cluster"
	"github.com/youyou-myheart/fos/internal/crypto"
	"github.com/youyou-myheart/fos/internal/data"
	"github.com/youyou-myheart/fos/internal/iam"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/sigv4"
	"github.com/youyou-myheart/fos/internal/telemetry"
)

type Config struct {
	MetaURL    string
	DataURL    string
	IAMURL     string
	BaseDomain string // Optional Virtual-Hosted Style domain, e.g. "s3.fos.local"
	AuditLog   string // Optional JSONL audit log path
}

// Service implements the stateless fos-gateway S3-compatible REST microservice.
type Service struct {
	metaURL    string
	dataURL    string
	iamURL     string
	baseDomain string
	client     *http.Client
	metrics    *metrics.Registry
	kms        *crypto.KeyManager
	tracer     *telemetry.Tracer
	audit      *telemetry.AuditLogger
	metering   *telemetry.Metering
}

func New(cfg Config) *Service {
	transport := &http.Transport{
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 256,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Service{
		metaURL:    strings.TrimRight(cfg.MetaURL, "/"),
		dataURL:    strings.TrimRight(cfg.DataURL, "/"),
		iamURL:     strings.TrimRight(cfg.IAMURL, "/"),
		baseDomain: strings.TrimSpace(cfg.BaseDomain),
		client:     auth.NewClient(120*time.Second, transport),
		metrics:    metrics.New("fos-gateway"),
		kms:        crypto.NewKeyManager(),
		tracer:     telemetry.NewTracer("fos-gateway", 1024),
		audit:      telemetry.NewAuditLogger(1024, cfg.AuditLog),
		metering:   telemetry.NewMetering(),
	}
}

func (s *Service) KeyManager() *crypto.KeyManager { return s.kms }
func (s *Service) Tracer() *telemetry.Tracer      { return s.tracer }
func (s *Service) Audit() *telemetry.AuditLogger  { return s.audit }
func (s *Service) Metering() *telemetry.Metering  { return s.metering }

func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get(auth.RequestIDHeader)
		if reqID == "" {
			reqID = auth.NextRequestID()
		}
		w.Header().Set(auth.RequestIDHeader, reqID)
		switch r.URL.Path {
		case "/healthz":
			_, _ = w.Write([]byte(`{"ok":true,"service":"fos-gateway"}` + "\n"))
			return
		case "/readyz":
			_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
			return
		case "/metrics":
			s.metrics.Handler().ServeHTTP(w, r)
			return
		case "/v1/traces":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"spans": s.tracer.Recent(200)})
			return
		case "/v1/audit":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": s.audit.Recent(200)})
			return
		case "/v1/metering":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(s.metering.Snapshot())
			return
		}
		traceID, parentSpan, spanID, nextTP := telemetry.ParseOrCreateTraceparent(r.Header.Get(telemetry.TraceparentHeader))
		w.Header().Set(telemetry.TraceparentHeader, nextTP)
		startTime := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		s.metrics.Counter("fos_gateway_requests_total").Add(1)
		tenant, ak, bucket, key := s.handleS3(rec, r)
		dur := time.Since(startTime)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		bytesIn := r.ContentLength
		if bytesIn < 0 {
			bytesIn = 0
		}
		var storageDelta int64
		if r.Method == http.MethodPut && key != "" && status < 300 {
			storageDelta = bytesIn
		}
		s.metering.Record(tenant, bucket, r.Method, bytesIn, rec.bytesOut, storageDelta)
		s.audit.Record(telemetry.AuditEntry{
			RequestID:  reqID,
			TraceID:    traceID,
			Tenant:     tenant,
			AccessKey:  ak,
			Method:     r.Method,
			Bucket:     bucket,
			Key:        key,
			Status:     status,
			BytesIn:    bytesIn,
			BytesOut:   rec.bytesOut,
			LatencyMs:  dur.Milliseconds(),
			RemoteAddr: r.RemoteAddr,
		})
		s.tracer.Record(telemetry.Span{
			TraceID:      traceID,
			SpanID:       spanID,
			ParentSpanID: parentSpan,
			Operation:    r.Method + " " + r.URL.Path,
			StartUnixUs:  startTime.UnixMicro(),
			DurationUs:   dur.Microseconds(),
			StatusCode:   status,
			Attributes:   map[string]string{"bucket": bucket, "key": key, "tenant": tenant},
		})
	})
}

func (s *Service) verifyAuth(r *http.Request, action, bucket, key string) (iam.VerifyResponse, bool) {
	if s.iamURL == "" {
		return iam.VerifyResponse{Allowed: true, Tenant: "anonymous"}, true
	}
	hdrs := make(map[string]string, len(r.Header)+1)
	hdrs["host"] = r.Host
	for k, vals := range r.Header {
		if len(vals) > 0 {
			hdrs[strings.ToLower(k)] = vals[0]
		}
	}
	payload, _ := json.Marshal(iam.VerifyRequest{
		Method:        r.Method,
		Path:          r.URL.EscapedPath(),
		RawQuery:      r.URL.RawQuery,
		Headers:       hdrs,
		Authorization: r.Header.Get("Authorization"),
		Action:        action,
		Bucket:        bucket,
		Key:           key,
	})
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.iamURL+"/v1/auth/verify", bytes.NewReader(payload))
	if err != nil {
		return iam.VerifyResponse{Allowed: false, Reason: err.Error()}, false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return iam.VerifyResponse{Allowed: false, Reason: "iam unavailable"}, false
	}
	defer resp.Body.Close()
	var out iam.VerifyResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return iam.VerifyResponse{Allowed: false, Reason: "invalid iam response"}, false
	}
	return out, out.Allowed
}

func actionForMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead:
		return "read"
	default:
		return "write"
	}
}

func (s *Service) handleS3(w http.ResponseWriter, r *http.Request) (tenant, accessKey, bucket, key string) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if vhBucket := s.extractVirtualHostBucket(r.Host); vhBucket != "" {
		bucket = vhBucket
		key = trimmed
	} else {
		if trimmed == "" {
			authResp, ok := s.verifyAuth(r, "read", "", "")
			if !ok {
				writeS3Error(w, http.StatusForbidden, "AccessDenied", "Access Denied")
				return "", "", "", ""
			}
			if r.Method == http.MethodGet {
				s.handleListBuckets(w, r)
				return authResp.Tenant, authResp.AccessKey, "", ""
			}
			writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method Not Allowed")
			return authResp.Tenant, authResp.AccessKey, "", ""
		}
		parts := strings.SplitN(trimmed, "/", 2)
		bucket = parts[0]
		if len(parts) == 2 {
			key = parts[1]
		}
	}

	if r.Method == http.MethodOptions {
		if s.applyCORSHeaders(w, r, bucket) {
			w.WriteHeader(http.StatusOK)
			return "cors", "", bucket, key
		}
		writeS3Error(w, http.StatusForbidden, "AccessForbidden", "CORSResponse: This CORS request is not allowed")
		return "cors", "", bucket, key
	}
	s.applyCORSHeaders(w, r, bucket)

	authResp, ok := s.verifyAuth(r, actionForMethod(r.Method), bucket, key)
	if !ok {
		writeS3Error(w, http.StatusForbidden, "AccessDenied", authResp.Reason)
		return authResp.Tenant, authResp.AccessKey, bucket, key
	}
	tenant, accessKey = authResp.Tenant, authResp.AccessKey

	q := r.URL.Query()
	if key == "" {
		switch r.Method {
		case http.MethodPut:
			if _, ok := q["versioning"]; ok {
				s.handlePutBucketVersioning(w, r, bucket)
			} else if _, ok := q["lifecycle"]; ok {
				s.handlePutBucketLifecycle(w, r, bucket)
			} else if _, ok := q["cors"]; ok {
				s.handlePutBucketCORS(w, r, bucket)
			} else {
				s.handleCreateBucket(w, r, bucket, authResp.Tenant)
			}
		case http.MethodHead:
			s.handleHeadBucket(w, r, bucket)
		case http.MethodDelete:
			if _, ok := q["lifecycle"]; ok {
				s.handleDeleteBucketLifecycle(w, r, bucket)
			} else if _, ok := q["cors"]; ok {
				s.handleDeleteBucketCORS(w, r, bucket)
			} else {
				s.handleDeleteBucket(w, r, bucket)
			}
		case http.MethodGet:
			if _, ok := q["versioning"]; ok {
				s.handleGetBucketVersioning(w, r, bucket)
			} else if _, ok := q["versions"]; ok {
				s.handleListObjectVersions(w, r, bucket)
			} else if _, ok := q["lifecycle"]; ok {
				s.handleGetBucketLifecycle(w, r, bucket)
			} else if _, ok := q["cors"]; ok {
				s.handleGetBucketCORS(w, r, bucket)
			} else {
				s.handleListObjectsV2(w, r, bucket)
			}
		case http.MethodPost:
			if _, ok := q["delete"]; ok {
				s.handleBatchDelete(w, r, bucket)
			} else {
				writeS3Error(w, http.StatusBadRequest, "InvalidRequest", "unsupported bucket POST operation")
			}
		default:
			writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method Not Allowed")
		}
		return tenant, accessKey, bucket, key
	}
	switch r.Method {
	case http.MethodPost:
		if _, hasUploads := q["uploads"]; hasUploads {
			s.handleInitMultipart(w, r, bucket, key)
		} else if uploadID := q.Get("uploadId"); uploadID != "" {
			s.handleCompleteMultipart(w, r, bucket, key, uploadID)
		} else {
			writeS3Error(w, http.StatusBadRequest, "InvalidRequest", "unsupported POST operation")
		}
	case http.MethodPut:
		if _, ok := q["tagging"]; ok {
			s.handlePutObjectTagging(w, r, bucket, key)
		} else if uploadID := q.Get("uploadId"); uploadID != "" && q.Get("partNumber") != "" {
			s.handleUploadPart(w, r, uploadID, q.Get("partNumber"))
		} else if copySrc := r.Header.Get("X-Amz-Copy-Source"); copySrc != "" {
			s.handleCopyObject(w, r, bucket, key, copySrc)
		} else {
			s.handlePutObject(w, r, bucket, key)
		}
	case http.MethodGet:
		if _, ok := q["tagging"]; ok {
			s.handleGetObjectTagging(w, r, bucket, key)
		} else {
			s.handleGetObject(w, r, bucket, key, false)
		}
	case http.MethodHead:
		s.handleGetObject(w, r, bucket, key, true)
	case http.MethodDelete:
		if _, ok := q["tagging"]; ok {
			s.handleDeleteObjectTagging(w, r, bucket, key)
		} else if uploadID := q.Get("uploadId"); uploadID != "" {
			s.handleAbortMultipart(w, r, uploadID)
		} else {
			s.handleDeleteObject(w, r, bucket, key)
		}
	default:
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method Not Allowed")
	}
	return tenant, accessKey, bucket, key
}

func (s *Service) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.metaURL+"/v1/buckets", nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	var payload struct {
		Buckets []meta.Bucket `json:"buckets"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&payload)

	type xmlBucket struct {
		Name         string `xml:"Name"`
		CreationDate string `xml:"CreationDate"`
	}
	type listResult struct {
		XMLName xml.Name    `xml:"ListAllMyBucketsResult"`
		Xmlns   string      `xml:"xmlns,attr"`
		Buckets []xmlBucket `xml:"Buckets>Bucket"`
	}
	res := listResult{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	for _, b := range payload.Buckets {
		res.Buckets = append(res.Buckets, xmlBucket{Name: b.Name, CreationDate: b.CreatedAt})
	}
	writeXML(w, http.StatusOK, res)
}

func (s *Service) handleCreateBucket(w http.ResponseWriter, r *http.Request, bucket, owner string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPut, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket), nil)
	req.Header.Set("X-FOS-Owner", owner)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		writeS3Error(w, http.StatusConflict, "BucketAlreadyOwnedByYou", "Bucket already exists")
		return
	}
	if resp.StatusCode >= 300 {
		writeS3Error(w, resp.StatusCode, "InvalidBucketName", "Failed to create bucket")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleHeadBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket), nil)
	resp, err := s.client.Do(req)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleDeleteBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodDelete, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket), nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	if resp.StatusCode == http.StatusConflict {
		writeS3Error(w, http.StatusConflict, "BucketNotEmpty", "The bucket you tried to delete is not empty")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleListObjectsV2(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	u := fmt.Sprintf("%s/v1/list/%s?prefix=%s&delimiter=%s&continuation-token=%s&max-keys=%s",
		s.metaURL, url.PathEscape(bucket),
		url.QueryEscape(q.Get("prefix")),
		url.QueryEscape(q.Get("delimiter")),
		url.QueryEscape(q.Get("continuation-token")),
		url.QueryEscape(q.Get("max-keys")),
	)
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	var list meta.ListObjectsResponse
	_ = json.NewDecoder(resp.Body).Decode(&list)

	type xmlContent struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
		StorageClass string `xml:"StorageClass"`
	}
	type xmlPrefix struct {
		Prefix string `xml:"Prefix"`
	}
	type xmlListV2 struct {
		XMLName               xml.Name     `xml:"ListBucketResult"`
		Xmlns                 string       `xml:"xmlns,attr"`
		Name                  string       `xml:"Name"`
		Prefix                string       `xml:"Prefix"`
		Delimiter             string       `xml:"Delimiter,omitempty"`
		KeyCount              int          `xml:"KeyCount"`
		IsTruncated           bool         `xml:"IsTruncated"`
		NextContinuationToken string       `xml:"NextContinuationToken,omitempty"`
		Contents              []xmlContent `xml:"Contents"`
		CommonPrefixes        []xmlPrefix  `xml:"CommonPrefixes"`
	}
	out := xmlListV2{
		Xmlns:                 "http://s3.amazonaws.com/doc/2006-03-01/",
		Name:                  bucket,
		Prefix:                q.Get("prefix"),
		Delimiter:             q.Get("delimiter"),
		KeyCount:              len(list.Objects) + len(list.CommonPrefixes),
		IsTruncated:           list.IsTruncated,
		NextContinuationToken: list.NextContinuationToken,
	}
	for _, o := range list.Objects {
		out.Contents = append(out.Contents, xmlContent{
			Key:          o.Key,
			LastModified: o.LastModified,
			ETag:         `"` + o.ETag + `"`,
			Size:         o.Size,
			StorageClass: o.StorageClass,
		})
	}
	for _, p := range list.CommonPrefixes {
		out.CommonPrefixes = append(out.CommonPrefixes, xmlPrefix{Prefix: p})
	}
	writeXML(w, http.StatusOK, out)
}

func (s *Service) selectPool(ctx context.Context, storageClass string, size int64) cluster.PoolConfig {
	u := fmt.Sprintf("%s/v1/pools/select?storage_class=%s&size=%d", s.metaURL, url.QueryEscape(storageClass), size)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return cluster.PoolConfig{ID: cluster.DefaultPoolID, ClusterID: cluster.DefaultClusterID, StorageClass: cluster.NormalizeStorageClass(storageClass)}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return cluster.PoolConfig{ID: cluster.DefaultPoolID, ClusterID: cluster.DefaultClusterID, StorageClass: cluster.NormalizeStorageClass(storageClass)}
	}
	defer resp.Body.Close()
	var picked cluster.PoolConfig
	if resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&picked) == nil && picked.ID != "" {
		return picked
	}
	return cluster.PoolConfig{ID: cluster.DefaultPoolID, ClusterID: cluster.DefaultClusterID, StorageClass: cluster.NormalizeStorageClass(storageClass)}
}

func (s *Service) putBlobToData(ctx context.Context, body io.Reader, poolID string, contentLen int64, pack bool, priority string) (data.PutBlobResult, error) {
	q := url.Values{}
	if poolID != "" {
		q.Set("pool", poolID)
	}
	if pack {
		q.Set("pack", "1")
	}
	target := s.dataURL + "/v1/blobs"
	if enc := q.Encode(); enc != "" {
		target += "?" + enc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, body)
	if err != nil {
		return data.PutBlobResult{}, err
	}
	if contentLen >= 0 {
		req.ContentLength = contentLen
	}
	if priority != "" {
		req.Header.Set("X-Fos-Priority", priority)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return data.PutBlobResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return data.PutBlobResult{}, fmt.Errorf("fos-data put failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var info data.PutBlobResult
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return data.PutBlobResult{}, err
	}
	return info, nil
}

func unwrapUploadBody(r *http.Request) (io.Reader, int64) {
	if strings.EqualFold(r.Header.Get("X-Amz-Content-Sha256"), sigv4.StreamingPayloadHeader) {
		decodedLen := int64(-1)
		if v := r.Header.Get("X-Amz-Decoded-Content-Length"); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				decodedLen = n
			}
		}
		return sigv4.NewChunkedReader(r.Body), decodedLen
	}
	return r.Body, r.ContentLength
}

func extractUserMeta(h http.Header) map[string]string {
	var m map[string]string
	for k, vals := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-meta-") && len(vals) > 0 {
			if m == nil {
				m = make(map[string]string)
			}
			m[strings.TrimPrefix(lk, "x-amz-meta-")] = vals[0]
		}
	}
	return m
}

func (s *Service) handlePutObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	bodyReader, contentLen := unwrapUploadBody(r)
	storageClass := cluster.NormalizeStorageClass(r.Header.Get("X-Amz-Storage-Class"))
	pool := s.selectPool(r.Context(), storageClass, contentLen)
	pack := contentLen >= 0 && contentLen <= 64*1024 && r.Header.Get("X-Fos-No-Pack") != "1"
	priority := "p0"
	if contentLen > 1024*1024 {
		priority = "p1"
	}

	// End-to-end streaming checksum computation (CRC32C + SHA-256) over plaintext.
	crcH := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	shaH := sha256.New()
	teeReader := io.TeeReader(bodyReader, io.MultiWriter(crcH, shaH))

	// Optional SSE-S3 / SSE-KMS / SSE-C chunked AES-256-GCM encryption.
	var encMeta *crypto.EncryptionMeta
	var uploadReader io.Reader = teeReader
	uploadLen := contentLen
	sseMode, kmsKeyID, custKey, sseErr := s.parsePutSSE(r)
	if sseErr != nil {
		writeS3Error(w, http.StatusBadRequest, "InvalidArgument", sseErr.Error())
		return
	}
	if sseMode != "" {
		em, dek, perr := s.kms.PrepareEncryption(sseMode, kmsKeyID, custKey)
		if perr != nil {
			writeS3Error(w, http.StatusBadRequest, "KMSKeyNotFound", perr.Error())
			return
		}
		ciphertext, plainLen, eerr := crypto.EncryptStream(teeReader, dek, em.ChunkSize)
		if eerr != nil {
			writeS3Error(w, http.StatusInternalServerError, "InternalError", eerr.Error())
			return
		}
		em.PlainSize = plainLen
		encMeta = &em
		uploadReader = bytes.NewReader(ciphertext)
		uploadLen = int64(len(ciphertext))
		pack = false // Encrypted blobs carry chunked GCM framing and stay standalone.
	}

	info, err := s.putBlobToData(r.Context(), uploadReader, pool.ID, uploadLen, pack, priority)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}

	var crcBytes [4]byte
	binary.BigEndian.PutUint32(crcBytes[:], crcH.Sum32())
	gotCRC32C := base64.StdEncoding.EncodeToString(crcBytes[:])
	gotSHA256 := base64.StdEncoding.EncodeToString(shaH.Sum(nil))
	if want := strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Crc32c")); want != "" && want != gotCRC32C {
		writeS3Error(w, http.StatusBadRequest, "BadDigest", "CRC32C checksum mismatch")
		return
	}
	if want := strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Sha256")); want != "" && want != gotSHA256 {
		writeS3Error(w, http.StatusBadRequest, "BadDigest", "SHA256 checksum mismatch")
		return
	}

	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	logicalSize := info.Size
	if encMeta != nil {
		logicalSize = encMeta.PlainSize
	}
	body, _ := json.Marshal(meta.PutObjectRequest{
		Object: meta.ObjectMeta{
			Bucket:         bucket,
			Key:            key,
			Size:           logicalSize,
			ETag:           info.ETag,
			ChecksumCRC32C: gotCRC32C,
			ChecksumSHA256: gotSHA256,
			RetainUntil:    r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"),
			ContentType:    ct,
			StorageClass:   storageClass,
			UserMetadata:   extractUserMeta(r.Header),
			Encryption:     encMeta,
			Extents: []meta.BlobExtent{
				{
					BlobID:    info.ID,
					ClusterID: pool.ClusterID,
					PoolID:    info.PoolID,
					Offset:    info.Offset,
					Length:    info.Size,
					ETag:      info.ETag,
					Packed:    info.Packed,
				},
			},
		},
		IfNoneMatch: r.Header.Get("If-None-Match"),
		IfMatch:     r.Header.Get("If-Match"),
	})
	mreq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, s.metaURL+"/v1/objects", bytes.NewReader(body))
	mreq.Header.Set("Content-Type", "application/json")
	mresp, err := s.client.Do(mreq)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer mresp.Body.Close()
	if mresp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	if mresp.StatusCode == http.StatusPreconditionFailed {
		writeS3Error(w, http.StatusPreconditionFailed, "PreconditionFailed", "At least one precondition failed")
		return
	}
	if mresp.StatusCode == http.StatusInsufficientStorage {
		writeS3Error(w, http.StatusInsufficientStorage, "QuotaExceeded", "Bucket quota exceeded")
		return
	}
	if mresp.StatusCode == http.StatusForbidden {
		writeS3Error(w, http.StatusForbidden, "AccessDenied", "Object is locked by WORM retention policy")
		return
	}
	if mresp.StatusCode >= 300 {
		writeS3Error(w, mresp.StatusCode, "InternalError", "Metadata commit failed")
		return
	}
	var saved meta.ObjectMeta
	_ = json.NewDecoder(mresp.Body).Decode(&saved)
	w.Header().Set("ETag", `"`+info.ETag+`"`)
	w.Header().Set("X-Amz-Checksum-Crc32c", gotCRC32C)
	w.Header().Set("X-Amz-Checksum-Sha256", gotSHA256)
	if saved.VersionID != "" {
		w.Header().Set("X-Amz-Version-Id", saved.VersionID)
	}
	writeSSEHeaders(w, encMeta)
	w.Header().Set("X-Amz-Storage-Class", storageClass)
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleCopyObject(w http.ResponseWriter, r *http.Request, dstBucket, dstKey, copySrc string) {
	decoded, err := url.PathUnescape(strings.TrimPrefix(copySrc, "/"))
	if err != nil {
		writeS3Error(w, http.StatusBadRequest, "InvalidArgument", "invalid copy source")
		return
	}
	parts := strings.SplitN(decoded, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeS3Error(w, http.StatusBadRequest, "InvalidArgument", "invalid copy source")
		return
	}
	srcObj, code := s.fetchObjectMeta(r.Context(), parts[0], parts[1])
	if code != http.StatusOK {
		writeS3Error(w, code, "NoSuchKey", "Source object not found")
		return
	}
	// Copy data into a fresh immutable FStore Blob so deleting source never breaks copy.
	var fullBuf bytes.Buffer
	for _, ext := range srcObj.Extents {
		chunk, rerr := s.readBlobRange(r.Context(), ext.PoolID, ext.BlobID, ext.Offset, ext.Length)
		if rerr != nil {
			writeS3Error(w, http.StatusBadGateway, "InternalError", rerr.Error())
			return
		}
		_, _ = fullBuf.Write(chunk)
	}
	pool := s.selectPool(r.Context(), srcObj.StorageClass, int64(fullBuf.Len()))
	info, err := s.putBlobToData(r.Context(), &fullBuf, pool.ID, int64(fullBuf.Len()), false, "p1")
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	body, _ := json.Marshal(meta.PutObjectRequest{
		Object: meta.ObjectMeta{
			Bucket:       dstBucket,
			Key:          dstKey,
			Size:         info.Size,
			ETag:         info.ETag,
			ContentType:  srcObj.ContentType,
			UserMetadata: srcObj.UserMetadata,
			Extents:      []meta.BlobExtent{{BlobID: info.ID, Offset: 0, Length: info.Size, ETag: info.ETag}},
		},
	})
	mreq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, s.metaURL+"/v1/objects", bytes.NewReader(body))
	mreq.Header.Set("Content-Type", "application/json")
	mresp, err := s.client.Do(mreq)
	if err != nil || mresp.StatusCode >= 300 {
		writeS3Error(w, http.StatusBadGateway, "InternalError", "CopyObject metadata commit failed")
		return
	}
	defer mresp.Body.Close()
	type copyResult struct {
		XMLName      xml.Name `xml:"CopyObjectResult"`
		ETag         string   `xml:"ETag"`
		LastModified string   `xml:"LastModified"`
	}
	writeXML(w, http.StatusOK, copyResult{
		ETag:         `"` + info.ETag + `"`,
		LastModified: time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Service) fetchObjectMeta(ctx context.Context, bucket, key string) (meta.ObjectMeta, int) {
	u := fmt.Sprintf("%s/v1/objects/%s/%s", s.metaURL, url.PathEscape(bucket), key)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		return meta.ObjectMeta{}, http.StatusBadGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return meta.ObjectMeta{}, resp.StatusCode
	}
	var obj meta.ObjectMeta
	if err := json.NewDecoder(resp.Body).Decode(&obj); err != nil {
		return meta.ObjectMeta{}, http.StatusBadGateway
	}
	return obj, http.StatusOK
}

func (s *Service) readBlobRange(ctx context.Context, poolID, blobID string, offset, length int64) ([]byte, error) {
	u := fmt.Sprintf("%s/v1/blobs/%s?offset=%d&length=%d", s.dataURL, url.PathEscape(blobID), offset, length)
	if poolID != "" {
		u += "&pool=" + url.QueryEscape(poolID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Fos-Priority", "p0")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fos-data read blob %s failed: %d", blobID, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func parseByteRange(hdr string, total int64) (start, end int64, ok bool) {
	if !strings.HasPrefix(hdr, "bytes=") || total <= 0 {
		return 0, 0, false
	}
	spec := strings.TrimPrefix(hdr, "bytes=")
	parts := strings.SplitN(spec, "-", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	if parts[0] == "" {
		suffix, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, false
		}
		if suffix > total {
			suffix = total
		}
		return total - suffix, total - 1, true
	}
	sVal, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || sVal < 0 || sVal >= total {
		return 0, 0, false
	}
	if parts[1] == "" {
		return sVal, total - 1, true
	}
	eVal, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || eVal < sVal {
		return 0, 0, false
	}
	if eVal >= total {
		eVal = total - 1
	}
	return sVal, eVal, true
}

func (s *Service) handleGetObject(w http.ResponseWriter, r *http.Request, bucket, key string, headOnly bool) {
	versionID := r.URL.Query().Get("versionId")
	obj, code := s.fetchObjectMetaVersion(r.Context(), bucket, key, versionID)
	if code == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist")
		return
	}
	if code != http.StatusOK {
		writeS3Error(w, code, "InternalError", "Failed to fetch object metadata")
		return
	}

	w.Header().Set("Content-Type", obj.ContentType)
	w.Header().Set("ETag", `"`+obj.ETag+`"`)
	w.Header().Set("Accept-Ranges", "bytes")
	if lm, err := time.Parse(time.RFC3339, obj.LastModified); err == nil {
		w.Header().Set("Last-Modified", lm.UTC().Format(http.TimeFormat))
	}
	writeSSEHeaders(w, obj.Encryption)
	if obj.VersionID != "" {
		w.Header().Set("X-Amz-Version-Id", obj.VersionID)
	}
	if obj.StorageClass != "" {
		w.Header().Set("X-Amz-Storage-Class", obj.StorageClass)
	}
	if obj.ChecksumCRC32C != "" {
		w.Header().Set("X-Amz-Checksum-Crc32c", obj.ChecksumCRC32C)
	}
	if obj.ChecksumSHA256 != "" {
		w.Header().Set("X-Amz-Checksum-Sha256", obj.ChecksumSHA256)
	}
	if obj.RetainUntil != "" {
		w.Header().Set("X-Amz-Object-Lock-Retain-Until-Date", obj.RetainUntil)
	}
	for k, v := range obj.UserMetadata {
		w.Header().Set("X-Amz-Meta-"+k, v)
	}

	// Evaluate conditional GET/HEAD headers (If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since).
	if condStatus, condCode, condMsg := checkGetConditions(r, obj); condStatus != 0 {
		if condStatus == http.StatusNotModified {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		writeS3Error(w, condStatus, condCode, condMsg)
		return
	}

	// Resolve DEK early if encrypted (validates SSE-C key on both GET and HEAD).
	var dek []byte
	if obj.Encryption != nil && obj.Encryption.Mode != "" {
		var custKey []byte
		if obj.Encryption.Mode == "SSE-C" {
			ck, _, perr := crypto.ParseCustomerKey(
				strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Key")),
				strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Key-Md5")),
			)
			if perr != nil {
				writeS3Error(w, http.StatusBadRequest, "InvalidArgument", perr.Error())
				return
			}
			custKey = ck
		}
		var derr error
		dek, derr = s.kms.ResolveDEK(*obj.Encryption, custKey)
		if derr != nil {
			writeS3Error(w, http.StatusForbidden, "AccessDenied", derr.Error())
			return
		}
	}

	if headOnly {
		w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}

	start := int64(0)
	end := obj.Size - 1
	status := http.StatusOK
	if rangeHdr := r.Header.Get("Range"); rangeHdr != "" {
		rs, re, ok := parseByteRange(rangeHdr, obj.Size)
		if !ok {
			writeS3Error(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "Invalid byte range")
			return
		}
		start, end = rs, re
		status = http.StatusPartialContent
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, obj.Size))
	}

	reqLen := int64(0)
	if obj.Size > 0 {
		reqLen = end - start + 1
	}

	// Random-access chunked AES-256-GCM decryption path for SSE objects.
	if obj.Encryption != nil && obj.Encryption.Mode != "" && reqLen > 0 && len(obj.Extents) > 0 {
		ext := obj.Extents[0]
		cOff, cLen, firstChunk, trimStart := crypto.CipherRangeForPlainRange(start, end, obj.Size, obj.Encryption.ChunkSize)
		ct, rerr := s.readBlobRange(r.Context(), ext.PoolID, ext.BlobID, ext.Offset+cOff, cLen)
		if rerr != nil {
			writeS3Error(w, http.StatusBadGateway, "InternalError", rerr.Error())
			return
		}
		pt, derr := crypto.DecryptChunks(ct, dek, obj.Encryption.ChunkSize, firstChunk, trimStart, reqLen)
		if derr != nil {
			writeS3Error(w, http.StatusInternalServerError, "InternalError", derr.Error())
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(pt)))
		w.WriteHeader(status)
		_, _ = w.Write(pt)
		return
	}

	// True streaming GET with O(log P) binary-search extent seeking for zero-copy MPU objects.
	w.Header().Set("Content-Length", strconv.FormatInt(reqLen, 10))
	w.WriteHeader(status)
	if reqLen == 0 {
		return
	}

	flusher, canFlush := w.(http.Flusher)
	startIdx, pos := findFirstOverlappingExtent(obj.Extents, start)
	reqEnd := start + reqLen
	for i := startIdx; i < len(obj.Extents); i++ {
		ext := obj.Extents[i]
		eStart := pos
		eEnd := pos + ext.Length
		pos = eEnd
		if eStart >= reqEnd {
			break
		}
		if eEnd <= start {
			continue
		}
		sliceStart := start - eStart
		if sliceStart < 0 {
			sliceStart = 0
		}
		sliceEnd := reqEnd - eStart
		if sliceEnd > ext.Length {
			sliceEnd = ext.Length
		}
		if err := s.streamBlobRange(r.Context(), w, ext.PoolID, ext.BlobID, ext.Offset+sliceStart, sliceEnd-sliceStart); err != nil {
			return
		}
		if canFlush {
			flusher.Flush()
		}
	}
}

func (s *Service) handleDeleteObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	vid := r.URL.Query().Get("versionId")
	u := fmt.Sprintf("%s/v1/objects/%s/%s", s.metaURL, url.PathEscape(bucket), key)
	if vid != "" {
		u = fmt.Sprintf("%s/v1/version-object/%s/%s?versionId=%s", s.metaURL, url.PathEscape(bucket), key, url.QueryEscape(vid))
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodDelete, u, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		writeS3Error(w, http.StatusForbidden, "AccessDenied", "Object is locked by WORM retention policy")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleInitMultipart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	payload, _ := json.Marshal(map[string]any{
		"bucket":        bucket,
		"key":           key,
		"content_type":  ct,
		"user_metadata": extractUserMeta(r.Header),
	})
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, s.metaURL+"/v1/mpu/init", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	var u meta.MultipartUpload
	_ = json.NewDecoder(resp.Body).Decode(&u)
	type initResult struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		Xmlns    string   `xml:"xmlns,attr"`
		Bucket   string   `xml:"Bucket"`
		Key      string   `xml:"Key"`
		UploadId string   `xml:"UploadId"`
	}
	writeXML(w, http.StatusOK, initResult{
		Xmlns:    "http://s3.amazonaws.com/doc/2006-03-01/",
		Bucket:   u.Bucket,
		Key:      u.Key,
		UploadId: u.UploadID,
	})
}

func (s *Service) handleUploadPart(w http.ResponseWriter, r *http.Request, uploadID, partNumStr string) {
	partNum, err := strconv.Atoi(partNumStr)
	if err != nil || partNum < 1 || partNum > 10000 {
		writeS3Error(w, http.StatusBadRequest, "InvalidArgument", "invalid partNumber")
		return
	}
	bodyReader, contentLen := unwrapUploadBody(r)
	pool := s.selectPool(r.Context(), r.Header.Get("X-Amz-Storage-Class"), contentLen)
	info, err := s.putBlobToData(r.Context(), bodyReader, pool.ID, contentLen, false, "p1")
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	payload, _ := json.Marshal(meta.MultipartPart{
		PartNumber: partNum,
		BlobID:     info.ID,
		ClusterID:  pool.ClusterID,
		PoolID:     info.PoolID,
		Size:       info.Size,
		ETag:       info.ETag,
	})
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPut, s.metaURL+"/v1/mpu/"+url.PathEscape(uploadID)+"/parts", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchUpload", "Multipart upload not found")
		return
	}
	w.Header().Set("ETag", `"`+info.ETag+`"`)
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleCompleteMultipart(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string) {
	var xmlReq struct {
		Parts []struct {
			PartNumber int    `xml:"PartNumber"`
			ETag       string `xml:"ETag"`
		} `xml:"Part"`
	}
	_ = xml.NewDecoder(r.Body).Decode(&xmlReq)
	var metaReq meta.CompleteMultipartRequest
	for _, p := range xmlReq.Parts {
		metaReq.Parts = append(metaReq.Parts, struct {
			PartNumber int    `json:"part_number"`
			ETag       string `json:"etag"`
		}{PartNumber: p.PartNumber, ETag: p.ETag})
	}
	payload, _ := json.Marshal(metaReq)
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, s.metaURL+"/v1/mpu/"+url.PathEscape(uploadID)+"/complete", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchUpload", "Multipart upload not found")
		return
	}
	if resp.StatusCode >= 300 {
		writeS3Error(w, resp.StatusCode, "InvalidPart", "CompleteMultipartUpload failed")
		return
	}
	var obj meta.ObjectMeta
	_ = json.NewDecoder(resp.Body).Decode(&obj)
	type completeResult struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		Xmlns   string   `xml:"xmlns,attr"`
		Bucket  string   `xml:"Bucket"`
		Key     string   `xml:"Key"`
		ETag    string   `xml:"ETag"`
	}
	writeXML(w, http.StatusOK, completeResult{
		Xmlns:  "http://s3.amazonaws.com/doc/2006-03-01/",
		Bucket: bucket,
		Key:    key,
		ETag:   `"` + obj.ETag + `"`,
	})
}

func (s *Service) handleAbortMultipart(w http.ResponseWriter, r *http.Request, uploadID string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodDelete, s.metaURL+"/v1/mpu/"+url.PathEscape(uploadID), nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchUpload", "Multipart upload not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeXML(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(v)
}

func writeS3Error(w http.ResponseWriter, status int, code, msg string) {
	type errXML struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}
	writeXML(w, status, errXML{Code: code, Message: msg})
}
