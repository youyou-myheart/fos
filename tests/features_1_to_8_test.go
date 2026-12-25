package tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/cache"
	"github.com/youyou-myheart/fos/internal/data"
	"github.com/youyou-myheart/fos/internal/gateway"
	"github.com/youyou-myheart/fos/internal/gc"
	"github.com/youyou-myheart/fos/internal/iam"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/rebalancer"
	"github.com/youyou-myheart/fos/internal/replicator"
	"github.com/youyou-myheart/fos/internal/sigv4"
	"github.com/youyou-myheart/fos/internal/store/memory"
	"github.com/youyou-myheart/fos/internal/telemetry"
)

type testCluster struct {
	backend *memory.Store
	metaSvc *meta.Service
	dataSvc *data.Service
	iamSvc  *iam.Service
	gwSvc   *gateway.Service
	metaSrv *httptest.Server
	dataSrv *httptest.Server
	iamSrv  *httptest.Server
	gwSrv   *httptest.Server
}

func startTestCluster(t *testing.T, baseDomain, auditLog string, allowAnon bool) *testCluster {
	t.Helper()
	be := memory.New()
	mSvc := meta.New(be)
	dSvc := data.New(be)
	iSvc := iam.New(be, allowAnon)
	mSrv := httptest.NewServer(mSvc.Handler())
	dSrv := httptest.NewServer(dSvc.Handler())
	iSrv := httptest.NewServer(iSvc.Handler())
	gSvc := gateway.New(gateway.Config{
		MetaURL:    mSrv.URL,
		DataURL:    dSrv.URL,
		IAMURL:     iSrv.URL,
		BaseDomain: baseDomain,
		AuditLog:   auditLog,
	})
	gSrv := httptest.NewServer(gSvc.Handler())
	t.Cleanup(func() {
		gSrv.Close()
		iSrv.Close()
		dSrv.Close()
		mSrv.Close()
		_ = gSvc.Audit().Close()
	})
	return &testCluster{be, mSvc, dSvc, iSvc, gSvc, mSrv, dSrv, iSrv, gSrv}
}

// Feature 1: SSE-S3 / SSE-KMS / SSE-C (with random-access Range 206 decryption) + TLS/mTLS.
func TestFeature1_SSE_And_MTLS(t *testing.T) {
	c := startTestCluster(t, "", "", true)
	if err := c.gwSvc.KeyManager().PutKMSKey("kms-ai-prod", []byte("super-secret-kms-key-material")); err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path string, body []byte, hdrs map[string]string) (*http.Response, []byte) {
		t.Helper()
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, _ := http.NewRequest(method, c.gwSrv.URL+path, r)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, _ := doReq(http.MethodPut, "/enc-bkt", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("create bucket: %d", resp.StatusCode)
	}

	// 200 KiB payload crossing 4 x 64 KiB AES-GCM chunks.
	payload := make([]byte, 200*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xff)
	}

	// 1a. SSE-S3 + Range 206 across chunk boundaries.
	resp, _ = doReq(http.MethodPut, "/enc-bkt/s3.bin", payload, map[string]string{
		"X-Amz-Server-Side-Encryption": "AES256",
	})
	if resp.StatusCode != 200 || resp.Header.Get("X-Amz-Server-Side-Encryption") != "AES256" {
		t.Fatalf("SSE-S3 put failed: %d", resp.StatusCode)
	}
	resp, got := doReq(http.MethodGet, "/enc-bkt/s3.bin", nil, map[string]string{"Range": "bytes=65500-131100"})
	if resp.StatusCode != 206 || !bytes.Equal(got, payload[65500:131101]) {
		t.Fatalf("SSE-S3 range mismatch: status=%d len=%d", resp.StatusCode, len(got))
	}

	// 1b. SSE-KMS with custom key.
	resp, _ = doReq(http.MethodPut, "/enc-bkt/kms.bin", payload, map[string]string{
		"X-Amz-Server-Side-Encryption":                "aws:kms",
		"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id": "kms-ai-prod",
	})
	if resp.StatusCode != 200 || resp.Header.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id") != "kms-ai-prod" {
		t.Fatalf("SSE-KMS put failed: %d", resp.StatusCode)
	}
	resp, got = doReq(http.MethodGet, "/enc-bkt/kms.bin", nil, nil)
	if resp.StatusCode != 200 || !bytes.Equal(got, payload) {
		t.Fatalf("SSE-KMS full decrypt mismatch: status=%d len=%d", resp.StatusCode, len(got))
	}

	// 1c. SSE-C with customer 256-bit key + MD5 validation.
	custKey := make([]byte, 32)
	_, _ = rand.Read(custKey)
	keyB64 := base64.StdEncoding.EncodeToString(custKey)
	md5Sum := md5.Sum(custKey)
	md5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])
	ssecHdrs := map[string]string{
		"X-Amz-Server-Side-Encryption-Customer-Algorithm": "AES256",
		"X-Amz-Server-Side-Encryption-Customer-Key":       keyB64,
		"X-Amz-Server-Side-Encryption-Customer-Key-Md5":   md5B64,
	}
	resp, _ = doReq(http.MethodPut, "/enc-bkt/c.bin", payload[:4096], ssecHdrs)
	if resp.StatusCode != 200 {
		t.Fatalf("SSE-C put failed: %d", resp.StatusCode)
	}
	// Missing key must fail.
	resp, _ = doReq(http.MethodGet, "/enc-bkt/c.bin", nil, nil)
	if resp.StatusCode != 400 && resp.StatusCode != 403 {
		t.Fatalf("expected SSE-C rejection without key, got %d", resp.StatusCode)
	}
	// Correct key succeeds.
	resp, got = doReq(http.MethodGet, "/enc-bkt/c.bin", nil, ssecHdrs)
	if resp.StatusCode != 200 || !bytes.Equal(got, payload[:4096]) {
		t.Fatalf("SSE-C decrypt failed: %d", resp.StatusCode)
	}

	// 1d. mTLS server + client handshake verification.
	dir := t.TempDir()
	caCert, caKey := generateSelfSignedCert(t, true, nil, nil)
	srvCert, srvKey := generateSelfSignedCert(t, false, caCert, caKey)
	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", caCert.Raw)
	certPath := writePEM(t, dir, "srv.pem", "CERTIFICATE", srvCert.Raw)
	keyDER, _ := x509.MarshalECPrivateKey(srvKey)
	keyPath := writePEM(t, dir, "srv.key", "EC PRIVATE KEY", keyDER)

	tlsCfg := auth.TLSConfig{CertFile: certPath, KeyFile: keyPath, CAFile: caPath, RequireClientCert: true}
	sTLS, err := tlsCfg.BuildServerTLS()
	if err != nil {
		t.Fatalf("BuildServerTLS: %v", err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("mtls-ok"))
	}))
	ts.TLS = sTLS
	ts.StartTLS()
	defer ts.Close()

	cl, err := auth.NewTLSClient(5*time.Second, tlsCfg)
	if err != nil {
		t.Fatalf("NewTLSClient: %v", err)
	}
	mresp, err := cl.Get(ts.URL)
	if err != nil || mresp.StatusCode != 200 {
		t.Fatalf("mTLS request failed: err=%v resp=%v", err, mresp)
	}
	_ = mresp.Body.Close()
}

func generateSelfSignedCert(t *testing.T, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	signerCert := tmpl
	signerKey := priv
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &priv.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

func writePEM(t *testing.T, dir, name, blockType string, der []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Feature 2: Multi-replica HA Leader Election via distributed CAS lease.
func TestFeature2_HA_LeaderElection(t *testing.T) {
	c := startTestCluster(t, "", "", true)
	gc1 := gc.New(c.metaSrv.URL, c.dataSrv.URL)
	gc2 := gc.New(c.metaSrv.URL, c.dataSrv.URL)
	gc1.EnableLeaderElection("gc-node-1", 150*time.Millisecond)
	gc2.EnableLeaderElection("gc-node-2", 150*time.Millisecond)

	s1, err := gc1.RunOnce(context.Background(), 10)
	if err != nil || s1.SkippedStandby {
		t.Fatalf("gc1 should be leader: %+v err=%v", s1, err)
	}
	s2, err := gc2.RunOnce(context.Background(), 10)
	if err != nil || !s2.SkippedStandby {
		t.Fatalf("gc2 should be standby: %+v err=%v", s2, err)
	}
	// After TTL expires, gc2 takes over leadership seamlessly.
	time.Sleep(180 * time.Millisecond)
	s2After, err := gc2.RunOnce(context.Background(), 10)
	if err != nil || s2After.SkippedStandby {
		t.Fatalf("gc2 should take over after lease expiry: %+v err=%v", s2After, err)
	}
}

// Feature 3: FStore Elastic Virtual-Bucket Pool integration in fos-rebalancer.
func TestFeature3_ElasticPoolIntegration(t *testing.T) {
	splitCalls, mergeCalls := 0, 0
	mockFMaster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/ops/pools":
			_, _ = w.Write([]byte(`{"pools":[{"name":"epool","id":1,"space":"app","min_shards":1,"max_shards":4,"routing_epoch":2,"bucket_shards":[{"shard_id":1,"bucket_begin":0,"bucket_end":2,"kv_logical_bytes":50000,"kv_keys":50},{"shard_id":2,"bucket_begin":2,"bucket_end":4,"kv_logical_bytes":1000,"kv_keys":2}]}]}`))
		case "/v1/ops/pool/split":
			splitCalls++
			_, _ = w.Write([]byte(`{"ok":true,"pool":"epool","parent_shard_id":1,"child_shard_id":3,"migrated_keys":25}`))
		case "/v1/ops/pool/merge":
			mergeCalls++
			_, _ = w.Write([]byte(`{"ok":true,"pool":"epool","merged_shard_id":1,"retired_shard_id":2,"migrated_keys":2}`))
		}
	}))
	defer mockFMaster.Close()

	reb := rebalancer.New(mockFMaster.URL, "", 15)
	rebSrv := httptest.NewServer(reb.Handler())
	defer rebSrv.Close()

	resp, err := http.Get(rebSrv.URL + "/v1/elastic/pools")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /v1/elastic/pools failed: %v", err)
	}
	var pv struct {
		Pools []rebalancer.ElasticPoolSnapshot `json:"pools"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pv)
	_ = resp.Body.Close()
	if len(pv.Pools) != 1 || len(pv.Pools[0].BucketShards) != 2 {
		t.Fatalf("unexpected elastic pools: %+v", pv)
	}

	sResp, _ := http.Post(rebSrv.URL+"/v1/elastic/split", "application/json", strings.NewReader(`{"pool":"epool","shard_id":1}`))
	_ = sResp.Body.Close()
	mResp, _ := http.Post(rebSrv.URL+"/v1/elastic/merge", "application/json", strings.NewReader(`{"pool":"epool","left_shard_id":1,"right_shard_id":2}`))
	_ = mResp.Body.Close()
	if splitCalls != 1 || mergeCalls != 1 {
		t.Fatalf("expected split=1 merge=1, got %d/%d", splitCalls, mergeCalls)
	}
}

// Feature 4: Two-Tier Hot Read Block Cache + NVMe Spillover + Async Read-Ahead.
func TestFeature4_TwoTierReadCache_And_ReadAhead(t *testing.T) {
	c := startTestCluster(t, "", "", true)
	c.dataSvc.ConfigureReadCache(cache.Config{
		BlockSize:       32 * 1024,
		MaxMemBytes:     64 * 1024, // Forces eviction to NVMe disk dir
		DiskDir:         t.TempDir(),
		ReadAheadBlocks: 2,
	})
	req, _ := http.NewRequest(http.MethodPut, c.gwSrv.URL+"/cache-bkt", nil)
	resp, _ := http.DefaultClient.Do(req)
	_ = resp.Body.Close()

	big := bytes.Repeat([]byte("AI-DATASET-BLOCK-"), 12000) // ~204 KiB
	req, _ = http.NewRequest(http.MethodPut, c.gwSrv.URL+"/cache-bkt/epoch.bin", bytes.NewReader(big))
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()

	// Read twice: first populates cache + triggers read-ahead + disk spillover; second hits memory & disk cache.
	for i := 0; i < 2; i++ {
		r, err := http.Get(c.gwSrv.URL + "/cache-bkt/epoch.bin")
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if !bytes.Equal(got, big) {
			t.Fatalf("read %d payload mismatch", i)
		}
	}
	time.Sleep(50 * time.Millisecond)
	st := c.dataSvc.ReadCache().Stats()
	if st.Hits+st.DiskHits == 0 || st.Evictions == 0 {
		t.Fatalf("expected cache hits & disk spillover evictions, got %+v", st)
	}
}

// Feature 5 & 6: Virtual-Hosted Style, Prefix Policy, STS AssumeRole, Tagging, CORS, Conditional GET, Zero-Copy MPU.
func TestFeature5And6_S3Ecosystem_And_ZeroCopyMPU(t *testing.T) {
	c := startTestCluster(t, "s3.fos.local", "", false)

	// Issue STS temporary credentials via AssumeRole.
	stsCred, err := c.iamSvc.AssumeRole(context.Background(), iam.AssumeRoleRequest{
		Tenant: "ai-team", Roles: []string{"read", "write"}, DurationSeconds: 600,
	})
	if err != nil || !strings.HasPrefix(stsCred.AccessKey, "ASIA") || stsCred.SessionToken == "" {
		t.Fatalf("AssumeRole failed: %+v err=%v", stsCred, err)
	}
	// Add prefix-level policy: Deny writes to "vhb/secret/*".
	_ = c.iamSvc.PutPolicy(context.Background(), iam.PolicyStatement{
		ID: "deny-secret", Principal: stsCred.AccessKey, Effect: "Deny",
		Actions: []string{"write"}, Resource: "vhb/secret/*",
	})

	signedDo := func(method, host, path, rawQuery string, body []byte, extra map[string]string, withToken bool) (*http.Response, []byte) {
		t.Helper()
		fullURL := c.gwSrv.URL + path
		if rawQuery != "" {
			fullURL += "?" + rawQuery
		}
		req, _ := http.NewRequest(method, fullURL, bytes.NewReader(body))
		if host != "" {
			req.Host = host
		}
		amzDate := time.Now().UTC().Format("20060102T150405Z")
		date := amzDate[:8]
		req.Header.Set("X-Amz-Date", amzDate)
		req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		if withToken {
			req.Header.Set("X-Amz-Security-Token", stsCred.SessionToken)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		hdrMap := map[string]string{
			"host":                 req.Host,
			"x-amz-date":           amzDate,
			"x-amz-content-sha256": "UNSIGNED-PAYLOAD",
		}
		signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
		sig := sigv4.ComputeSignature(method, path, rawQuery, hdrMap, signed, amzDate, date, "us-east-1", "s3", stsCred.SecretKey, "UNSIGNED-PAYLOAD")
		req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s/us-east-1/s3/aws4_request, SignedHeaders=%s, Signature=%s",
			stsCred.AccessKey, date, strings.Join(signed, ";"), sig))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp, out
	}

	// Missing STS security token must be denied.
	resp, _ := signedDo(http.MethodPut, "", "/vhb", "", nil, nil, false)
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 without STS token, got %d", resp.StatusCode)
	}
	// Create bucket with STS token.
	resp, _ = signedDo(http.MethodPut, "", "/vhb", "", nil, nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("create bucket with STS failed: %d", resp.StatusCode)
	}
	// Prefix policy denies write to vhb/secret/x.
	resp, _ = signedDo(http.MethodPut, "", "/vhb/secret/x", "", []byte("nope"), nil, true)
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 from prefix Deny policy, got %d", resp.StatusCode)
	}
	// Virtual-Hosted Style PUT/GET on vhb.s3.fos.local/public/doc.txt.
	resp, _ = signedDo(http.MethodPut, "vhb.s3.fos.local", "/public/doc.txt", "", []byte("vh-hello"), nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("Virtual-Hosted PUT failed: %d", resp.StatusCode)
	}
	etag := resp.Header.Get("ETag")
	resp, body := signedDo(http.MethodGet, "vhb.s3.fos.local", "/public/doc.txt", "", nil, nil, true)
	if resp.StatusCode != 200 || string(body) != "vh-hello" {
		t.Fatalf("Virtual-Hosted GET mismatch: %d %q", resp.StatusCode, string(body))
	}
	// Conditional GET: If-None-Match -> 304, If-Match mismatch -> 412.
	resp, _ = signedDo(http.MethodGet, "vhb.s3.fos.local", "/public/doc.txt", "", nil, map[string]string{"If-None-Match": etag}, true)
	if resp.StatusCode != 304 {
		t.Fatalf("expected 304 NotModified, got %d", resp.StatusCode)
	}
	resp, _ = signedDo(http.MethodGet, "vhb.s3.fos.local", "/public/doc.txt", "", nil, map[string]string{"If-Match": `"wrong"`}, true)
	if resp.StatusCode != 412 {
		t.Fatalf("expected 412 PreconditionFailed, got %d", resp.StatusCode)
	}

	// Object Tagging (?tagging).
	tagXML := `<Tagging><TagSet><Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>`
	resp, _ = signedDo(http.MethodPut, "", "/vhb/public/doc.txt", "tagging=", []byte(tagXML), nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("PUT tagging failed: %d", resp.StatusCode)
	}
	resp, body = signedDo(http.MethodGet, "", "/vhb/public/doc.txt", "tagging=", nil, nil, true)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "<Value>prod</Value>") {
		t.Fatalf("GET tagging mismatch: %d %s", resp.StatusCode, string(body))
	}

	// Bucket CORS (?cors + OPTIONS preflight).
	corsXML := `<CORSConfiguration><CORSRule><AllowedOrigin>https://app.example.com</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader></CORSRule></CORSConfiguration>`
	resp, _ = signedDo(http.MethodPut, "", "/vhb", "cors=", []byte(corsXML), nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("PUT cors failed: %d", resp.StatusCode)
	}
	optReq, _ := http.NewRequest(http.MethodOptions, c.gwSrv.URL+"/vhb/public/doc.txt", nil)
	optReq.Header.Set("Origin", "https://app.example.com")
	optReq.Header.Set("Access-Control-Request-Method", "GET")
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil || optResp.StatusCode != 200 || optResp.Header.Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("CORS preflight failed: err=%v resp=%v", err, optResp)
	}
	_ = optResp.Body.Close()

	// Feature 6: Zero-Copy 10-Part MPU Manifest + O(log P) Range Read spanning parts 4..7.
	resp, initBody := signedDo(http.MethodPost, "", "/vhb/ckpt.bin", "uploads=", nil, nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("InitMultipart failed: %d", resp.StatusCode)
	}
	startIdx := strings.Index(string(initBody), "<UploadId>") + len("<UploadId>")
	endIdx := strings.Index(string(initBody), "</UploadId>")
	uploadID := string(initBody)[startIdx:endIdx]

	var completeParts strings.Builder
	completeParts.WriteString("<CompleteMultipartUpload>")
	var expectedFull bytes.Buffer
	for p := 1; p <= 10; p++ {
		partData := bytes.Repeat([]byte{byte('0' + p)}, 1000)
		expectedFull.Write(partData)
		pr, _ := signedDo(http.MethodPut, "", "/vhb/ckpt.bin", fmt.Sprintf("partNumber=%d&uploadId=%s", p, uploadID), partData, nil, true)
		if pr.StatusCode != 200 {
			t.Fatalf("UploadPart %d failed: %d", p, pr.StatusCode)
		}
		completeParts.WriteString(fmt.Sprintf("<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>", p, pr.Header.Get("ETag")))
	}
	completeParts.WriteString("</CompleteMultipartUpload>")
	resp, _ = signedDo(http.MethodPost, "", "/vhb/ckpt.bin", "uploadId="+uploadID, []byte(completeParts.String()), nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("CompleteMultipart failed: %d", resp.StatusCode)
	}
	// Verify manifest has 10 zero-copy extents & Range 3500..6499 matches bytes across parts 4..7.
	om, ok, _ := c.metaSvc.GetObject(context.Background(), "vhb", "ckpt.bin")
	if !ok || len(om.Extents) != 10 {
		t.Fatalf("expected 10 zero-copy MPU extents, got ok=%v len=%d", ok, len(om.Extents))
	}
	resp, rng := signedDo(http.MethodGet, "", "/vhb/ckpt.bin", "", nil, map[string]string{"Range": "bytes=3500-6499"}, true)
	if resp.StatusCode != 206 || !bytes.Equal(rng, expectedFull.Bytes()[3500:6500]) {
		t.Fatalf("zero-copy MPU range mismatch: status=%d len=%d", resp.StatusCode, len(rng))
	}
}

// Feature 7 & 8: Cross-Region Async Replication (fos-replicator) + OTel W3C Trace + Audit + Metering.
func TestFeature7And8_CRR_Tracing_Audit_Metering(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	src := startTestCluster(t, "", auditPath, true)
	dst := startTestCluster(t, "", "", true)

	// Create source & destination buckets.
	for _, u := range []string{src.gwSrv.URL + "/src-bkt", dst.gwSrv.URL + "/dst-bkt"} {
		req, _ := http.NewRequest(http.MethodPut, u, nil)
		resp, _ := http.DefaultClient.Do(req)
		_ = resp.Body.Close()
	}
	// Register replication rule on src.
	if err := src.metaSvc.PutReplicationRule(context.Background(), meta.ReplicationRule{
		ID: "crr-1", SourceBucket: "src-bkt", Prefix: "models/",
		DestGatewayURL: dst.gwSrv.URL, DestBucket: "dst-bkt", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	// PUT with W3C traceparent header.
	traceID := "0123456789abcdef0123456789abcdef"
	parentSpan := "1111222233334444"
	req, _ := http.NewRequest(http.MethodPut, src.gwSrv.URL+"/src-bkt/models/v1.bin", strings.NewReader("weights-v1"))
	req.Header.Set(telemetry.TraceparentHeader, fmt.Sprintf("00-%s-%s-01", traceID, parentSpan))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("PUT failed: %v", err)
	}
	_ = resp.Body.Close()

	// Run fos-replicator -> verify object arrives on dst cluster!
	rep := replicator.New(src.metaSrv.URL, src.gwSrv.URL)
	sum, err := rep.RunOnce(context.Background(), 64)
	if err != nil || sum.ReplicatedPuts != 1 {
		t.Fatalf("replication PUT failed: %+v err=%v", sum, err)
	}
	gresp, err := http.Get(dst.gwSrv.URL + "/dst-bkt/models/v1.bin")
	if err != nil || gresp.StatusCode != 200 {
		t.Fatalf("replicated object missing on dst: %v", err)
	}
	got, _ := io.ReadAll(gresp.Body)
	_ = gresp.Body.Close()
	if string(got) != "weights-v1" {
		t.Fatalf("replicated payload mismatch: %q", string(got))
	}

	// Delete on src -> replicate DELETE -> dst returns 404.
	dreq, _ := http.NewRequest(http.MethodDelete, src.gwSrv.URL+"/src-bkt/models/v1.bin", nil)
	dresp, _ := http.DefaultClient.Do(dreq)
	_ = dresp.Body.Close()
	sum2, err := rep.RunOnce(context.Background(), 64)
	if err != nil || sum2.ReplicatedDels != 1 {
		t.Fatalf("replication DELETE failed: %+v err=%v", sum2, err)
	}
	gresp2, _ := http.Get(dst.gwSrv.URL + "/dst-bkt/models/v1.bin")
	_ = gresp2.Body.Close()
	if gresp2.StatusCode != 404 {
		t.Fatalf("expected 404 after replicated delete, got %d", gresp2.StatusCode)
	}

	// Feature 8: Verify OTel traceparent span, structured audit log file, and metering!
	spans := src.gwSvc.Tracer().Recent(50)
	foundSpan := false
	for _, sp := range spans {
		if sp.TraceID == traceID && sp.ParentSpanID == parentSpan {
			foundSpan = true
			break
		}
	}
	if !foundSpan {
		t.Fatalf("expected W3C traceparent span with trace_id=%s in %+v", traceID, spans)
	}
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(auditRaw), `"bucket":"src-bkt"`) {
		t.Fatalf("expected structured audit log on disk, err=%v content=%s", err, string(auditRaw))
	}
	meterSnap := src.gwSvc.Metering().Snapshot()
	if meterSnap["buckets"] == nil {
		t.Fatalf("expected metering bucket stats, got %+v", meterSnap)
	}
}
