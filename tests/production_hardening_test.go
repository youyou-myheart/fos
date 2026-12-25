package tests

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/data"
	"github.com/youyou-myheart/fos/internal/gateway"
	"github.com/youyou-myheart/fos/internal/gc"
	"github.com/youyou-myheart/fos/internal/iam"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/sigv4"
	"github.com/youyou-myheart/fos/internal/store/memory"
	"github.com/youyou-myheart/fos/pkg/storage"
)

func TestStreamingSigV4PerChunkSignatureVerification(t *testing.T) {
	signingKey := sigv4.SigningKey("SECRET_KEY", "20261225", "us-east-1", "s3")
	amzDate := "20261225T120000Z"
	scope := "20261225/us-east-1/s3/aws4_request"
	seedSig := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	c1 := []byte("hello")
	h1 := sha256.Sum256(c1)
	sig1 := sigv4.ComputeChunkSignature(signingKey, amzDate, scope, seedSig, hex.EncodeToString(h1[:]))

	c2 := []byte("-fstore!")
	h2 := sha256.Sum256(c2)
	sig2 := sigv4.ComputeChunkSignature(signingKey, amzDate, scope, sig1, hex.EncodeToString(h2[:]))

	emptyH := sha256.Sum256(nil)
	sigEnd := sigv4.ComputeChunkSignature(signingKey, amzDate, scope, sig2, hex.EncodeToString(emptyH[:]))

	validWire := fmt.Sprintf("%x;chunk-signature=%s\r\n%s\r\n%x;chunk-signature=%s\r\n%s\r\n0;chunk-signature=%s\r\n\r\n",
		len(c1), sig1, c1, len(c2), sig2, c2, sigEnd)

	r := sigv4.NewVerifyingChunkedReader(bytes.NewBufferString(validWire), seedSig, signingKey, amzDate, scope)
	got, err := io.ReadAll(r)
	if err != nil || string(got) != "hello-fstore!" {
		t.Fatalf("valid chunked stream failed: err=%v got=%q", err, string(got))
	}

	// Tamper 1 byte in chunk 1 -> must fail signature verification!
	tamperedWire := fmt.Sprintf("%x;chunk-signature=%s\r\n%s\r\n0;chunk-signature=%s\r\n\r\n",
		len(c1), sig1, "Xello", sigEnd)
	rBad := sigv4.NewVerifyingChunkedReader(bytes.NewBufferString(tamperedWire), seedSig, signingKey, amzDate, scope)
	if _, err := io.ReadAll(rBad); err == nil {
		t.Fatal("expected tampered chunk signature to be rejected")
	}
}

func TestProductionHardeningDynamicMountPackCompactionChecksumQuotaWORMAndInternalToken(t *testing.T) {
	// Enable internal service token across all microservices!
	t.Setenv("FOS_INTERNAL_TOKEN", "prod-secret-internal-token")

	metaMem := memory.New()
	defaultMem := memory.New()

	iamSvc := iam.New(metaMem, false)
	metaSvc := meta.New(metaMem)
	dataSvc := data.New(defaultMem)
	dataSvc.SetPoolMounter(func(req data.PoolMountRequest) (storage.BlobStore, error) {
		return memory.New(), nil
	})

	ak, sk := "AKIA_PROD", "SECRET_PROD_999"
	_ = iamSvc.PutCredential(context.Background(), iam.Credential{
		AccessKey: ak, SecretKey: sk, Tenant: "prod", Roles: []string{"admin"},
	})

	iamSrv := httptest.NewServer(iamSvc.Handler())
	defer iamSrv.Close()
	metaSrv := httptest.NewServer(metaSvc.Handler())
	defer metaSrv.Close()
	dataSrv := httptest.NewServer(dataSvc.Handler())
	defer dataSrv.Close()

	gwSvc := gateway.New(gateway.Config{MetaURL: metaSrv.URL, DataURL: dataSrv.URL, IAMURL: iamSrv.URL})
	gwSrv := httptest.NewServer(gwSvc.Handler())
	defer gwSrv.Close()

	gcSvc := gc.New(metaSrv.URL, dataSrv.URL)
	gcSrv := httptest.NewServer(gcSvc.Handler())
	defer gcSrv.Close()

	// 1. Verify internal service token rejects unauthenticated direct calls to fos-meta!
	rawResp, err := http.Get(metaSrv.URL + "/v1/buckets")
	if err != nil {
		t.Fatal(err)
	}
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-Fos-Internal-Token, got %d", rawResp.StatusCode)
	}

	// 2. Dynamic hot-mount a new pool onto fos-data via HTTP!
	intClient := auth.NewClient(10*time.Second, nil)
	mountReq, _ := http.NewRequest(http.MethodPost, dataSrv.URL+"/v1/pools/mount",
		bytes.NewBufferString(`{"id":"hot-mounted-pool","backend":"memory"}`))
	mountReq.Header.Set("Content-Type", "application/json")
	mResp, err := intClient.Do(mountReq)
	if err != nil || mResp.StatusCode != http.StatusCreated {
		t.Fatalf("dynamic pool mount failed: err=%v status=%v", err, mResp)
	}
	_ = mResp.Body.Close()

	s3Client := gwSrv.Client()
	doS3 := func(method, path string, body []byte, hdrs map[string]string) (*http.Response, []byte) {
		req, err := http.NewRequest(method, gwSrv.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		sigv4.SignRequest(req, ak, sk, "us-east-1", "s3", time.Now().UTC().Format("20060102T150405Z"), "")
		resp, err := s3Client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 3. Create bucket + verify X-Amz-Request-Id tracing header
	r, _ := doS3(http.MethodPut, "/prod-bkt", nil, nil)
	if r.StatusCode != http.StatusOK || r.Header.Get(auth.RequestIDHeader) == "" {
		t.Fatalf("CreateBucket failed or missing Request-Id: status=%d hdr=%v", r.StatusCode, r.Header)
	}

	// 4. End-to-End CRC32C Checksum verification (valid passes, bad returns 400 BadDigest)
	payload := []byte("end-to-end-checksum-verified-payload")
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli)))
	goodCRC := base64.StdEncoding.EncodeToString(crcBuf[:])

	rBad, _ := doS3(http.MethodPut, "/prod-bkt/bad.bin", payload, map[string]string{"X-Amz-Checksum-Crc32c": "AAAAAA=="})
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 BadDigest on CRC mismatch, got %d", rBad.StatusCode)
	}
	rGood, _ := doS3(http.MethodPut, "/prod-bkt/good.bin", payload, map[string]string{"X-Amz-Checksum-Crc32c": goodCRC})
	if rGood.StatusCode != http.StatusOK || rGood.Header.Get("X-Amz-Checksum-Crc32c") != goodCRC {
		t.Fatalf("valid CRC32C PUT failed: status=%d gotCRC=%q", rGood.StatusCode, rGood.Header.Get("X-Amz-Checksum-Crc32c"))
	}

	// 5. Object Lock (WORM): upload with future Retain-Until-Date -> DELETE & overwrite must return 403!
	retainUntil := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	rLock, _ := doS3(http.MethodPut, "/prod-bkt/worm.bin", []byte("immutable-audit-log"), map[string]string{
		"X-Amz-Object-Lock-Retain-Until-Date": retainUntil,
	})
	if rLock.StatusCode != http.StatusOK {
		t.Fatalf("WORM PUT failed: %d", rLock.StatusCode)
	}
	rDelLock, _ := doS3(http.MethodDelete, "/prod-bkt/worm.bin", nil, nil)
	if rDelLock.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 AccessDenied deleting WORM object, got %d", rDelLock.StatusCode)
	}
	rOverLock, _ := doS3(http.MethodPut, "/prod-bkt/worm.bin", []byte("tamper"), nil)
	if rOverLock.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 AccessDenied overwriting WORM object, got %d", rOverLock.StatusCode)
	}

	// 6. Bucket Quota enforcement (max_bytes = 200 -> 500-byte PUT must return 507 QuotaExceeded)
	qReq, _ := http.NewRequest(http.MethodPut, metaSrv.URL+"/v1/buckets/prod-bkt/quota",
		bytes.NewBufferString(`{"max_bytes":200,"max_objects":100}`))
	qReq.Header.Set("Content-Type", "application/json")
	qResp, err := intClient.Do(qReq)
	if err != nil || qResp.StatusCode != http.StatusOK {
		t.Fatalf("set quota failed: err=%v", err)
	}
	_ = qResp.Body.Close()

	rOverQ, _ := doS3(http.MethodPut, "/prod-bkt/too-big.bin", bytes.Repeat([]byte("Q"), 500), nil)
	if rOverQ.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 QuotaExceeded, got %d", rOverQ.StatusCode)
	}
	// Lift quota for pack compaction test.
	qReq2, _ := http.NewRequest(http.MethodPut, metaSrv.URL+"/v1/buckets/prod-bkt/quota",
		bytes.NewBufferString(`{"max_bytes":0,"max_objects":0}`))
	qReq2.Header.Set("Content-Type", "application/json")
	qResp2, _ := intClient.Do(qReq2)
	_ = qResp2.Body.Close()

	// 7. Closed-Loop Pack Blob Compaction:
	//    Pack 6 small objects together, delete 3 of them, run /v1/compaction/run-once,
	//    verify old pack blob is compacted & deleted while the 3 surviving objects still read identically!
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p := bytes.Repeat([]byte{byte('0' + idx)}, 2048)
			resp, _ := doS3(http.MethodPut, fmt.Sprintf("/prod-bkt/pack-%d.bin", idx), p, nil)
			if resp.StatusCode != http.StatusOK {
				t.Errorf("pack put %d failed: %d", idx, resp.StatusCode)
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < 3; i++ {
		resp, _ := doS3(http.MethodDelete, fmt.Sprintf("/prod-bkt/pack-%d.bin", i), nil, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("delete pack-%d failed: %d", i, resp.StatusCode)
		}
	}

	compReq, _ := http.NewRequest(http.MethodPost, gcSrv.URL+"/v1/compaction/run-once", nil)
	compResp, err := intClient.Do(compReq)
	if err != nil {
		t.Fatalf("compaction run-once: %v", err)
	}
	var compSum gc.RunSummary
	_ = json.NewDecoder(compResp.Body).Decode(&compSum)
	_ = compResp.Body.Close()
	if compSum.CompactedPacks < 1 || compSum.RewrittenObjs < 3 || compSum.Errors != 0 {
		t.Fatalf("expected >=1 compacted pack & >=3 rewritten objects, got %+v", compSum)
	}
	for i := 3; i < 6; i++ {
		_, got := doS3(http.MethodGet, fmt.Sprintf("/prod-bkt/pack-%d.bin", i), nil, nil)
		if len(got) != 2048 || got[0] != byte('0'+i) {
			t.Fatalf("surviving object pack-%d corrupted after pack compaction", i)
		}
	}
}
