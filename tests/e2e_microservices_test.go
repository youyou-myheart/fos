package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/youyou-myheart/fos/internal/data"
	"github.com/youyou-myheart/fos/internal/gateway"
	"github.com/youyou-myheart/fos/internal/gc"
	"github.com/youyou-myheart/fos/internal/iam"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/rebalancer"
	"github.com/youyou-myheart/fos/internal/sigv4"
	"github.com/youyou-myheart/fos/internal/store/memory"
)

func TestFullSixMicroserviceS3Flow(t *testing.T) {
	sharedStore := memory.New()

	// 1. Start fos-iam, fos-meta, fos-data, fos-gateway, fos-gc, fos-rebalancer on real HTTP sockets.
	iamSvc := iam.New(sharedStore, false)
	if err := iamSvc.PutCredential(context.Background(), iam.Credential{
		AccessKey: "AKIAFOSTEST",
		SecretKey: "super-secret-fos-key",
		Tenant:    "team-ai",
		Roles:     []string{"admin"},
	}); err != nil {
		t.Fatal(err)
	}
	iamSrv := httptest.NewServer(iamSvc.Handler())
	defer iamSrv.Close()

	metaSrv := httptest.NewServer(meta.New(sharedStore).Handler())
	defer metaSrv.Close()

	dataSrv := httptest.NewServer(data.New(sharedStore).Handler())
	defer dataSrv.Close()

	gwSrv := httptest.NewServer(gateway.New(gateway.Config{
		MetaURL: metaSrv.URL,
		DataURL: dataSrv.URL,
		IAMURL:  iamSrv.URL,
	}).Handler())
	defer gwSrv.Close()

	gcSvc := gc.New(metaSrv.URL, dataSrv.URL)
	gcSrv := httptest.NewServer(gcSvc.Handler())
	defer gcSrv.Close()

	// Mock FMaster Admin HTTP with 40% disk skew to test fos-rebalancer.
	mockMaster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"servers": []map[string]any{
				{"id": "s0", "endpoint": "127.0.0.1:9000", "online": true, "total_bytes": 1000, "available_bytes": 200},
				{"id": "s1", "endpoint": "127.0.0.1:9001", "online": true, "total_bytes": 1000, "available_bytes": 600},
			},
		})
	}))
	defer mockMaster.Close()
	rbSrv := httptest.NewServer(rebalancer.New(mockMaster.URL, "", 15.0).Handler())
	defer rbSrv.Close()

	doSigned := func(method, path string, body []byte, hdrs map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, gwSrv.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		sigv4.SignRequest(req, "AKIAFOSTEST", "super-secret-fos-key", "us-east-1", "s3", "20261221T080000Z", "UNSIGNED-PAYLOAD")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 2. Unauthenticated request must be denied by fos-iam (403 AccessDenied).
	unauthResp, err := http.Get(gwSrv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unsigned request, got %d", unauthResp.StatusCode)
	}

	// 3. Create bucket + PutObject + If-None-Match CAS + GetObject + Range 206.
	resp := doSigned(http.MethodPut, "/models", nil, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CreateBucket failed: %d", resp.StatusCode)
	}

	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-fstore-object")
	resp = doSigned(http.MethodPut, "/models/v1/weights.bin", payload, map[string]string{
		"Content-Type":       "application/octet-stream",
		"X-Amz-Meta-Model":   "llm-7b",
		"If-None-Match":      "*",
	})
	etag := resp.Header.Get("ETag")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || etag == "" {
		t.Fatalf("PutObject failed: status=%d etag=%q", resp.StatusCode, etag)
	}

	// Duplicate PutObject with If-None-Match: * must fail 412 PreconditionFailed!
	resp = doSigned(http.MethodPut, "/models/v1/weights.bin", []byte("dup"), map[string]string{"If-None-Match": "*"})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on If-None-Match:*, got %d", resp.StatusCode)
	}

	// Partial Range read (HTTP 206).
	resp = doSigned(http.MethodGet, "/models/v1/weights.bin", nil, map[string]string{"Range": "bytes=10-19"})
	gotRange, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || string(gotRange) != "ABCDEFGHIJ" {
		t.Fatalf("Range GET failed: status=%d body=%q", resp.StatusCode, string(gotRange))
	}

	// 4. Multipart Upload: 2 parts -> zero-copy stitch -> cross-part Range read!
	resp = doSigned(http.MethodPost, "/models/ckpt/shard-0.safetensors?uploads", nil, nil)
	var initRes struct {
		UploadId string `xml:"UploadId"`
	}
	_ = xml.NewDecoder(resp.Body).Decode(&initRes)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || initRes.UploadId == "" {
		t.Fatalf("InitMultipart failed: status=%d id=%q", resp.StatusCode, initRes.UploadId)
	}

	part1 := bytes.Repeat([]byte("A"), 1024)
	part2 := bytes.Repeat([]byte("B"), 1024)
	r1 := doSigned(http.MethodPut, "/models/ckpt/shard-0.safetensors?partNumber=1&uploadId="+initRes.UploadId, part1, nil)
	etag1 := r1.Header.Get("ETag")
	_ = r1.Body.Close()
	r2 := doSigned(http.MethodPut, "/models/ckpt/shard-0.safetensors?partNumber=2&uploadId="+initRes.UploadId, part2, nil)
	etag2 := r2.Header.Get("ETag")
	_ = r2.Body.Close()

	completeXML := `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + etag1 + `</ETag></Part><Part><PartNumber>2</PartNumber><ETag>` + etag2 + `</ETag></Part></CompleteMultipartUpload>`
	rc := doSigned(http.MethodPost, "/models/ckpt/shard-0.safetensors?uploadId="+initRes.UploadId, []byte(completeXML), nil)
	_ = rc.Body.Close()
	if rc.StatusCode != http.StatusOK {
		t.Fatalf("CompleteMultipart failed: %d", rc.StatusCode)
	}

	// Cross-part Range read spanning byte 1020..1027 -> "AAAABBBB"!
	resp = doSigned(http.MethodGet, "/models/ckpt/shard-0.safetensors", nil, map[string]string{"Range": "bytes=1020-1027"})
	crossRange, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || string(crossRange) != "AAAABBBB" {
		t.Fatalf("Cross-part Range GET failed: status=%d body=%q", resp.StatusCode, string(crossRange))
	}

	// 5. ListObjectsV2 with delimiter="/" must return CommonPrefixes ["ckpt/", "v1/"].
	resp = doSigned(http.MethodGet, "/models?list-type=2&delimiter=/", nil, nil)
	listBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(listBody), "<Prefix>ckpt/</Prefix>") || !strings.Contains(string(listBody), "<Prefix>v1/</Prefix>") {
		t.Fatalf("ListObjectsV2 missing expected CommonPrefixes: %s", string(listBody))
	}

	// 6. Delete objects -> trigger fos-gc -> verify physical Blobs reclaimed!
	blobsBefore := sharedStore.BlobCount()
	if blobsBefore < 3 {
		t.Fatalf("expected >= 3 blobs before delete, got %d", blobsBefore)
	}
	_ = doSigned(http.MethodDelete, "/models/v1/weights.bin", nil, nil).Body.Close()
	_ = doSigned(http.MethodDelete, "/models/ckpt/shard-0.safetensors", nil, nil).Body.Close()

	gcResp, err := http.Post(gcSrv.URL+"/v1/run-once", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var gcSum gc.RunSummary
	_ = json.NewDecoder(gcResp.Body).Decode(&gcSum)
	_ = gcResp.Body.Close()
	if gcSum.Deleted < 3 || gcSum.Errors != 0 {
		t.Fatalf("fos-gc failed to reclaim blobs: %+v", gcSum)
	}

	// 7. Trigger fos-rebalancer -> verify 40% disk skew produces a rebalance action from s0 -> s1!
	rbResp, err := http.Post(rbSrv.URL+"/v1/run-once", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var plan rebalancer.Plan
	_ = json.NewDecoder(rbResp.Body).Decode(&plan)
	_ = rbResp.Body.Close()
	if len(plan.Actions) != 1 || plan.Actions[0].FromServer != "s0" || plan.Actions[0].ToServer != "s1" {
		t.Fatalf("unexpected rebalance plan: %+v", plan)
	}
}
