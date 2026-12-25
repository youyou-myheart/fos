package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/youyou-myheart/fos/internal/cluster"
	"github.com/youyou-myheart/fos/internal/data"
	"github.com/youyou-myheart/fos/internal/gateway"
	"github.com/youyou-myheart/fos/internal/gc"
	"github.com/youyou-myheart/fos/internal/iam"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/qos"
	"github.com/youyou-myheart/fos/internal/rebalancer"
	"github.com/youyou-myheart/fos/internal/sigv4"
	"github.com/youyou-myheart/fos/internal/store/memory"
)

func TestQoSPrioritySchedulingAndForegroundYield(t *testing.T) {
	reg := metrics.New("test-qos")
	sched := qos.New(qos.Config{
		MaxConcurrent:         2,
		MaxBackground:         1,
		ForegroundYieldAt:     1,
		BackgroundBytesPerSec: 128 * 1024, // 128 KiB/s background cap
	}, reg)

	ctx := context.Background()

	// 1. Occupy 1 foreground P0 slot -> background P3 must yield until P0 releases!
	relFG, err := sched.Acquire(ctx, qos.PriorityCritical, 4096)
	if err != nil {
		t.Fatalf("acquire P0: %v", err)
	}

	bgAcquired := make(chan struct{})
	go func() {
		relBG, berr := sched.Acquire(ctx, qos.PriorityBackground, 4096)
		if berr == nil {
			close(bgAcquired)
			relBG()
		}
	}()

	select {
	case <-bgAcquired:
		t.Fatal("P3 background acquired while P0 foreground >= ForegroundYieldAt!")
	case <-time.After(40 * time.Millisecond):
		// Expected: P3 yielded cleanly.
	}

	// Release P0 -> P3 immediately proceeds.
	relFG()
	select {
	case <-bgAcquired:
	case <-time.After(time.Second):
		t.Fatal("P3 background did not unblock after P0 released")
	}

	snap := sched.Snapshot()
	if snap.Acquired[qos.PriorityCritical] != 1 || snap.Acquired[qos.PriorityBackground] != 1 {
		t.Fatalf("unexpected acquired counts: %+v", snap.Acquired)
	}
	if snap.Throttled[qos.PriorityBackground] < 1 {
		t.Fatalf("expected P3 background throttle count >= 1, got %d", snap.Throttled[qos.PriorityBackground])
	}
}

func TestP0P1MultiClusterPoolSchedulingRebalanceTieringAndS3Features(t *testing.T) {
	metaMem := memory.New()
	poolHotMem := memory.New()
	poolCoolMem := memory.New()
	poolECMem := memory.New()

	iamSvc := iam.New(metaMem, false)
	metaSvc := meta.New(metaMem)
	dataSvc := data.New(poolCoolMem)
	dataSvc.RegisterPool("c1-std-hot", poolHotMem)
	dataSvc.RegisterPool("c2-std-cool", poolCoolMem)
	dataSvc.RegisterPool("c2-ec42", poolECMem)

	ak, sk := "AKIA_P0P1", "SECRET_P0P1_KEY"
	if err := iamSvc.PutCredential(context.Background(), iam.Credential{
		AccessKey: ak, SecretKey: sk, Tenant: "hpc", Roles: []string{"admin"},
	}); err != nil {
		t.Fatalf("seed iam: %v", err)
	}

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

	rbSvc := rebalancer.New("", "", 15.0)
	rbSvc.ConfigureEndpoints(metaSrv.URL, dataSrv.URL)
	rbSrv := httptest.NewServer(rbSvc.Handler())
	defer rbSrv.Close()

	// Register 2 FStore clusters & 3 Pools with different capacity/traffic loads.
	_ = metaSvc.PutCluster(context.Background(), cluster.ClusterConfig{ID: "cluster-1", Region: "cn-beijing", Healthy: true})
	_ = metaSvc.PutCluster(context.Background(), cluster.ClusterConfig{ID: "cluster-2", Region: "cn-beijing", Healthy: true})
	_ = metaSvc.PutPool(context.Background(), cluster.PoolConfig{
		ID: "c1-std-hot", ClusterID: "cluster-1", StorageClass: cluster.StorageClassStandard,
		Weight: 100, Healthy: true,
		Metrics: cluster.PoolMetrics{TotalBytes: 1000 << 30, AvailableBytes: 150 << 30, UsedPercent: 85.0, WriteQPS: 500, BandwidthBPS: 400 << 20},
	})
	_ = metaSvc.PutPool(context.Background(), cluster.PoolConfig{
		ID: "c2-std-cool", ClusterID: "cluster-2", StorageClass: cluster.StorageClassStandard,
		Weight: 100, Healthy: true,
		Metrics: cluster.PoolMetrics{TotalBytes: 1000 << 30, AvailableBytes: 800 << 30, UsedPercent: 20.0, WriteQPS: 10, BandwidthBPS: 5 << 20},
	})
	_ = metaSvc.PutPool(context.Background(), cluster.PoolConfig{
		ID: "c2-ec42", ClusterID: "cluster-2", StorageClass: cluster.StorageClassGlacierEC, ECScheme: "4+2",
		Weight: 100, Healthy: true,
		Metrics: cluster.PoolMetrics{TotalBytes: 2000 << 30, AvailableBytes: 1800 << 30, UsedPercent: 10.0},
	})

	client := gwSrv.Client()
	doS3 := func(method, path string, body []byte, hdrs map[string]string) (*http.Response, []byte) {
		req, err := http.NewRequest(method, gwSrv.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		sigv4.SignRequest(req, ak, sk, "us-east-1", "s3", time.Now().UTC().Format("20060102T150405Z"), req.Header.Get("X-Amz-Content-Sha256"))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 1. CreateBucket + Webhook Notification
	var webhookHits atomic.Int32
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	resp, _ := doS3(http.MethodPut, "/ai-lake", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CreateBucket: %d", resp.StatusCode)
	}
	_ = metaSvc.PutNotification(context.Background(), meta.NotificationConfig{Bucket: "ai-lake", WebhookURL: webhookSrv.URL})

	// 2. Capacity/Traffic-Aware Pool Scheduling:
	//    STANDARD write must land on cool pool c2-std-cool (not hot c1-std-hot).
	//    GLACIER_EC write must land on c2-ec42.
	stdPayload := bytes.Repeat([]byte("S"), 80*1024)
	resp, _ = doS3(http.MethodPut, "/ai-lake/hot/model.bin", stdPayload, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PutObject STANDARD: %d", resp.StatusCode)
	}
	stdObj, ok, _ := metaSvc.GetObject(context.Background(), "ai-lake", "hot/model.bin")
	if !ok || len(stdObj.Extents) != 1 || stdObj.Extents[0].PoolID != "c2-std-cool" {
		t.Fatalf("expected STANDARD write on c2-std-cool, got %+v", stdObj)
	}

	ecPayload := bytes.Repeat([]byte("E"), 80*1024)
	resp, _ = doS3(http.MethodPut, "/ai-lake/archive/ckpt.bin", ecPayload, map[string]string{"X-Amz-Storage-Class": "GLACIER_EC"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PutObject GLACIER_EC: %d", resp.StatusCode)
	}
	ecObj, ok, _ := metaSvc.GetObject(context.Background(), "ai-lake", "archive/ckpt.bin")
	if !ok || len(ecObj.Extents) != 1 || ecObj.Extents[0].PoolID != "c2-ec42" {
		t.Fatalf("expected GLACIER_EC write on c2-ec42, got %+v", ecObj)
	}

	// 3. Presigned URL GET (zero Authorization header) + AWS Streaming SigV4 PUT
	host := strings.TrimPrefix(gwSrv.URL, "http://")
	presignedGET := sigv4.PresignURL("http", host, http.MethodGet, "/ai-lake/hot/model.bin", ak, sk, "us-east-1", "s3", 300, time.Now())
	presp, err := client.Get(presignedGET)
	if err != nil {
		t.Fatalf("presigned GET: %v", err)
	}
	pgot, _ := io.ReadAll(presp.Body)
	_ = presp.Body.Close()
	if presp.StatusCode != http.StatusOK || !bytes.Equal(pgot, stdPayload) {
		t.Fatalf("presigned GET mismatch: status=%d len=%d", presp.StatusCode, len(pgot))
	}

	// AWS Chunked Streaming Upload (STREAMING-AWS4-HMAC-SHA256-PAYLOAD)
	streamedBody := "5;chunk-signature=deadbeef\r\nhello\r\n6;chunk-signature=deadbeef\r\n-world\r\n0;chunk-signature=deadbeef\r\n\r\n"
	resp, _ = doS3(http.MethodPut, "/ai-lake/streamed.txt", []byte(streamedBody), map[string]string{
		"X-Amz-Content-Sha256":         sigv4.StreamingPayloadHeader,
		"X-Amz-Decoded-Content-Length": "11",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("streaming SigV4 PUT: %d", resp.StatusCode)
	}
	resp, gotStream := doS3(http.MethodGet, "/ai-lake/streamed.txt", nil, nil)
	if resp.StatusCode != http.StatusOK || string(gotStream) != "hello-world" {
		t.Fatalf("streaming GET mismatch: %d %q", resp.StatusCode, string(gotStream))
	}

	// 4. Small-Object Packing (10 concurrent 4 KiB uploads coalesce into shared Pack Blobs!)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('a' + idx)}, 4096)
			r, _ := doS3(http.MethodPut, fmt.Sprintf("/ai-lake/small/img-%02d.bin", idx), payload, nil)
			if r.StatusCode != http.StatusOK {
				t.Errorf("small put %d failed: %d", idx, r.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	packedBlobs := map[string]int{}
	for i := 0; i < 10; i++ {
		key := fmt.Sprintf("small/img-%02d.bin", i)
		obj, ok, _ := metaSvc.GetObject(context.Background(), "ai-lake", key)
		if !ok || !obj.Extents[0].Packed {
			t.Fatalf("expected small object %s to be packed, got %+v", key, obj)
		}
		packedBlobs[obj.Extents[0].BlobID]++
		_, got := doS3(http.MethodGet, "/ai-lake/"+key, nil, nil)
		if len(got) != 4096 || got[0] != byte('a'+i) {
			t.Fatalf("packed read %s corrupted", key)
		}
	}
	if len(packedBlobs) >= 10 {
		t.Fatalf("expected small objects to coalesce into fewer than 10 pack blobs, got %d", len(packedBlobs))
	}

	// 5. Versioning + Batch Delete
	verXML := `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`
	resp, _ = doS3(http.MethodPut, "/ai-lake?versioning", []byte(verXML), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PutBucketVersioning: %d", resp.StatusCode)
	}
	r1, _ := doS3(http.MethodPut, "/ai-lake/doc.txt", []byte("version-1"), nil)
	v1 := r1.Header.Get("X-Amz-Version-Id")
	r2, _ := doS3(http.MethodPut, "/ai-lake/doc.txt", []byte("version-2"), nil)
	v2 := r2.Header.Get("X-Amz-Version-Id")
	if v1 == "" || v2 == "" || v1 == v2 {
		t.Fatalf("expected distinct version IDs, got v1=%q v2=%q", v1, v2)
	}
	_, gotV1 := doS3(http.MethodGet, "/ai-lake/doc.txt?versionId="+v1, nil, nil)
	_, gotV2 := doS3(http.MethodGet, "/ai-lake/doc.txt", nil, nil)
	if string(gotV1) != "version-1" || string(gotV2) != "version-2" {
		t.Fatalf("version read mismatch: v1=%q v2=%q", gotV1, gotV2)
	}
	batchDelXML := `<Delete><Object><Key>small/img-00.bin</Key></Object><Object><Key>small/img-01.bin</Key></Object></Delete>`
	resp, _ = doS3(http.MethodPost, "/ai-lake?delete", []byte(batchDelXML), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("BatchDelete: %d", resp.StatusCode)
	}

	// 6. Closed-Loop Rebalance (hot pool c1-std-hot -> cool pool c2-std-cool) + Cold-to-EC Tiering!
	//    Seed one object directly onto hot pool c1-std-hot and a Lifecycle Transition rule to GLACIER_EC.
	hotInfo, _ := poolHotMem.PutBlob(context.Background(), bytes.NewReader([]byte("rebalance-me-payload")))
	_, _ = metaSvc.PutObject(context.Background(), meta.PutObjectRequest{
		Object: meta.ObjectMeta{
			Bucket: "ai-lake", Key: "hot-pool-obj.bin", Size: hotInfo.Size, ETag: hotInfo.ETag,
			ContentType: "application/octet-stream", StorageClass: cluster.StorageClassStandard,
			Extents: []meta.BlobExtent{{BlobID: hotInfo.ID, ClusterID: "cluster-1", PoolID: "c1-std-hot", Offset: 0, Length: hotInfo.Size, ETag: hotInfo.ETag}},
		},
	})
	lcXML := `<LifecycleConfiguration><Rule><ID>tier-cold</ID><Filter><Prefix>hot/</Prefix></Filter><Status>Enabled</Status><Transition><Days>0</Days><StorageClass>GLACIER_EC</StorageClass></Transition></Rule></LifecycleConfiguration>`
	resp, _ = doS3(http.MethodPut, "/ai-lake?lifecycle", []byte(lcXML), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PutBucketLifecycle: %d", resp.StatusCode)
	}

	exReq, _ := http.NewRequest(http.MethodPost, rbSrv.URL+"/v1/execute", nil)
	exResp, err := client.Do(exReq)
	if err != nil {
		t.Fatalf("rebalancer execute: %v", err)
	}
	var exSum rebalancer.ExecuteSummary
	_ = json.NewDecoder(exResp.Body).Decode(&exSum)
	_ = exResp.Body.Close()
	if exSum.RebalancedObjects < 1 || exSum.TieredObjects < 1 || exSum.Errors != 0 {
		t.Fatalf("expected >=1 rebalanced and >=1 tiered with 0 errors, got %+v", exSum)
	}

	// Verify rebalanced object now lives on c2-std-cool and reads identically!
	movedObj, _, _ := metaSvc.GetObject(context.Background(), "ai-lake", "hot-pool-obj.bin")
	if movedObj.Extents[0].PoolID != "c2-std-cool" {
		t.Fatalf("expected hot-pool-obj.bin migrated to c2-std-cool, got %+v", movedObj)
	}
	_, gotMoved := doS3(http.MethodGet, "/ai-lake/hot-pool-obj.bin", nil, nil)
	if string(gotMoved) != "rebalance-me-payload" {
		t.Fatalf("migrated object payload mismatch: %q", string(gotMoved))
	}

	// Verify tiered object now has StorageClass == GLACIER_EC on c2-ec42!
	tieredObj, _, _ := metaSvc.GetObject(context.Background(), "ai-lake", "hot/model.bin")
	if tieredObj.StorageClass != cluster.StorageClassGlacierEC || tieredObj.Extents[0].PoolID != "c2-ec42" {
		t.Fatalf("expected hot/model.bin tiered to GLACIER_EC on c2-ec42, got %+v", tieredObj)
	}

	// 7. Run fos-gc to reclaim all old blobs left behind by rebalance & tiering!
	gcReq, _ := http.NewRequest(http.MethodPost, gcSrv.URL+"/v1/run-once", nil)
	gcResp, err := client.Do(gcReq)
	if err != nil {
		t.Fatalf("gc run-once: %v", err)
	}
	var gcSum gc.RunSummary
	_ = json.NewDecoder(gcResp.Body).Decode(&gcSum)
	_ = gcResp.Body.Close()
	if gcSum.Deleted < 2 || gcSum.Errors != 0 {
		t.Fatalf("expected >=2 GC reclaimed blobs with 0 errors, got %+v", gcSum)
	}

	// Verify webhook notification fired asynchronously.
	deadline := time.Now().Add(time.Second)
	for webhookHits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if webhookHits.Load() == 0 {
		t.Fatal("expected async bucket webhook notification to fire")
	}
}
