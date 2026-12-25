package rebalancer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/cluster"
	"github.com/youyou-myheart/fos/internal/data"
	"github.com/youyou-myheart/fos/internal/lease"
	"github.com/youyou-myheart/fos/internal/meta"
	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/internal/qos"
)

type ServerUtilization struct {
	ClusterID      string  `json:"cluster_id,omitempty"`
	ServerID       string  `json:"server_id"`
	Endpoint       string  `json:"endpoint"`
	TotalBytes     uint64  `json:"total_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

type RebalanceAction struct {
	Kind       string  `json:"kind,omitempty"` // "server_skew" | "pool_rebalance" | "pool_drain" | "cold_tiering"
	FromServer string  `json:"from_server,omitempty"`
	ToServer   string  `json:"to_server,omitempty"`
	FromPool   string  `json:"from_pool,omitempty"`
	ToPool     string  `json:"to_pool,omitempty"`
	SkewPct    float64 `json:"skew_percent"`
	Reason     string  `json:"reason"`
}

type Plan struct {
	Timestamp string              `json:"timestamp"`
	SkewPct   float64             `json:"skew_percent"`
	Threshold float64             `json:"threshold_percent"`
	Servers   []ServerUtilization `json:"servers"`
	Pools     []cluster.PoolConfig `json:"pools,omitempty"`
	Actions   []RebalanceAction   `json:"actions"`
}

type ExecuteSummary struct {
	RebalancedObjects int   `json:"rebalanced_objects"`
	TieredObjects     int   `json:"tiered_objects"`
	ElasticSplits     int   `json:"elastic_splits,omitempty"`
	ElasticMerges     int   `json:"elastic_merges,omitempty"`
	BytesMoved        int64 `json:"bytes_moved"`
	SkippedStandby    bool  `json:"skipped_standby,omitempty"`
	Errors            int   `json:"errors"`
}

// ElasticPoolSnapshot mirrors FStore FMaster GET /v1/ops/pools.
type ElasticPoolSnapshot struct {
	Name                string                    `json:"name"`
	ID                  uint64                    `json:"id"`
	Space               string                    `json:"space"`
	MinShards           uint32                    `json:"min_shards"`
	MaxShards           uint32                    `json:"max_shards"`
	RoutingEpoch        uint64                    `json:"routing_epoch"`
	SplitThresholdBytes uint64                    `json:"split_threshold_bytes"`
	MergeThresholdBytes uint64                    `json:"merge_threshold_bytes"`
	BucketShards        []cluster.BucketShardInfo `json:"bucket_shards"`
}

// Service implements the fos-rebalancer microservice:
// - Scrapes 1..N FStore FMaster Admin endpoints + fos-data pool traffic stats
// - Pushes live capacity & QPS/bandwidth telemetry into fos-meta Pool Registry
// - Computes capacity/traffic skew plans across servers, pools, and clusters
// - Integrates with FStore elastic virtual-bucket Pool Split/Merge (/v1/ops/pools)
// - Actively executes closed-loop cross-pool rebalancing & cold-to-EC tiering
//   under P2/P3 QoS throttling, coordinated via distributed leader lease.
type Service struct {
	fmasterAdminURL string
	adminToken      string
	metaURL         string
	dataURL         string
	skewThreshold   float64
	client          *http.Client
	qos             *qos.Scheduler
	metrics         *metrics.Registry
	holderID        string
	leaseTTL        time.Duration
	mu              sync.RWMutex
	lastPlan        Plan
}

func New(fmasterAdminURL, adminToken string, skewThreshold float64) *Service {
	if skewThreshold <= 0 {
		skewThreshold = 15.0
	}
	reg := metrics.New("fos-rebalancer")
	return &Service{
		fmasterAdminURL: strings.TrimRight(fmasterAdminURL, "/"),
		adminToken:      adminToken,
		skewThreshold:   skewThreshold,
		client:          auth.NewClient(10*time.Second, nil),
		qos:             qos.New(qos.Config{MaxConcurrent: 16, MaxBackground: 4}, reg),
		metrics:         reg,
	}
}

func (s *Service) ConfigureEndpoints(metaURL, dataURL string) {
	s.mu.Lock()
	s.metaURL = strings.TrimRight(metaURL, "/")
	s.dataURL = strings.TrimRight(dataURL, "/")
	s.mu.Unlock()
}

// EnableLeaderElection enables Active-Standby HA coordination via fos-meta distributed leases.
func (s *Service) EnableLeaderElection(holderID string, ttl time.Duration) {
	s.mu.Lock()
	s.holderID = holderID
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	s.leaseTTL = ttl
	s.mu.Unlock()
}

func (s *Service) tryAcquireLeadership(ctx context.Context) (bool, error) {
	s.mu.RLock()
	holder := s.holderID
	ttl := s.leaseTTL
	metaURL := s.metaURL
	s.mu.RUnlock()
	if holder == "" || metaURL == "" {
		return true, nil
	}
	lc := lease.NewMetaClient(metaURL, s.client)
	_, ok, err := lc.Acquire(ctx, "fos-rebalancer-leader", holder, ttl)
	if err != nil {
		return false, err
	}
	if !ok {
		s.metrics.Counter("fos_rebalancer_standby_skips_total").Add(1)
	}
	return ok, nil
}

// ScrapeElasticPools queries FStore FMaster's GET /v1/ops/pools endpoint.
func (s *Service) ScrapeElasticPools(ctx context.Context, adminURL, token string) ([]ElasticPoolSnapshot, error) {
	if adminURL == "" {
		adminURL = s.fmasterAdminURL
		token = s.adminToken
	}
	if adminURL == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(adminURL, "/")+"/v1/ops/pools", nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fmaster /v1/ops/pools returned %d", resp.StatusCode)
	}
	var payload struct {
		Pools []ElasticPoolSnapshot `json:"pools"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Pools, nil
}

// TriggerPoolSplit invokes FStore FMaster POST /v1/ops/pool/split.
func (s *Service) TriggerPoolSplit(ctx context.Context, adminURL, token, pool string, shardID uint32) (map[string]any, error) {
	if adminURL == "" {
		adminURL = s.fmasterAdminURL
		token = s.adminToken
	}
	body, _ := json.Marshal(map[string]any{"pool": pool, "shard_id": shardID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(adminURL, "/")+"/v1/ops/pool/split", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fmaster pool split failed: %d", resp.StatusCode)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	s.metrics.Counter("fos_rebalancer_elastic_splits_total").Add(1)
	return out, nil
}

// TriggerPoolMerge invokes FStore FMaster POST /v1/ops/pool/merge.
func (s *Service) TriggerPoolMerge(ctx context.Context, adminURL, token, pool string, leftShard, rightShard uint32) (map[string]any, error) {
	if adminURL == "" {
		adminURL = s.fmasterAdminURL
		token = s.adminToken
	}
	body, _ := json.Marshal(map[string]any{"pool": pool, "left_shard_id": leftShard, "right_shard_id": rightShard})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(adminURL, "/")+"/v1/ops/pool/merge", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fmaster pool merge failed: %d", resp.StatusCode)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	s.metrics.Counter("fos_rebalancer_elastic_merges_total").Add(1)
	return out, nil
}

func (s *Service) QoS() *qos.Scheduler { return s.qos }

func (s *Service) scrapeFMaster(ctx context.Context, clusterID, adminURL, token string) ([]ServerUtilization, error) {
	if adminURL == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(adminURL, "/")+"/v1/cluster", nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fmaster admin /v1/cluster returned %d", resp.StatusCode)
	}
	var c struct {
		Servers []struct {
			ID       string `json:"id"`
			Endpoint string `json:"endpoint"`
			Online   bool   `json:"online"`
			Total    uint64 `json:"total_bytes"`
			Avail    uint64 `json:"available_bytes"`
			Disks    []struct {
				Healthy bool   `json:"healthy"`
				Total   uint64 `json:"total_bytes"`
				Avail   uint64 `json:"available_bytes"`
			} `json:"disks"`
		} `json:"servers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&c); err != nil {
		return nil, err
	}
	var out []ServerUtilization
	for _, srv := range c.Servers {
		total := srv.Total
		avail := srv.Avail
		if total == 0 && len(srv.Disks) > 0 {
			for _, d := range srv.Disks {
				total += d.Total
				avail += d.Avail
			}
		}
		if !srv.Online || total == 0 {
			continue
		}
		usedPct := 100.0 * float64(total-avail) / float64(total)
		out = append(out, ServerUtilization{
			ClusterID:      clusterID,
			ServerID:       srv.ID,
			Endpoint:       srv.Endpoint,
			TotalBytes:     total,
			AvailableBytes: avail,
			UsedPercent:    usedPct,
		})
	}
	return out, nil
}

func (s *Service) EvaluateOnce(ctx context.Context) (Plan, error) {
	s.mu.RLock()
	metaURL := s.metaURL
	dataURL := s.dataURL
	s.mu.RUnlock()

	plan := Plan{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Threshold: s.skewThreshold,
	}

	// 1. Scrape primary configured FMaster (backward-compatible single-cluster mode).
	if s.fmasterAdminURL != "" {
		srvs, err := s.scrapeFMaster(ctx, cluster.DefaultClusterID, s.fmasterAdminURL, s.adminToken)
		if err != nil {
			return plan, err
		}
		plan.Servers = append(plan.Servers, srvs...)
	}

	// 2. Scrape multi-cluster & multi-pool catalog from fos-meta + live traffic from fos-data.
	var dataStats map[string]cluster.PoolMetrics
	if dataURL != "" {
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, dataURL+"/v1/pools/stats", nil); err == nil {
			if resp, err := s.client.Do(req); err == nil {
				var st struct {
					Stats map[string]cluster.PoolMetrics `json:"stats"`
				}
				if resp.StatusCode == http.StatusOK {
					_ = json.NewDecoder(resp.Body).Decode(&st)
					dataStats = st.Stats
				}
				_ = resp.Body.Close()
			}
		}
	}

	if metaURL != "" {
		// Scrape registered FStore clusters.
		clusterTotals := make(map[string]struct{ total, avail uint64; online int })
		if creq, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL+"/v1/clusters", nil); err == nil {
			if cresp, err := s.client.Do(creq); err == nil {
				var cl struct {
					Clusters []cluster.ClusterConfig `json:"clusters"`
				}
				if cresp.StatusCode == http.StatusOK {
					_ = json.NewDecoder(cresp.Body).Decode(&cl)
				}
				_ = cresp.Body.Close()
				for _, c := range cl.Clusters {
					if c.Disabled || c.FMasterAdminURL == "" {
						continue
					}
					if srvs, serr := s.scrapeFMaster(ctx, c.ID, c.FMasterAdminURL, c.AdminToken); serr == nil {
						plan.Servers = append(plan.Servers, srvs...)
						agg := clusterTotals[c.ID]
						for _, srv := range srvs {
							agg.total += srv.TotalBytes
							agg.avail += srv.AvailableBytes
							agg.online++
						}
						clusterTotals[c.ID] = agg
					}
				}
			}
		}

		// Fetch pools, merge scraped capacity + live data traffic, and push telemetry back to fos-meta.
		if preq, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL+"/v1/pools", nil); err == nil {
			if presp, err := s.client.Do(preq); err == nil {
				var pl struct {
					Pools []cluster.PoolConfig `json:"pools"`
				}
				if presp.StatusCode == http.StatusOK {
					_ = json.NewDecoder(presp.Body).Decode(&pl)
				}
				_ = presp.Body.Close()

				for i := range pl.Pools {
					p := &pl.Pools[i]
					updated := false
					if agg, ok := clusterTotals[p.ClusterID]; ok && agg.total > 0 {
						p.Metrics.TotalBytes = agg.total
						p.Metrics.AvailableBytes = agg.avail
						p.Metrics.UsedPercent = 100.0 * float64(agg.total-agg.avail) / float64(agg.total)
						p.Metrics.OnlineServers = agg.online
						p.Metrics.LastScrapedUnix = time.Now().Unix()
						updated = true
					}
					if ds, ok := dataStats[p.ID]; ok {
						p.Metrics.ReadQPS = ds.ReadQPS
						p.Metrics.WriteQPS = ds.WriteQPS
						p.Metrics.BandwidthBPS = ds.BandwidthBPS
						p.Metrics.Inflight = ds.Inflight
						p.Metrics.ErrorRate = ds.ErrorRate
						p.Metrics.LastScrapedUnix = ds.LastScrapedUnix
						updated = true
					}
					if updated {
						raw, _ := json.Marshal(p.Metrics)
						ureq, _ := http.NewRequestWithContext(ctx, http.MethodPost, metaURL+"/v1/pools/"+url.PathEscape(p.ID)+"/metrics", bytes.NewReader(raw))
						ureq.Header.Set("Content-Type", "application/json")
						if uresp, uerr := s.client.Do(ureq); uerr == nil {
							_ = uresp.Body.Close()
						}
					}
				}
				plan.Pools = pl.Pools

				// Plan cross-pool rebalance & drain actions per storage class.
				byClass := make(map[string][]cluster.PoolConfig)
				for _, p := range pl.Pools {
					if p.Disabled || !p.Healthy {
						continue
					}
					sc := cluster.NormalizeStorageClass(p.StorageClass)
					byClass[sc] = append(byClass[sc], p)
				}
				for _, list := range byClass {
					if len(list) < 2 {
						continue
					}
					var maxP, minP *cluster.PoolConfig
					for i := range list {
						p := &list[i]
						if p.Draining {
							// Find best non-draining target in same class.
							if dst, err := cluster.SelectPool(list, p.StorageClass, 0, map[string]bool{p.ID: true}); err == nil {
								plan.Actions = append(plan.Actions, RebalanceAction{
									Kind:     "pool_drain",
									FromPool: p.ID,
									ToPool:   dst.ID,
									SkewPct:  p.Metrics.UsedPercent - dst.Metrics.UsedPercent,
									Reason:   "source pool is draining",
								})
							}
							continue
						}
						if maxP == nil || p.Metrics.UsedPercent > maxP.Metrics.UsedPercent {
							maxP = p
						}
						if minP == nil || p.Metrics.UsedPercent < minP.Metrics.UsedPercent {
							minP = p
						}
					}
					if maxP != nil && minP != nil && maxP.ID != minP.ID {
						skew := maxP.Metrics.UsedPercent - minP.Metrics.UsedPercent
						if skew >= s.skewThreshold {
							plan.Actions = append(plan.Actions, RebalanceAction{
								Kind:     "pool_rebalance",
								FromPool: maxP.ID,
								ToPool:   minP.ID,
								SkewPct:  skew,
								Reason:   "cross-pool capacity skew exceeds threshold",
							})
							s.metrics.Counter("fos_rebalancer_actions_planned_total").Add(1)
						}
					}
				}
			}
		}
	}

	// 3. Server-level skew evaluation.
	var maxSrv, minSrv *ServerUtilization
	for i := range plan.Servers {
		cur := &plan.Servers[i]
		if maxSrv == nil || cur.UsedPercent > maxSrv.UsedPercent {
			maxSrv = cur
		}
		if minSrv == nil || cur.UsedPercent < minSrv.UsedPercent {
			minSrv = cur
		}
	}
	if maxSrv != nil && minSrv != nil {
		plan.SkewPct = maxSrv.UsedPercent - minSrv.UsedPercent
		s.metrics.Gauge("fos_rebalancer_skew_percent_x100").Store(int64(plan.SkewPct * 100))
		if plan.SkewPct >= s.skewThreshold {
			plan.Actions = append(plan.Actions, RebalanceAction{
				Kind:       "server_skew",
				FromServer: maxSrv.ServerID,
				ToServer:   minSrv.ServerID,
				SkewPct:    plan.SkewPct,
				Reason:     "disk capacity skew exceeds threshold",
			})
			s.metrics.Counter("fos_rebalancer_actions_planned_total").Add(1)
		}
	}

	s.metrics.Counter("fos_rebalancer_evaluations_total").Add(1)
	s.mu.Lock()
	s.lastPlan = plan
	s.mu.Unlock()
	return plan, nil
}

// ExecuteOnce performs closed-loop execution of planned pool_rebalance/pool_drain
// actions and lifecycle cold-to-EC tiering under P2/P3 QoS budgets.
func (s *Service) ExecuteOnce(ctx context.Context, maxObjects int) (ExecuteSummary, error) {
	if maxObjects <= 0 {
		maxObjects = 16
	}
	s.mu.RLock()
	metaURL := s.metaURL
	dataURL := s.dataURL
	s.mu.RUnlock()
	if metaURL == "" || dataURL == "" {
		return ExecuteSummary{}, nil
	}

	plan, err := s.EvaluateOnce(ctx)
	if err != nil {
		return ExecuteSummary{}, err
	}

	var summary ExecuteSummary
	// 1. Execute pool_drain and pool_rebalance actions under P2 Repair QoS.
	for _, act := range plan.Actions {
		if (act.Kind != "pool_rebalance" && act.Kind != "pool_drain") || act.FromPool == "" || act.ToPool == "" {
			continue
		}
		objs, oerr := s.listObjectsByPool(ctx, metaURL, act.FromPool, "", maxObjects)
		if oerr != nil {
			summary.Errors++
			continue
		}
		for _, obj := range objs {
			moved, merr := s.migrateObject(ctx, metaURL, dataURL, obj, act.ToPool, obj.StorageClass, qos.PriorityRepair)
			if merr != nil {
				summary.Errors++
				continue
			}
			summary.RebalancedObjects++
			summary.BytesMoved += moved
			s.metrics.Counter("fos_rebalancer_objects_migrated_total").Add(1)
		}
	}

	// 2. Execute lifecycle cold-to-EC tiering under P3 Background QoS.
	if lreq, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL+"/v1/lifecycles", nil); err == nil {
		if lresp, err := s.client.Do(lreq); err == nil {
			var lc struct {
				Lifecycles []meta.LifecycleConfig `json:"lifecycles"`
			}
			if lresp.StatusCode == http.StatusOK {
				_ = json.NewDecoder(lresp.Body).Decode(&lc)
			}
			_ = lresp.Body.Close()

			now := time.Now().UTC()
			for _, cfg := range lc.Lifecycles {
				for _, rule := range cfg.Rules {
					if !rule.Enabled || rule.TransitionStorageClass == "" {
						continue
					}
					targetClass := cluster.NormalizeStorageClass(rule.TransitionStorageClass)
					dstPool, perr := cluster.SelectPool(plan.Pools, targetClass, 0, nil)
					if perr != nil {
						continue
					}
					objs, oerr := s.listObjectsByPool(ctx, metaURL, "", cluster.StorageClassStandard, maxObjects)
					if oerr != nil {
						continue
					}
					cutoff := now.Add(-time.Duration(rule.TransitionDays) * 24 * time.Hour)
					for _, obj := range objs {
						if obj.Bucket != cfg.Bucket || !strings.HasPrefix(obj.Key, rule.Prefix) {
							continue
						}
						if rule.TransitionDays > 0 {
							lm, terr := time.Parse(time.RFC3339, obj.LastModified)
							if terr != nil || lm.After(cutoff) {
								continue
							}
						}
						moved, merr := s.migrateObject(ctx, metaURL, dataURL, obj, dstPool.ID, targetClass, qos.PriorityBackground)
						if merr != nil {
							summary.Errors++
							continue
						}
						summary.TieredObjects++
						summary.BytesMoved += moved
						s.metrics.Counter("fos_rebalancer_objects_tiered_total").Add(1)
					}
				}
			}
		}
	}
	return summary, nil
}

func (s *Service) listObjectsByPool(ctx context.Context, metaURL, poolID, storageClass string, limit int) ([]meta.ObjectMeta, error) {
	u := fmt.Sprintf("%s/v1/objects-by-pool?pool=%s&storage_class=%s&limit=%d",
		metaURL, url.QueryEscape(poolID), url.QueryEscape(storageClass), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list objects by pool failed: %d", resp.StatusCode)
	}
	var payload struct {
		Objects []meta.ObjectMeta `json:"objects"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Objects, nil
}

func (s *Service) migrateObject(ctx context.Context, metaURL, dataURL string, obj meta.ObjectMeta, dstPool, dstClass string, prio qos.Priority) (int64, error) {
	release, err := s.qos.Acquire(ctx, prio, obj.Size)
	if err != nil {
		return 0, err
	}
	defer release()

	prioHdr := "p2"
	if prio == qos.PriorityBackground {
		prioHdr = "p3"
	}
	newExtents := make([]meta.BlobExtent, 0, len(obj.Extents))
	var moved int64
	for _, ext := range obj.Extents {
		raw, _ := json.Marshal(data.CopyBlobRequest{
			SourcePool:   ext.PoolID,
			SourceBlobID: ext.BlobID,
			SourceOffset: ext.Offset,
			Length:       ext.Length,
			TargetPool:   dstPool,
		})
		creq, _ := http.NewRequestWithContext(ctx, http.MethodPost, dataURL+"/v1/blobs/copy", bytes.NewReader(raw))
		creq.Header.Set("Content-Type", "application/json")
		creq.Header.Set("X-Fos-Priority", prioHdr)
		cresp, cerr := s.client.Do(creq)
		if cerr != nil {
			return moved, cerr
		}
		if cresp.StatusCode >= 300 {
			_ = cresp.Body.Close()
			return moved, fmt.Errorf("fos-data copy failed: %d", cresp.StatusCode)
		}
		var copied data.PutBlobResult
		_ = json.NewDecoder(cresp.Body).Decode(&copied)
		_ = cresp.Body.Close()

		newExtents = append(newExtents, meta.BlobExtent{
			BlobID: copied.ID,
			PoolID: copied.PoolID,
			Offset: 0,
			Length: copied.Size,
			ETag:   copied.ETag,
		})
		moved += copied.Size
	}

	rwBody, _ := json.Marshal(meta.RewriteExtentsRequest{
		Bucket:       obj.Bucket,
		Key:          obj.Key,
		ExpectedETag: obj.ETag,
		NewExtents:   newExtents,
		StorageClass: dstClass,
	})
	rreq, _ := http.NewRequestWithContext(ctx, http.MethodPost, metaURL+"/v1/objects/rewrite-extents", bytes.NewReader(rwBody))
	rreq.Header.Set("Content-Type", "application/json")
	rresp, rerr := s.client.Do(rreq)
	if rerr != nil {
		return moved, rerr
	}
	_ = rresp.Body.Close()
	if rresp.StatusCode != http.StatusOK {
		return moved, fmt.Errorf("rewrite extents failed: %d", rresp.StatusCode)
	}
	return moved, nil
}

// StartLoop runs periodic multi-cluster telemetry scraping and (when autoExecute
// is true) closed-loop rebalancing & cold-to-EC tiering.
func (s *Service) StartLoop(ctx context.Context, interval time.Duration, autoExecute bool) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if autoExecute {
					_, _ = s.ExecuteOnce(ctx, 16)
				} else {
					_, _ = s.EvaluateOnce(ctx)
				}
			}
		}
	}()
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-rebalancer"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())
	s.qos.RegisterHTTP(mux)

	mux.HandleFunc("GET /v1/plan", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		p := s.lastPlan
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	})
	mux.HandleFunc("POST /v1/run-once", func(w http.ResponseWriter, r *http.Request) {
		p, err := s.EvaluateOnce(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	})
	mux.HandleFunc("POST /v1/execute", func(w http.ResponseWriter, r *http.Request) {
		if ok, err := s.tryAcquireLeadership(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		} else if !ok {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ExecuteSummary{SkippedStandby: true})
			return
		}
		res, err := s.ExecuteOnce(r.Context(), 32)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("GET /v1/elastic/pools", func(w http.ResponseWriter, r *http.Request) {
		pools, err := s.ScrapeElasticPools(r.Context(), r.URL.Query().Get("fmaster"), s.adminToken)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"pools": pools})
	})
	mux.HandleFunc("POST /v1/elastic/split", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			FMaster string `json:"fmaster"`
			Pool    string `json:"pool"`
			ShardID uint32 `json:"shard_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Pool == "" || req.ShardID == 0 {
			http.Error(w, "pool and shard_id required", http.StatusBadRequest)
			return
		}
		out, err := s.TriggerPoolSplit(r.Context(), req.FMaster, s.adminToken, req.Pool, req.ShardID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/elastic/merge", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			FMaster      string `json:"fmaster"`
			Pool         string `json:"pool"`
			LeftShardID  uint32 `json:"left_shard_id"`
			RightShardID uint32 `json:"right_shard_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Pool == "" || req.LeftShardID == 0 || req.RightShardID == 0 {
			http.Error(w, "pool, left_shard_id and right_shard_id required", http.StatusBadRequest)
			return
		}
		out, err := s.TriggerPoolMerge(r.Context(), req.FMaster, s.adminToken, req.Pool, req.LeftShardID, req.RightShardID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	return auth.Wrap("", mux)
}
