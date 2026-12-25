package cluster

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/youyou-myheart/fos/pkg/storage"
)

const (
	StorageClassStandard   = "STANDARD"
	StorageClassStandardIA = "STANDARD_IA"
	StorageClassGlacierEC  = "GLACIER_EC"

	DefaultClusterID = "default"
	DefaultPoolID    = "default"
)

var (
	ErrNoEligiblePool = errors.New("no eligible FStore pool available")
	ErrPoolNotFound   = errors.New("FStore pool not found")
)

// ClusterConfig describes a managed FStore cluster.
type ClusterConfig struct {
	ID              string   `json:"id"`
	Region          string   `json:"region,omitempty"`
	Zone            string   `json:"zone,omitempty"`
	FMasterAdminURL string   `json:"fmaster_admin_url,omitempty"`
	AdminToken      string   `json:"admin_token,omitempty"`
	FMetaEndpoints  []string `json:"fmeta_endpoints,omitempty"`
	Disabled        bool     `json:"disabled,omitempty"`
	Healthy         bool     `json:"healthy"`
	UpdatedAt       int64    `json:"updated_at"`
}

// PoolMetrics captures live capacity and traffic load for a Pool.
type PoolMetrics struct {
	TotalBytes      uint64  `json:"total_bytes"`
	AvailableBytes  uint64  `json:"available_bytes"`
	UsedPercent     float64 `json:"used_percent"`
	ReadQPS         float64 `json:"read_qps"`
	WriteQPS        float64 `json:"write_qps"`
	BandwidthBPS    uint64  `json:"bandwidth_bps"`
	Inflight        int64   `json:"inflight"`
	ErrorRate       float64 `json:"error_rate"`
	OnlineServers   int     `json:"online_servers"`
	LastScrapedUnix int64   `json:"last_scraped_unix"`
}

// BucketShardInfo mirrors an FStore elastic Pool's virtual-bucket shard interval.
type BucketShardInfo struct {
	ShardID        uint32 `json:"shard_id"`
	BucketBegin    uint32 `json:"bucket_begin"`
	BucketEnd      uint32 `json:"bucket_end"`
	KVLogicalBytes uint64 `json:"kv_logical_bytes,omitempty"`
	KVKeys         uint64 `json:"kv_keys,omitempty"`
}

// PoolConfig describes a logical FStore Pool belonging to a specific Cluster.
type PoolConfig struct {
	ID                  string            `json:"id"` // Unique pool ID (e.g. "c1-std", "c2-ec42")
	ClusterID           string            `json:"cluster_id"`
	FStorePool          string            `json:"fstore_pool,omitempty"` // Underlying FStore pool/space name
	StorageClass        string            `json:"storage_class"`         // STANDARD | STANDARD_IA | GLACIER_EC
	ECScheme            string            `json:"ec_scheme,omitempty"`   // "", "4+2", "6+3"
	Weight              int               `json:"weight"`                // Relative placement weight (default 100)
	MaxUsedPercent      float64           `json:"max_used_percent"`      // Write admission cap (default 90.0)
	MinShards           uint32            `json:"min_shards,omitempty"`
	MaxShards           uint32            `json:"max_shards,omitempty"`
	SplitThresholdBytes uint64            `json:"split_threshold_bytes,omitempty"`
	MergeThresholdBytes uint64            `json:"merge_threshold_bytes,omitempty"`
	RoutingEpoch        uint64            `json:"routing_epoch,omitempty"`
	BucketShards        []BucketShardInfo `json:"bucket_shards,omitempty"`
	Draining            bool              `json:"draining,omitempty"`
	ReadOnly            bool              `json:"read_only,omitempty"`
	Disabled            bool              `json:"disabled,omitempty"`
	Healthy             bool              `json:"healthy"`
	Metrics             PoolMetrics       `json:"metrics"`
	UpdatedAt           int64             `json:"updated_at"`
}

// NormalizeStorageClass normalizes empty/lowercase S3 storage classes.
func NormalizeStorageClass(sc string) string {
	switch strings.ToUpper(strings.TrimSpace(sc)) {
	case "", StorageClassStandard:
		return StorageClassStandard
	case StorageClassStandardIA:
		return StorageClassStandardIA
	case StorageClassGlacierEC, "GLACIER", "EC":
		return StorageClassGlacierEC
	default:
		return strings.ToUpper(strings.TrimSpace(sc))
	}
}

// PoolScore represents the scheduling score of a candidate pool.
type PoolScore struct {
	Pool  PoolConfig `json:"pool"`
	Score float64    `json:"score"`
}

// SelectPool picks the best writable Pool across all registered FStore clusters
// based on storage class, free capacity, traffic/bandwidth load, inflight depth,
// and configured weight.
func SelectPool(pools []PoolConfig, storageClass string, sizeBytes int64, exclude map[string]bool) (PoolConfig, error) {
	wantClass := NormalizeStorageClass(storageClass)
	candidates := scorePools(pools, wantClass, sizeBytes, exclude)
	if len(candidates) == 0 && wantClass != StorageClassStandard {
		// Graceful fallback to STANDARD if no specialized EC/IA pool is registered.
		candidates = scorePools(pools, StorageClassStandard, sizeBytes, exclude)
	}
	if len(candidates) == 0 {
		// Final fallback: any healthy writable pool.
		candidates = scorePools(pools, "", sizeBytes, exclude)
	}
	if len(candidates) == 0 {
		return PoolConfig{}, ErrNoEligiblePool
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Pool.ID < candidates[j].Pool.ID
	})
	return candidates[0].Pool, nil
}

func scorePools(pools []PoolConfig, wantClass string, sizeBytes int64, exclude map[string]bool) []PoolScore {
	var out []PoolScore
	for _, p := range pools {
		if p.Disabled || p.Draining || p.ReadOnly || !p.Healthy {
			continue
		}
		if exclude != nil && exclude[p.ID] {
			continue
		}
		if wantClass != "" && NormalizeStorageClass(p.StorageClass) != wantClass {
			continue
		}
		maxUsed := p.MaxUsedPercent
		if maxUsed <= 0 {
			maxUsed = 90.0
		}
		if p.Metrics.TotalBytes > 0 {
			if p.Metrics.UsedPercent >= maxUsed {
				continue
			}
			if sizeBytes > 0 && p.Metrics.AvailableBytes < uint64(sizeBytes) {
				continue
			}
		}
		weight := p.Weight
		if weight <= 0 {
			weight = 100
		}
		// Capacity factor in [0.05, 1.0]: strongly favors pools with more free space.
		freeRatio := 1.0
		if p.Metrics.TotalBytes > 0 {
			freeRatio = (100.0 - p.Metrics.UsedPercent) / 100.0
			if freeRatio < 0.05 {
				freeRatio = 0.05
			}
		}
		// Traffic & load penalty: spreads writes away from hot QPS/bandwidth/inflight pools.
		bwMBps := float64(p.Metrics.BandwidthBPS) / (1024 * 1024)
		loadPenalty := 1.0 + (p.Metrics.WriteQPS+p.Metrics.ReadQPS*0.5)/200.0 + bwMBps/250.0 + float64(p.Metrics.Inflight)/16.0
		errorPenalty := 1.0 + p.Metrics.ErrorRate*20.0
		score := (float64(weight) * freeRatio) / (loadPenalty * errorPenalty)
		out = append(out, PoolScore{Pool: p, Score: score})
	}
	return out
}

// PoolRouter maps logical pool IDs (across multiple FStore clusters) to their
// backing storage.BlobStore instances inside fos-data.
type PoolRouter struct {
	mu          sync.RWMutex
	defaultPool string
	backends    map[string]storage.BlobStore
	stats       map[string]*poolRuntimeStats
}

type poolRuntimeStats struct {
	mu           sync.Mutex
	reads        int64
	writes       int64
	bytesRead    int64
	bytesWritten int64
	inflight     int64
	errors       int64
	lastReset    time.Time
}

func NewPoolRouter(defaultPoolID string, defaultStore storage.BlobStore) *PoolRouter {
	if defaultPoolID == "" {
		defaultPoolID = DefaultPoolID
	}
	r := &PoolRouter{
		defaultPool: defaultPoolID,
		backends:    make(map[string]storage.BlobStore),
		stats:       make(map[string]*poolRuntimeStats),
	}
	if defaultStore != nil {
		r.Register(defaultPoolID, defaultStore)
	}
	return r
}

func (r *PoolRouter) Register(poolID string, bs storage.BlobStore) {
	if poolID == "" {
		poolID = DefaultPoolID
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backends[poolID] = bs
	if _, ok := r.stats[poolID]; !ok {
		r.stats[poolID] = &poolRuntimeStats{lastReset: time.Now()}
	}
}

func (r *PoolRouter) Unregister(poolID string) storage.BlobStore {
	r.mu.Lock()
	defer r.mu.Unlock()
	if poolID == "" || poolID == r.defaultPool {
		return nil
	}
	prev := r.backends[poolID]
	delete(r.backends, poolID)
	delete(r.stats, poolID)
	return prev
}

func (r *PoolRouter) Resolve(poolID string) (string, storage.BlobStore, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if poolID == "" {
		poolID = r.defaultPool
	}
	if bs, ok := r.backends[poolID]; ok {
		return poolID, bs, nil
	}
	if bs, ok := r.backends[r.defaultPool]; ok {
		return r.defaultPool, bs, nil
	}
	return "", nil, fmt.Errorf("%w: %s", ErrPoolNotFound, poolID)
}

func (r *PoolRouter) PoolIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.backends))
	for id := range r.backends {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (r *PoolRouter) TrackStart(poolID string) {
	r.mu.RLock()
	st := r.stats[poolID]
	r.mu.RUnlock()
	if st != nil {
		st.mu.Lock()
		st.inflight++
		st.mu.Unlock()
	}
}

func (r *PoolRouter) TrackEnd(poolID string, isWrite bool, nBytes int64, failed bool) {
	r.mu.RLock()
	st := r.stats[poolID]
	r.mu.RUnlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.inflight > 0 {
		st.inflight--
	}
	if isWrite {
		st.writes++
		st.bytesWritten += nBytes
	} else {
		st.reads++
		st.bytesRead += nBytes
	}
	if failed {
		st.errors++
	}
	st.mu.Unlock()
}

// SnapshotStats returns per-pool runtime traffic telemetry.
func (r *PoolRouter) SnapshotStats() map[string]PoolMetrics {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]PoolMetrics, len(r.stats))
	now := time.Now()
	for id, st := range r.stats {
		st.mu.Lock()
		elapsed := now.Sub(st.lastReset).Seconds()
		if elapsed < 1 {
			elapsed = 1
		}
		totalOps := float64(st.reads + st.writes)
		errRate := 0.0
		if totalOps > 0 {
			errRate = float64(st.errors) / totalOps
		}
		out[id] = PoolMetrics{
			ReadQPS:         float64(st.reads) / elapsed,
			WriteQPS:        float64(st.writes) / elapsed,
			BandwidthBPS:    uint64(float64(st.bytesRead+st.bytesWritten) / elapsed),
			Inflight:        st.inflight,
			ErrorRate:       errRate,
			LastScrapedUnix: now.Unix(),
		}
		st.mu.Unlock()
	}
	return out
}
