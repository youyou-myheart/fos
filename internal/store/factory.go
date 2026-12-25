package store

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/internal/store/fstore"
	"github.com/youyou-myheart/fos/internal/store/memory"
	"github.com/youyou-myheart/fos/pkg/storage"
)

// PoolSpec describes how to open a storage backend for a specific Pool across
// any FStore cluster (or an in-memory backend for dev/test).
type PoolSpec struct {
	ID           string `json:"id"`
	Backend      string `json:"backend"` // "memory" | "fstore"
	FStoreMaster string `json:"fstore_master,omitempty"`
	FStorePool   string `json:"fstore_pool,omitempty"`
	RouteGroup   string `json:"route_group,omitempty"`
}

// OpenPool opens a single storage.Backend from a PoolSpec.
func OpenPool(spec PoolSpec) (storage.Backend, error) {
	mode := strings.ToLower(strings.TrimSpace(spec.Backend))
	if mode == "" || mode == "memory" {
		return memory.New(), nil
	}
	if mode == "fstore" {
		return fstore.Open(fstore.Options{
			Master:     spec.FStoreMaster,
			Pool:       spec.FStorePool,
			RouteGroup: spec.RouteGroup,
			Timeout:    15 * time.Second,
		})
	}
	return nil, fmt.Errorf("unsupported pool backend %q (expected memory or fstore)", spec.Backend)
}

// OpenFromEnv selects either the in-memory FStore-compatible engine (default
// for dev/CI) or the native CGO FStore cluster backend when FOS_BACKEND=fstore.
func OpenFromEnv() (storage.Backend, error) {
	return OpenPool(PoolSpec{
		ID:           "default",
		Backend:      os.Getenv("FOS_BACKEND"),
		FStoreMaster: os.Getenv("FSTORE_MASTER"),
		FStorePool:   os.Getenv("FSTORE_POOL"),
		RouteGroup:   os.Getenv("FOS_ROUTE_GROUP"),
	})
}

// OpenPoolsFromEnv parses FOS_POOLS_CONFIG (either inline JSON array or path to
// a JSON file) and opens all configured FStore/memory pools.
func OpenPoolsFromEnv() (map[string]storage.Backend, error) {
	rawCfg := strings.TrimSpace(os.Getenv("FOS_POOLS_CONFIG"))
	if rawCfg == "" {
		return nil, nil
	}
	var data []byte
	if strings.HasPrefix(rawCfg, "[") {
		data = []byte(rawCfg)
	} else {
		var err error
		data, err = os.ReadFile(rawCfg)
		if err != nil {
			return nil, fmt.Errorf("read FOS_POOLS_CONFIG %q: %w", rawCfg, err)
		}
	}
	var specs []PoolSpec
	if err := json.Unmarshal(data, &specs); err != nil {
		return nil, fmt.Errorf("parse FOS_POOLS_CONFIG: %w", err)
	}
	out := make(map[string]storage.Backend, len(specs))
	for _, sp := range specs {
		if sp.ID == "" {
			continue
		}
		be, err := OpenPool(sp)
		if err != nil {
			for _, prev := range out {
				_ = prev.Close()
			}
			return nil, fmt.Errorf("open pool %q: %w", sp.ID, err)
		}
		out[sp.ID] = be
	}
	return out, nil
}
