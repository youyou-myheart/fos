package store

import (
	"fmt"
	"os"
	"time"

	"github.com/youyou-myheart/fos/internal/store/fstore"
	"github.com/youyou-myheart/fos/internal/store/memory"
	"github.com/youyou-myheart/fos/pkg/storage"
)

// OpenFromEnv selects either the in-memory FStore-compatible engine (default
// for dev/CI) or the native CGO FStore cluster backend when FOS_BACKEND=fstore.
func OpenFromEnv() (storage.Backend, error) {
	mode := os.Getenv("FOS_BACKEND")
	if mode == "" || mode == "memory" {
		return memory.New(), nil
	}
	if mode == "fstore" {
		return fstore.Open(fstore.Options{
			Master:     os.Getenv("FSTORE_MASTER"),
			Pool:       os.Getenv("FSTORE_POOL"),
			RouteGroup: os.Getenv("FOS_ROUTE_GROUP"),
			Timeout:    15 * time.Second,
		})
	}
	return nil, fmt.Errorf("unsupported FOS_BACKEND %q (expected memory or fstore)", mode)
}
