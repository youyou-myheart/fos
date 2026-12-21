//go:build !fstore

package fstore

import (
	"errors"
	"time"

	"github.com/youyou-myheart/fos/pkg/storage"
)

type Options struct {
	Master     string
	Pool       string
	RouteGroup string
	Timeout    time.Duration
	BlockBytes int
}

func Open(_ Options) (storage.Backend, error) {
	return nil, errors.New("FStore backend requires building with -tags=fstore and libfstore_c")
}
