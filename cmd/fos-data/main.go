package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/youyou-myheart/fos/internal/data"
	"github.com/youyou-myheart/fos/internal/store"
	"github.com/youyou-myheart/fos/pkg/storage"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	backend, err := store.OpenFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	defer backend.Close()

	listen := env("LISTEN_ADDR", ":9102")
	svc := data.New(backend)
	svc.SetPoolMounter(func(req data.PoolMountRequest) (storage.BlobStore, error) {
		return store.OpenPool(store.PoolSpec{
			ID:           req.ID,
			Backend:      req.Backend,
			FStoreMaster: req.FStoreMaster,
			FStorePool:   req.FStorePool,
			RouteGroup:   req.RouteGroup,
		})
	})
	extraPools, err := store.OpenPoolsFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	for id, be := range extraPools {
		svc.RegisterPool(id, be)
		defer be.Close()
	}
	srv := &http.Server{Addr: listen, Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("fos-data listening on %s (backend=%s)", listen, env("FOS_BACKEND", "memory"))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
