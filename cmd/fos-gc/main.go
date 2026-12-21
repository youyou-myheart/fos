package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/youyou-myheart/fos/internal/gc"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	listen := env("LISTEN_ADDR", ":9103")
	svc := gc.New(
		env("FOS_META_URL", "http://127.0.0.1:9101"),
		env("FOS_DATA_URL", "http://127.0.0.1:9102"),
	)
	loopCtx, loopCancel := context.WithCancel(context.Background())
	defer loopCancel()
	interval, err := time.ParseDuration(env("FOS_GC_INTERVAL", "15s"))
	if err != nil {
		interval = 15 * time.Second
	}
	svc.StartLoop(loopCtx, interval)

	srv := &http.Server{Addr: listen, Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("fos-gc listening on %s (interval=%s)", listen, interval)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	loopCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
