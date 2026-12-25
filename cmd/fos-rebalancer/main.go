package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/youyou-myheart/fos/internal/rebalancer"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	listen := env("LISTEN_ADDR", ":9105")
	thresh, _ := strconv.ParseFloat(env("FOS_SKEW_THRESHOLD_PCT", "15.0"), 64)
	svc := rebalancer.New(
		os.Getenv("FSTORE_MASTER_ADMIN"),
		os.Getenv("FSTORE_ADMIN_TOKEN"),
		thresh,
	)
	if metaURL := os.Getenv("FOS_META_URL"); metaURL != "" {
		svc.ConfigureEndpoints(metaURL, os.Getenv("FOS_DATA_URL"))
	}
	loopCtx, loopCancel := context.WithCancel(context.Background())
	defer loopCancel()
	if ivStr := os.Getenv("FOS_REBALANCE_INTERVAL"); ivStr != "" {
		if iv, err := time.ParseDuration(ivStr); err == nil && iv > 0 {
			autoExec := os.Getenv("FOS_REBALANCE_AUTO_EXECUTE") == "true" || os.Getenv("FOS_REBALANCE_AUTO_EXECUTE") == "1"
			svc.StartLoop(loopCtx, iv, autoExec)
		}
	}
	srv := &http.Server{Addr: listen, Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("fos-rebalancer listening on %s (threshold=%.1f%%)", listen, thresh)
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
