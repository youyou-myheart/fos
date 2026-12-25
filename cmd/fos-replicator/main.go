package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/youyou-myheart/fos/internal/auth"
	"github.com/youyou-myheart/fos/internal/replicator"
)

func main() {
	listen := flag.String("listen", ":9106", "HTTP listen address")
	sourceMeta := flag.String("source-meta", "http://127.0.0.1:9101", "source fos-meta URL")
	sourceGW := flag.String("source-gateway", "http://127.0.0.1:9100", "source fos-gateway URL")
	interval := flag.Duration("interval", 5*time.Second, "replication poll interval")
	holderID := flag.String("holder-id", "", "optional HA leader election holder ID")
	flag.Parse()

	svc := replicator.New(*sourceMeta, *sourceGW)
	if *holderID != "" {
		svc.EnableLeaderElection(*holderID, 15*time.Second)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	svc.StartLoop(ctx, *interval)

	srv := &http.Server{Addr: *listen, Handler: svc.Handler()}
	tlsCfg := auth.TLSConfigFromEnv()
	if tlsCfg.Enabled() {
		cfg, err := tlsCfg.BuildServerTLS()
		if err != nil {
			log.Fatalf("tls config error: %v", err)
		}
		srv.TLSConfig = cfg
	}
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	log.Printf("fos-replicator listening on %s (source-meta=%s source-gw=%s)", *listen, *sourceMeta, *sourceGW)
	var err error
	if tlsCfg.Enabled() {
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
