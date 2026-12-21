package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/youyou-myheart/fos/internal/gateway"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	listen := env("LISTEN_ADDR", ":9100")
	svc := gateway.New(gateway.Config{
		MetaURL: env("FOS_META_URL", "http://127.0.0.1:9101"),
		DataURL: env("FOS_DATA_URL", "http://127.0.0.1:9102"),
		IAMURL:  env("FOS_IAM_URL", "http://127.0.0.1:9104"),
	})
	srv := &http.Server{Addr: listen, Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("fos-gateway listening on %s", listen)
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
