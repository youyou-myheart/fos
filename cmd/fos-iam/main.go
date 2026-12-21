package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/youyou-myheart/fos/internal/iam"
	"github.com/youyou-myheart/fos/internal/store"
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

	allowAnon := os.Getenv("FOS_ALLOW_ANONYMOUS") == "true"
	svc := iam.New(backend, allowAnon)
	if ak, sk := os.Getenv("FOS_ROOT_ACCESS_KEY"), os.Getenv("FOS_ROOT_SECRET_KEY"); ak != "" && sk != "" {
		if err := svc.PutCredential(context.Background(), iam.Credential{
			AccessKey: ak,
			SecretKey: sk,
			Tenant:    "root",
			Roles:     []string{"admin"},
		}); err != nil {
			log.Fatal(err)
		}
	}

	listen := env("LISTEN_ADDR", ":9104")
	srv := &http.Server{Addr: listen, Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("fos-iam listening on %s (allow_anonymous=%v)", listen, allowAnon)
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
