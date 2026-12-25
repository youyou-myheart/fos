package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"time"
)

// TLSConfig holds optional TLS / mTLS settings for fos servers and inter-service clients.
type TLSConfig struct {
	CertFile          string
	KeyFile           string
	CAFile            string
	RequireClientCert bool
}

// TLSConfigFromEnv reads TLS / mTLS configuration from standard FOS_TLS_* environment variables.
func TLSConfigFromEnv() TLSConfig {
	return TLSConfig{
		CertFile:          os.Getenv("FOS_TLS_CERT"),
		KeyFile:           os.Getenv("FOS_TLS_KEY"),
		CAFile:            os.Getenv("FOS_TLS_CA"),
		RequireClientCert: os.Getenv("FOS_MTLS_REQUIRED") == "1",
	}
}

// Enabled reports whether TLS is configured.
func (c TLSConfig) Enabled() bool {
	return c.CertFile != "" && c.KeyFile != ""
}

// BuildServerTLS constructs a hardened TLS 1.2+ server tls.Config (with optional mTLS client cert verification).
func (c TLSConfig) BuildServerTLS() (*tls.Config, error) {
	if !c.Enabled() {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if c.CAFile != "" {
		pemBytes, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("failed to parse CA PEM")
		}
		cfg.ClientCAs = pool
		if c.RequireClientCert {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	}
	return cfg, nil
}

// BuildClientTLS constructs a client tls.Config for TLS/mTLS inter-service HTTP calls.
func (c TLSConfig) BuildClientTLS() (*tls.Config, error) {
	if c.CAFile == "" && !c.Enabled() {
		return nil, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.Enabled() {
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if c.CAFile != "" {
		pemBytes, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("failed to parse CA PEM")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// NewTLSClient creates an inter-service *http.Client with optional mTLS and FOS_INTERNAL_TOKEN.
func NewTLSClient(timeout time.Duration, tlsCfg TLSConfig) (*http.Client, error) {
	tr := &http.Transport{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     90 * time.Second,
	}
	if clientTLS, err := tlsCfg.BuildClientTLS(); err != nil {
		return nil, err
	} else if clientTLS != nil {
		tr.TLSClientConfig = clientTLS
	}
	return NewClient(timeout, tr), nil
}
