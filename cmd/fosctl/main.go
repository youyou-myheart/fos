package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type cliConfig struct {
	MetaURL       string
	DataURL       string
	IAMURL        string
	GCURL         string
	RebalancerURL string
	InternalToken string
}

func defaultEnv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func doJSON(cfg cliConfig, method, target string, payload any) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			fatal(err.Error())
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		fatal(err.Error())
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.InternalToken != "" {
		req.Header.Set("X-Fos-Internal-Token", cfg.InternalToken)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fatal(err.Error())
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		fatal(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out))))
	}
	if len(out) == 0 {
		fmt.Println(`{"ok":true}`)
		return
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, out, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(out))
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "fosctl error:", msg)
	os.Exit(1)
}

func usage() {
	fmt.Print(`fosctl — FStore Object Storage Admin CLI

Usage:
  fosctl [global flags] <group> <command> [args]

Groups & Commands:
  cluster list
  cluster add     --id=<id> --region=<r> --fmaster=<url> [--token=<tok>]
  pool    list
  pool    add     --id=<id> --cluster=<cid> --class=<STANDARD|STANDARD_IA|GLACIER_EC> [--ec=4+2] [--weight=100] [--min-shards=1] [--max-shards=4] [--draining]
  pool    mount   --id=<id> --backend=<memory|fstore> [--master=<addr>] [--fstore-pool=<name>]
  pool    stats
  pool    shards  [--fmaster=<admin-url>]
  pool    split   --pool=<name> --shard=<id> [--fmaster=<admin-url>]
  pool    merge   --pool=<name> --left=<id> --right=<id> [--fmaster=<admin-url>]
  quota   get     --bucket=<name>
  quota   set     --bucket=<name> --max-bytes=<N> --max-objects=<N>
  qos     get     [--service=data|gc|rebalancer]
  qos     set     [--service=data|gc|rebalancer] --max-concurrent=<N> --max-bg=<N> --fg-yield=<N> --bg-bps=<N>
  iam     create-key --ak=<ak> --sk=<sk> --tenant=<t> [--roles=admin]
  iam     invalidate [--ak=<ak>]
  gc      run | compact | lifecycle
  rebalance plan | run | execute
  obs     traces | audit | metering | cache [--gateway=<url>]
`)
	os.Exit(2)
}

func main() {
	cfg := cliConfig{
		MetaURL:       strings.TrimRight(defaultEnv("FOS_META_URL", "http://127.0.0.1:9101"), "/"),
		DataURL:       strings.TrimRight(defaultEnv("FOS_DATA_URL", "http://127.0.0.1:9102"), "/"),
		IAMURL:        strings.TrimRight(defaultEnv("FOS_IAM_URL", "http://127.0.0.1:9104"), "/"),
		GCURL:         strings.TrimRight(defaultEnv("FOS_GC_URL", "http://127.0.0.1:9103"), "/"),
		RebalancerURL: strings.TrimRight(defaultEnv("FOS_REBALANCER_URL", "http://127.0.0.1:9105"), "/"),
		InternalToken: os.Getenv("FOS_INTERNAL_TOKEN"),
	}

	root := flag.NewFlagSet("fosctl", flag.ExitOnError)
	root.StringVar(&cfg.MetaURL, "meta", cfg.MetaURL, "fos-meta URL")
	root.StringVar(&cfg.DataURL, "data", cfg.DataURL, "fos-data URL")
	root.StringVar(&cfg.IAMURL, "iam", cfg.IAMURL, "fos-iam URL")
	root.StringVar(&cfg.GCURL, "gc", cfg.GCURL, "fos-gc URL")
	root.StringVar(&cfg.RebalancerURL, "rebalancer", cfg.RebalancerURL, "fos-rebalancer URL")
	root.StringVar(&cfg.InternalToken, "internal-token", cfg.InternalToken, "FOS_INTERNAL_TOKEN")
	_ = root.Parse(os.Args[1:])
	args := root.Args()
	if len(args) < 2 {
		usage()
	}

	group, cmd, rest := args[0], args[1], args[2:]
	switch group {
	case "cluster":
		switch cmd {
		case "list":
			doJSON(cfg, http.MethodGet, cfg.MetaURL+"/v1/clusters", nil)
		case "add":
			fs := flag.NewFlagSet("cluster add", flag.ExitOnError)
			id := fs.String("id", "", "")
			region := fs.String("region", "default", "")
			fmaster := fs.String("fmaster", "", "")
			tok := fs.String("token", "", "")
			_ = fs.Parse(rest)
			doJSON(cfg, http.MethodPost, cfg.MetaURL+"/v1/clusters", map[string]any{
				"id": *id, "region": *region, "fmaster_admin_url": *fmaster, "admin_token": *tok, "healthy": true,
			})
		default:
			usage()
		}
	case "pool":
		switch cmd {
		case "list":
			doJSON(cfg, http.MethodGet, cfg.MetaURL+"/v1/pools", nil)
		case "stats":
			doJSON(cfg, http.MethodGet, cfg.DataURL+"/v1/pools/stats", nil)
		case "shards":
			fs := flag.NewFlagSet("pool shards", flag.ExitOnError)
			fm := fs.String("fmaster", "", "")
			_ = fs.Parse(rest)
			u := cfg.RebalancerURL + "/v1/elastic/pools"
			if *fm != "" {
				u += "?fmaster=" + *fm
			}
			doJSON(cfg, http.MethodGet, u, nil)
		case "split":
			fs := flag.NewFlagSet("pool split", flag.ExitOnError)
			fm := fs.String("fmaster", "", "")
			pool := fs.String("pool", "", "")
			shard := fs.Uint("shard", 0, "")
			_ = fs.Parse(rest)
			doJSON(cfg, http.MethodPost, cfg.RebalancerURL+"/v1/elastic/split", map[string]any{
				"fmaster": *fm, "pool": *pool, "shard_id": *shard,
			})
		case "merge":
			fs := flag.NewFlagSet("pool merge", flag.ExitOnError)
			fm := fs.String("fmaster", "", "")
			pool := fs.String("pool", "", "")
			left := fs.Uint("left", 0, "")
			right := fs.Uint("right", 0, "")
			_ = fs.Parse(rest)
			doJSON(cfg, http.MethodPost, cfg.RebalancerURL+"/v1/elastic/merge", map[string]any{
				"fmaster": *fm, "pool": *pool, "left_shard_id": *left, "right_shard_id": *right,
			})
		case "add":
			fs := flag.NewFlagSet("pool add", flag.ExitOnError)
			id := fs.String("id", "", "")
			cid := fs.String("cluster", "default", "")
			sc := fs.String("class", "STANDARD", "")
			ec := fs.String("ec", "", "")
			weight := fs.Int("weight", 100, "")
			minShards := fs.Uint("min-shards", 0, "")
			maxShards := fs.Uint("max-shards", 0, "")
			draining := fs.Bool("draining", false, "")
			_ = fs.Parse(rest)
			doJSON(cfg, http.MethodPost, cfg.MetaURL+"/v1/pools", map[string]any{
				"id": *id, "cluster_id": *cid, "storage_class": *sc, "ec_scheme": *ec,
				"min_shards": *minShards, "max_shards": *maxShards,
				"weight": *weight, "draining": *draining, "healthy": true,
			})
		case "mount":
			fs := flag.NewFlagSet("pool mount", flag.ExitOnError)
			id := fs.String("id", "", "")
			be := fs.String("backend", "memory", "")
			master := fs.String("master", "", "")
			fpool := fs.String("fstore-pool", "", "")
			_ = fs.Parse(rest)
			doJSON(cfg, http.MethodPost, cfg.DataURL+"/v1/pools/mount", map[string]any{
				"id": *id, "backend": *be, "fstore_master": *master, "fstore_pool": *fpool,
			})
		default:
			usage()
		}
	case "quota":
		fs := flag.NewFlagSet("quota", flag.ExitOnError)
		bkt := fs.String("bucket", "", "")
		maxBytes := fs.Int64("max-bytes", 0, "")
		maxObjs := fs.Int64("max-objects", 0, "")
		_ = fs.Parse(rest)
		if cmd == "get" {
			doJSON(cfg, http.MethodGet, cfg.MetaURL+"/v1/buckets/"+*bkt+"/quota", nil)
		} else if cmd == "set" {
			doJSON(cfg, http.MethodPut, cfg.MetaURL+"/v1/buckets/"+*bkt+"/quota", map[string]any{
				"max_bytes": *maxBytes, "max_objects": *maxObjs,
			})
		} else {
			usage()
		}
	case "qos":
		fs := flag.NewFlagSet("qos", flag.ExitOnError)
		svc := fs.String("service", "data", "")
		maxC := fs.Int("max-concurrent", 64, "")
		maxBG := fs.Int("max-bg", 8, "")
		fgY := fs.Int("fg-yield", 8, "")
		bgBPS := fs.Int64("bg-bps", 0, "")
		_ = fs.Parse(rest)
		target := cfg.DataURL
		if *svc == "gc" {
			target = cfg.GCURL
		} else if *svc == "rebalancer" {
			target = cfg.RebalancerURL
		}
		if cmd == "get" {
			doJSON(cfg, http.MethodGet, target+"/v1/qos", nil)
		} else if cmd == "set" {
			doJSON(cfg, http.MethodPost, target+"/v1/qos", map[string]any{
				"max_concurrent": *maxC, "max_background": *maxBG,
				"foreground_yield_at": *fgY, "background_bytes_per_sec": *bgBPS,
			})
		} else {
			usage()
		}
	case "iam":
		switch cmd {
		case "create-key":
			fs := flag.NewFlagSet("iam create-key", flag.ExitOnError)
			ak := fs.String("ak", "", "")
			sk := fs.String("sk", "", "")
			tenant := fs.String("tenant", "default", "")
			roles := fs.String("roles", "read,write", "")
			_ = fs.Parse(rest)
			doJSON(cfg, http.MethodPost, cfg.IAMURL+"/v1/keys", map[string]any{
				"access_key": *ak, "secret_key": *sk, "tenant": *tenant, "roles": strings.Split(*roles, ","),
			})
		case "invalidate":
			fs := flag.NewFlagSet("iam invalidate", flag.ExitOnError)
			ak := fs.String("ak", "", "")
			_ = fs.Parse(rest)
			doJSON(cfg, http.MethodPost, cfg.IAMURL+"/v1/cache/invalidate", map[string]string{"access_key": *ak})
		default:
			usage()
		}
	case "gc":
		switch cmd {
		case "run":
			doJSON(cfg, http.MethodPost, cfg.GCURL+"/v1/run-once", nil)
		case "compact":
			doJSON(cfg, http.MethodPost, cfg.GCURL+"/v1/compaction/run-once", nil)
		case "lifecycle":
			doJSON(cfg, http.MethodPost, cfg.GCURL+"/v1/lifecycle/run-once", nil)
		default:
			usage()
		}
	case "rebalance":
		switch cmd {
		case "plan":
			doJSON(cfg, http.MethodGet, cfg.RebalancerURL+"/v1/plan", nil)
		case "run":
			doJSON(cfg, http.MethodPost, cfg.RebalancerURL+"/v1/run-once", nil)
		case "execute":
			doJSON(cfg, http.MethodPost, cfg.RebalancerURL+"/v1/execute", nil)
		default:
			usage()
		}
	case "obs":
		fs := flag.NewFlagSet("obs", flag.ExitOnError)
		gw := fs.String("gateway", defaultEnv("FOS_GATEWAY_URL", "http://127.0.0.1:9100"), "")
		_ = fs.Parse(rest)
		gwURL := strings.TrimRight(*gw, "/")
		switch cmd {
		case "traces":
			doJSON(cfg, http.MethodGet, gwURL+"/v1/traces", nil)
		case "audit":
			doJSON(cfg, http.MethodGet, gwURL+"/v1/audit", nil)
		case "metering":
			doJSON(cfg, http.MethodGet, gwURL+"/v1/metering", nil)
		case "cache":
			doJSON(cfg, http.MethodGet, cfg.DataURL+"/v1/cache/stats", nil)
		default:
			usage()
		}
	default:
		usage()
	}
}
