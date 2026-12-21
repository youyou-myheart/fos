# `fos` — Cloud-Native Microservice Object Storage on FStore

`fos` (**FStore Object Storage**) is a decoupled, S3-compatible microservice object storage system built on top of [FStore](https://github.com/youyou-myheart/FStore)'s strongly consistent distributed KV (`FMeta`) and append/finalize Blob storage (`chunk_server` + `FHA`).

## Microservice Architecture

```mermaid
flowchart TD
  C["S3 Clients (aws-cli / boto3 / DuckDB / PyTorch)"] --> GW["fos-gateway (:9100)<br/>S3 REST XML + Range + Multipart"]
  GW --> IAM["fos-iam (:9104)<br/>AccessKey + AWS SigV4 Auth"]
  GW --> META["fos-meta (:9101)<br/>Bucket / Object / MPU Catalog (FStore KV)"]
  GW --> DATA["fos-data (:9102)<br/>Streaming Blob & Range Plane (FStore Blob)"]
  GC["fos-gc (:9103)<br/>Orphan & Deleted Blob Reaper"] --> META
  GC --> DATA
  RB["fos-rebalancer (:9105)<br/>Disk Capacity & Hotspot Planner"] --> FM["FStore FMaster Admin"]
  IAM --> FS[("FStore 9-Node Cluster")]
  META --> FS
  DATA --> FS
```

| Service | Default Port | Responsibility | Scaling |
|---|---:|---|---|
| `fos-gateway` | `:9100` | S3 REST API (`ListBuckets`, `Create/Head/DeleteBucket`, `ListObjectsV2`, `Put/Get/Head/DeleteObject`, `CopyObject`, HTTP 206 `Range`, `MultipartUpload`) | Stateless, horizontal |
| `fos-meta` | `:9101` | Bucket/Object/Multipart manifests, `If-None-Match` / `If-Match` CAS, zero-copy multipart extent stitching, GC queue | Stateless over FStore KV |
| `fos-data` | `:9102` | Streaming Blob upload (`CreateBlob` → `Append` → `FinalizeBlob`), exact chunk `Range` reads, `DeleteBlob` | Stateless over FStore Blobs |
| `fos-iam` | `:9104` | AccessKey/SecretKey management, roles, `AWS4-HMAC-SHA256` SigV4 verification | Stateless over FStore KV |
| `fos-gc` | `:9103` | Background orphan/deleted Blob garbage collection (`POST /v1/run-once` + periodic loop) | Worker |
| `fos-rebalancer` | `:9105` | Scrapes FStore `fmaster` Admin HTTP `/v1/cluster` and computes capacity-skew rebalance plans | Worker |

Every microservice exposes `GET /healthz`, `GET /readyz`, and Prometheus `GET /metrics`.

## Quick Start

### 1. Run Unit & 6-Microservice Integration Tests (No CGO required)
```bash
go test -race -v ./...
make build
```

### 2. Run End-to-End Against a Real 9-Node FStore Cluster (Linux + `libfstore_c.so`)
```bash
python3 scripts/fstore-fos-onebox.py /path/to/FStore "$HOME/build-fstore" ./bin
```

### 3. Docker Compose
```bash
docker compose -f deploy/docker-compose.yml up --build
```
