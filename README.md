# `fos` — Cloud-Native Microservice Object Storage on FStore

`fos` (**FStore Object Storage**) 是基于 [**FStore**](https://github.com/youyou-myheart/FStore)（分布式强一致 KV `FMeta` + 高吞吐 Blob `chunk_server` + 原生 EC Space）构建的云原生 S3 兼容微服务对象存储系统。

## 架构概览

```mermaid
flowchart TD
  C["S3 Clients (aws-cli / boto3 / DuckDB / PyTorch)"] --> GW["fos-gateway (:9100)<br/>S3 REST + 流式 I/O + CRC32C/SHA256 + WORM"]
  GW --> IAM["fos-iam (:9104)<br/>SigV4 / Presigned / LRU 缓存"]
  GW --> META["fos-meta (:9101)<br/>按 Bucket 分片元数据 / Versioning / Lifecycle / Quota / Pool 目录"]
  GW --> DATA["fos-data (:9102)<br/>多集群多 Pool 路由 / 小对象聚合 / 4 级 QoS"]
  GC["fos-gc (:9103)<br/>多 Pool 回收 / Pack Compaction / Lifecycle 过期"] --> META
  GC --> DATA
  RB["fos-rebalancer (:9105)<br/>多集群采集 / 闭环均衡 / 冷热 EC 分层"] --> META
  RB --> DATA
  RB --> FM["FStore FMaster Admin (Cluster 1..N)"]
  CLI["fosctl Admin CLI"] --> META
  CLI --> DATA
  CLI --> GC
  CLI --> RB
  META --> FS[("FStore Cluster 1..N (Multi-Pool)")]
  DATA --> FS
  IAM --> FS
```

## 文档目录（`docs/`）

所有系统设计、协议说明、调度算法、运维手册与压测报告统一整理在 [`docs/`](docs/README.md)：

| 文档 | 内容说明 |
|---|---|
| [docs/README.md](docs/README.md) | 完整文档导航 |
| [docs/architecture.md](docs/architecture.md) | 6 微服务解耦架构、请求全链路、内部鉴权与 Trace ID |
| [docs/s3-api-and-security.md](docs/s3-api-and-security.md) | S3 协议兼容矩阵、SigV4/Presigned/分块验签、IAM 缓存、端到端校验、配额与 WORM |
| [docs/metadata-and-sharding.md](docs/metadata-and-sharding.md) | `fos-meta` KV 模型、按 Bucket 多 Shard 路由、Versioning、Multipart 零拷贝拼接与 Lifecycle |
| [docs/data-plane-and-packing.md](docs/data-plane-and-packing.md) | `fos-data` 真流式读写、小对象聚合（Small-Object Packing）、Pack Compaction 回收与跨 Pool 拷贝 |
| [docs/multi-cluster-and-scheduling.md](docs/multi-cluster-and-scheduling.md) | 多 FStore 集群/多 Pool 注册、容量+流量综合调度、动态热挂载与闭环 Rebalance/冷热 EC 分层 |
| [docs/qos-and-priority.md](docs/qos-and-priority.md) | 4 级优先级调度（P0–P3）、前台压力让路、后台令牌桶限速与 `/v1/qos` 动态热调 |
| [docs/operations-and-deployment.md](docs/operations-and-deployment.md) | `fosctl` CLI、Docker Compose、K8s Helm Chart + HPA、Grafana/Prometheus 告警 |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | 真实 9 节点 FStore + 6 微服务端到端性能基线报告 |

## 快速开始

```bash
# 1. 运行全套 -race 单元测试与 6 微服务集成测试（无需 CGO）
go test -race -v ./...
make build

# 2. 对接真实 9 节点 FStore 集群运行端到端验证与性能基准
python3 scripts/fstore-fos-onebox.py /path/to/FStore "$HOME/build-fstore" /tmp/fos-bin
python3 scripts/fos-s3-compat-and-bench.py /path/to/FStore "$HOME/build-fstore" /tmp/fos-bin
```
