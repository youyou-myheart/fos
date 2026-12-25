# `fos` 系统整体架构设计

## 1. 设计原则
`fos` 定位为面向 AI 训练数据湖与云原生应用的高性能 S3 对象存储，采用**彻底解耦的 6 微服务架构**：
1. **计算/控制/数据/鉴权/后台运维彻底分离**：每个角色独立进程、独立扩缩容、独立资源配额。
2. **无状态微服务 + 强一致 FStore 底座**：所有持久化状态（Bucket/Object/MPU/IAM/Cluster/Pool/GC）存储在 FStore `FMeta` KV，所有对象数据存储在 FStore `ChunkServer` Blob（支持 3 副本与原生 EC Space）。
3. **前后台隔离**：前台 S3 流量走 `P0/P1`，后台 GC / Compaction / Rebalance / 冷热分层走 `P2/P3`，并在前台有压力时自动让路。

---

## 2. 微服务职责与端口矩阵

| 微服务 | 默认端口 | 核心职责 | 扩缩容方式 |
|---|---:|---|---|
| `fos-gateway` | `:9100` | S3 REST XML 协议接入、真流式 GET/PUT、端到端 CRC32C/SHA-256、Range 206、Multipart、Versioning、Batch Delete、Lifecycle | 无状态水平扩展（HPA） |
| `fos-meta` | `:9101` | Bucket/Object/Version/MPU/Lifecycle/Quota/WORM 元数据、CAS 条件写、多集群多 Pool 目录、按 Bucket 多 Shard 路由、异步 Webhook 通知 | 无状态水平扩展 |
| `fos-data` | `:9102` | 多 FStore 集群/多 Pool `PoolRouter`、流式 Blob 读写、小对象 `poolPacker` 聚合、跨 Pool 服务端拷贝、4 级 QoS 执行 | 无状态水平扩展（HPA） |
| `fos-iam` | `:9104` | AK/SK 凭证管理、AWS SigV4 请求头与 Presigned URL 验签、TTL LRU 缓存与热吊销 | 无状态水平扩展 |
| `fos-gc` | `:9103` | 多 Pool 孤儿/已删 Blob 回收、Lifecycle 过期对象与超期 MPU 清理、小对象 Pack Blob 闭环 Compaction | 后台 Worker |
| `fos-rebalancer` | `:9105` | 多 FStore 集群 FMaster 容量采集、`fos-data` 流量采集、容量/热点倾斜计算、闭环跨 Pool 均衡、冷热 EC 分层、FStore 弹性虚拟桶 Split/Merge 联动 | 后台 Worker（租约 HA） |
| `fos-replicator` | `:9106` | 订阅 `fos-meta` 持久化变更事件流（`/v1/events`），执行跨集群/跨地域异步对象复制（CRR/SRR） | 后台 Worker（租约 HA） |
| `fosctl` | CLI | 统一运维管控客户端（Cluster/Pool/Elastic Shards/Quota/QoS/IAM/GC/Rebalance/Observability） | 运维工具 |

所有微服务统一暴露 `GET /healthz`、`GET /readyz` 与 Prometheus `GET /metrics`。

---

## 3. 服务间安全与全链路追踪
- **内部服务鉴权（`internal/auth`）**：通过 `FOS_INTERNAL_TOKEN` 为 `meta / data / iam / gc / rebalancer` 启用统一的 `X-Fos-Internal-Token` 常量时间校验（`/healthz`、`/readyz`、`/metrics` 探针放行），防止内网未授权直连。
- **全链路 Trace ID**：`fos-gateway` 与各内部服务自动生成并透传 `X-Amz-Request-Id`，贯穿一次 S3 请求经过的所有微服务日志与响应头。
- **连接池化**：内部 HTTP Client 启用长连接池（`MaxIdleConnsPerHost=256`），消除短连接建连/TIME_WAIT 开销。
