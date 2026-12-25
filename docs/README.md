# `fos` 设计与运维文档索引

本目录包含 `fos`（FStore Object Storage）的完整系统设计、协议规范、调度与 QoS 算法、运维指南和性能基准报告。

- [系统整体架构](architecture.md) — 6 个独立微服务职责划分、调用链路、服务间鉴权与故障边界。
- [S3 协议、安全鉴权与数据完整性](s3-api-and-security.md) — S3 REST API 矩阵、AWS SigV4 / Presigned URL / 分块签名校验、IAM 缓存、CRC32C/SHA-256 校验、Bucket Quota 与 Object Lock (WORM)。
- [元数据模型与多 Shard 水平扩展](metadata-and-sharding.md) — KV Schema、按 Bucket 路由至 FMeta 多 Shard、CAS 条件写、多版本（Versioning）、Multipart 零拷贝拼接与生命周期。
- [数据面流式传输、小对象聚合与 Pack 压缩](data-plane-and-packing.md) — 真流式 I/O、`poolPacker` 小对象打包、`fos-gc` 闭环 Pack Compaction 与零网关中转跨 Pool 拷贝。
- [多 FStore 集群、多 Pool 调度与闭环均衡](multi-cluster-and-scheduling.md) — 多集群多 Pool 注册与热挂载、容量+流量综合评分调度、闭环 Rebalance 与冷热 EC 分层。
- [后台请求 QoS 与 4 级优先级调度](qos-and-priority.md) — P0–P3 优先级队列、前台压力让路机制、令牌桶限速与热调接口。
- [运维管控与云原生部署](operations-and-deployment.md) — `fosctl` CLI、Docker Compose、Kubernetes Helm Chart + HPA、Prometheus 告警与 Grafana 仪表盘。
- [9 节点 FStore 端到端性能基线报告](BENCHMARK.md) — 真实 FStore 集群实测 QPS、带宽与 P50/P99 延迟。
