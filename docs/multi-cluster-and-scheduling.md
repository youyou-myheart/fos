# 多 FStore 集群、多 Pool 调度与闭环均衡/冷热分层

## 1. 多集群与多 Pool 模型
`fos` 通过 `internal/cluster/manager.go` 支持跨多个独立 FStore 集群与多个存储池（Pool）的统一管理：
- **`ClusterConfig`**：标识一个 FStore 集群（`id`、`region`、`zone`、`fmaster_admin_url`、`admin_token`、`healthy`、`disabled`）。
- **`PoolConfig`**：标识集群内的一个逻辑存储池（`id`、`cluster_id`、`storage_class` [`STANDARD` / `STANDARD_IA` / `GLACIER_EC`]、`ec_scheme` [`4+2` / `6+3`]、`weight`、`max_used_percent`、`draining`、`read_only`、`metrics`）。
- **动态挂载**：`fos-data` 支持启动时通过 `FOS_POOLS_CONFIG` 加载多集群多 Pool，也支持运行时通过 `POST /v1/pools/mount` 与 `DELETE /v1/pools/{id}`（或 `fosctl pool mount`）零停机热挂/摘除 Pool。

---

## 2. 容量 + 流量综合负载调度算法（`SelectPool`）
每次 `PUT Object` / `UploadPart` 时，网关向 `fos-meta GET /v1/pools/select?storage_class=...&size=...` 请求最优写入 Pool：
1. **准入过滤**：剔除 `disabled`、`draining`、`read_only`、不健康、剩余容量不足或利用率 `>= max_used_percent`（默认 90%）的 Pool。
2. **综合评分**：
   $$\text{Score} = \frac{\text{Weight} \times \text{FreeRatio}}{\text{LoadPenalty} \times \text{ErrorPenalty}}$$
   其中：
   - $\text{FreeRatio} = \max(0.05,\ (100 - \text{UsedPercent}) / 100)$
   - $\text{LoadPenalty} = 1 + \frac{\text{WriteQPS} + 0.5\times\text{ReadQPS}}{200} + \frac{\text{BandwidthMBps}}{250} + \frac{\text{Inflight}}{16}$
   - $\text{ErrorPenalty} = 1 + 20 \times \text{ErrorRate}$
3. 得分最高的 Pool 胜出，自动避开高水位或高流量的热点集群/池。

---

## 3. 闭环 `fos-rebalancer`：多集群遥测、跨 Pool 均衡与冷热 EC 分层
`fos-rebalancer` 通过定时循环（`FOS_REBALANCE_INTERVAL` + `FOS_REBALANCE_AUTO_EXECUTE=true`）或 `fosctl rebalance execute` 驱动闭环运维：
1. **遥测采集**：并发拉取所有注册集群的 FMaster `/v1/cluster` 磁盘容量与 `fos-data /v1/pools/stats` 实时 QPS/带宽，回写至 `fos-meta /v1/pools/{id}/metrics`。
2. **跨 Pool 容量均衡 & 排空（`P2` 优先级）**：当同一 `StorageClass` 内 Pool 利用率倾斜超过 `skew_threshold`（默认 15%）或存在 `draining=true` 池时，自动挑选对象经 `fos-data POST /v1/blobs/copy` 零网关中转拷贝至低负载池并 CAS 替换元数据，旧 Blob 自动入队 GC。
3. **冷热 EC 分层（`P3` 优先级）**：扫描 Bucket Lifecycle 的 `TransitionStorageClass` 规则（如 `STANDARD -> GLACIER_EC`），将满足条件的对象迁移到 `GLACIER_EC` 池（底层对接 FStore 原生 `EC 4+2` Space，存储开销从 3× 降至 1.5×）。
