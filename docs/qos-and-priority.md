# 后台请求 QoS 与 4 级优先级调度

## 1. 4 级优先级模型（`internal/qos/scheduler.go`）
为防止海量后台 GC、Pack Compaction、跨 Pool Rebalance 与冷热分层打满磁盘/网络带宽导致前台 S3 P99 延迟抖动，`fos` 在 `fos-data`、`fos-gc` 与 `fos-rebalancer` 统一内置 4 级 QoS 调度器：

| 优先级 | Header 值 | 典型请求 | 调度策略 |
|---|---|---|---|
| **P0 (`PriorityCritical`)** | `X-Fos-Priority: p0` | 前台 S3 GET / HEAD / 小对象 PUT | 最高优先出队，不受后台限流约束 |
| **P1 (`PriorityBulk`)** | `X-Fos-Priority: p1` | 前台大对象 PUT / Multipart UploadPart / 批量删 | 仅次于 P0，高于所有后台任务 |
| **P2 (`PriorityRepair`)** | `X-Fos-Priority: p2` | 后台跨 Pool Rebalance / Drain 迁移 | 受 `MaxBackground`、`ForegroundYieldAt` 与 `RepairBytesPerSec` 约束 |
| **P3 (`PriorityBackground`)** | `X-Fos-Priority: p3` | 后台 GC 删 Blob / Pack Compaction / Lifecycle / 冷热分层 | 最低优先级，受 `BackgroundBytesPerSec` 与前台压力让路约束 |

---

## 2. 核心调度机制
1. **优先级最小堆队列**：所有等待槽位的请求按 `(priority, arrival_seq)` 排序，槽位释放时严格优先放行 P0/P1。
2. **前台压力自动让路（Foreground-Pressure Yielding）**：当实时前台在途请求 `inflight[P0] + inflight[P1] >= ForegroundYieldAt` 时，P2/P3 请求自动暂停准入并在堆中等待，直到前台突发流量回落，确保前台 P99 延迟平稳。
3. **独立令牌桶字节限速**：P2（`repair_bytes_per_sec`）与 P3（`background_bytes_per_sec`）分别拥有独立令牌桶，精确限制后台带宽上限。

---

## 3. 运行时热调与可观测指标
- **动态热调 API**：`GET /v1/qos` 查看实时统计，`POST /v1/qos`（或 `fosctl qos set`）无需重启即可在线修改并发上限、让路阈值与后台限速。
- **Prometheus 指标**：
  - `fos_qos_inflight_{p0_critical|p1_bulk|p2_repair|p3_background}`
  - `fos_qos_acquired_{...}_total`、`fos_qos_throttled_{...}_total`
  - `fos_qos_wait_us_{...}_total`、`fos_qos_granted_bytes_{...}_total`
