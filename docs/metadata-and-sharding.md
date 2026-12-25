# `fos-meta` 元数据模型与多 Shard 水平扩展

## 1. KV Keyspace 设计
`fos-meta` 将所有元数据映射为有序的 FStore KV 前缀：

| 前缀 | 含义 | FMeta Shard 路由 |
|---|---|---|
| `fos/buckets/{bucket}` | Bucket 元数据（Owner、Versioning 状态、Quota） | 系统 Shard (`fos-v1`) |
| `fos/objects/{bucket}/{key}` | 当前最新对象元数据（Size、ETag、Checksums、WORM、Extents[]） | **独立 Bucket Shard (`fos-v1-bkt-{bucket}`)** |
| `fos/versions/{bucket}/{key}/{ver}` | 历史版本对象与 DeleteMarker | **独立 Bucket Shard (`fos-v1-bkt-{bucket}`)** |
| `fos/mpu/{uploadID}` / `fos/mpu-parts/...` | 未完成 Multipart Upload 及分片元数据 | 系统 Shard (`fos-v1`) |
| `fos/gc/blobs/{pool}/{blobID}` | 待回收独立 Blob 队列（按 Pool 隔离避免跨集群 ID 冲突） | 系统 Shard (`fos-v1`) |
| `fos/gc/blobs/pack/{pool}/{blobID}/{off}-{len}` | Pack Blob 死字节记录（供 Pack Compaction 使用） | 系统 Shard (`fos-v1`) |
| `fos/lifecycle/{bucket}` | Bucket 生命周期规则 | 系统 Shard (`fos-v1`) |
| `fos/notifications/{bucket}` | Bucket Webhook 通知配置 | 系统 Shard (`fos-v1`) |
| `fos/clusters/{id}` / `fos/pools/{id}` | 多 FStore 集群与多 Pool 注册及实时遥测 | 系统 Shard (`fos-v1`) |

---

## 2. 按 Bucket 多 FMeta Shard 路由
在 `internal/store/fstore/fstore.go` 中：
- `extractBucketShard(key)` 自动识别 `fos/objects/{bucket}/` 与 `fos/versions/{bucket}/` 路径，将每个 Bucket 路由到独立的 `fsdk.Group("fos-v1-bkt-" + bucket)`。
- 多个 Bucket 的写入与 `ListObjectsV2` 扫描会自然散列到 FStore `FMeta` 的不同 Raft/FHA Shard 上，实现元数据吞吐随 Shard 数量线性扩展。
- 后台 Rebalancer/Compaction 发起跨 Bucket 全量扫描（`prefix="fos/objects/"`）时，底层自动读取 `fos/buckets/` 列表并扇出扫描各 Bucket Shard。

---

## 3. 强一致条件写与零拷贝机制
- **CAS 原子更新**：`PutObject` 使用 `CompareAndSwap` 实现 `If-None-Match: *`（分布式锁/防覆盖）与 `If-Match: <ETag>`（乐观并发控制）。
- **Multipart 零拷贝拼接**：`CompleteMultipartUpload` 不做任何数据面拷贝，仅按 `PartNumber` 顺序把各 Part 的 `BlobExtent{ClusterID, PoolID, BlobID, Offset, Length}` 拼成一个逻辑 `ObjectMeta`，`GET Range` 跨 Part 自动定位切片。
- **原子 Extent 替换（`POST /v1/objects/rewrite-extents`）**：后台 Rebalance、冷热分层与 Pack Compaction 拷贝完数据后，通过 `ExpectedETag` CAS 原子切换对象指向的新 Extent，并将旧 Extent 自动入队 GC；若期间前台覆盖了对象，CAS 冲突安全退出，绝不覆盖新数据。
