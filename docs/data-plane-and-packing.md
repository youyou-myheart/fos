# 数据面流式传输、小对象聚合与 Pack Blob 压缩

## 1. 真流式读写路径（零整对象内存缓冲）
- **流式上传**：`fos-gateway` 直接将 HTTP 请求体（经 `io.TeeReader` 计算 CRC32C/SHA-256 或 `ChunkedReader` 解帧后）透传到 `fos-data`，`fos-data` 按 1 MiB 块流式调用 FStore `CreateBlob -> Append -> Close -> FinalizeBlob`。
- **流式下载**：`fos-gateway` 提前输出 `Content-Length` / `Content-Range` 响应头，随后逐 Extent 调用 `fos-data GET /v1/blobs/{id}?pool=...&offset=...&length=...`，`fos-data` 按 512 KiB 切片从 FStore `ReadBlob` 读取并持续 `Flush()`，确保 10 GB+ 模型权重下载时网关与数据节点内存占用始终保持 `O(MB)`。

---

## 2. 小对象聚合（Small-Object Packing）
AI 训练集常包含数千万个 4–64 KiB 小文件，若每个对象单独建一个 FStore Blob，会给 `FMeta` 带来巨大元数据压力。

`fos-data` 为每个挂载的 Pool 内置 **`poolPacker`**：
1. 当 `PUT Object` 大小 `<= 64 KiB`（且未设置 `X-Fos-No-Pack: 1`），网关自动携带 `pack=1`。
2. `poolPacker` 将 5ms 微批窗口内（或累计达到 2 MiB）并发到达同一 Pool 的小对象合并顺序拼装，一次性写入**单个共享不可变 FStore Blob**。
3. 每个小对象获得独立响应 `{id: packBlobID, pool_id, offset, size, etag, packed: true}`，后续 `GET` 直接按精确 `(offset, size)` 切片读取。

---

## 3. 闭环 Pack Blob 压缩回收（Pack Compaction）
小对象被删除后，不能直接删除仍包含其他存活对象的共享 Pack Blob：
1. 删除 Packed 对象时，`fos-meta` 在 `fos/gc/blobs/pack/{pool}/{blobID}/{off}-{len}` 记录死字节，而不是直接删 Blob。
2. `fos-gc` 的 `RunPackCompactionOnce`（`POST /v1/compaction/run-once`）在 **P3 后台优先级**下：
   - 聚合每个 Pack Blob 的累计死字节；
   - 通过 `fos-meta GET /v1/objects-by-blob?blob_id=...` 找出该 Pack Blob 中所有仍存活的对象；
   - 通过 `fos-data POST /v1/blobs/copy`（`X-Fos-Priority: p3`）将存活对象拷贝写入新 Blob；
   - 调用 `fos-meta POST /v1/objects/rewrite-extents` 按 `ETag` CAS 原子切换存活对象的 Extent；
   - 物理删除旧碎片 Pack Blob 并 Ack 所有死字节 GC 记录，完成空间彻底回收。
