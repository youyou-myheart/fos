# S3 协议兼容、安全鉴权与数据完整性

## 1. S3 REST API 兼容矩阵

| 类别 | 支持的操作 |
|---|---|
| **Service / Bucket** | `ListBuckets`、`CreateBucket`、`HeadBucket`、`DeleteBucket`、`ListObjectsV2`（`prefix` / `delimiter` / `continuation-token` / `max-keys`） |
| **Object** | `PutObject`（`If-None-Match: *`、`If-Match`、`X-Amz-Storage-Class`）、`GetObject`（HTTP 206 `Range` 真流式）、`HeadObject`、`DeleteObject`、`CopyObject` |
| **Multipart Upload** | `CreateMultipartUpload`、`UploadPart`、`CompleteMultipartUpload`（零拷贝 Extent 拼接）、`AbortMultipartUpload` |
| **Versioning** | `PUT/GET /{bucket}?versioning`、`GET /{bucket}?versions`、`GET/HEAD/DELETE /{bucket}/{key}?versionId=...`、`DeleteMarker` |
| **Batch / Lifecycle** | `POST /{bucket}?delete`（批量删）、`PUT/GET/DELETE /{bucket}?lifecycle`（过期/冷热分层/超期 MPU 清理） |
| **合规与配额** | Bucket 配额（`MaxBytes` / `MaxObjects`，超限返回 `507 QuotaExceeded`）、Object Lock WORM（`X-Amz-Object-Lock-Retain-Until-Date`，保留期内拒绝覆盖与删除，返回 `403 AccessDenied`） |

---

## 2. AWS SigV4、Presigned URL 与流式分块验签
实现位于 `internal/sigv4/sigv4.go` 与 `internal/iam/service.go`：
1. **标准 SigV4 Header**：完整解析 `Authorization: AWS4-HMAC-SHA256 Credential=.../aws4_request, SignedHeaders=..., Signature=...` 并常量时间比对签名。
2. **Presigned URL（预签名直传/下载）**：支持 `X-Amz-Algorithm`、`X-Amz-Credential`、`X-Amz-Date`、`X-Amz-Expires`、`X-Amz-SignedHeaders`、`X-Amz-Signature` 查询参数鉴权与有效期校验。
3. **Streaming SigV4 分块传输**：当请求携带 `X-Amz-Content-Sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD` 时，网关自动通过 `ChunkedReader` 边解帧边流式写入 `fos-data`；`NewVerifyingChunkedReader` 支持逐块校验 `AWS4-HMAC-SHA256-PAYLOAD` 链式签名。
4. **IAM TTL LRU 缓存与热吊销**：`fos-iam` 内置 30s TTL 凭证缓存（降低高频 S3 请求对 FMeta KV 的读压力），`POST /v1/keys` 自动失效缓存，并暴露 `POST /v1/cache/invalidate` 供外部 Watch/Notify 秒级吊销 AK/SK。

---

## 3. 端到端数据完整性校验（CRC32C / SHA-256）
- `fos-gateway` 在 `PUT Object` 流式上传过程中通过 `io.TeeReader` 同步计算 **Castagnoli CRC32C** 与 **SHA-256**（零额外内存缓冲）。
- 若客户端提供了 `X-Amz-Checksum-Crc32c` 或 `X-Amz-Checksum-Sha256`，网关在提交元数据前严格比对，不匹配立即返回 `400 BadDigest`。
- 校验和随对象元数据持久化到 `fos-meta`，并在后续 `GET` / `HEAD` 响应头中透传返回。
