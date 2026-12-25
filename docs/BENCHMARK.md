# `fos` + Real 9-Node `FStore` Benchmark Report

- **Date**: 2026-12-25
- **Topology**: 15 live processes in a single ARM64 Ubuntu 24.04 VM (`8 vCPU / 12 GiB RAM`):
  - **FStore 9-node cluster**: 1 × `fmaster`, 3 × `fmeta` (2-shard pool), 5 × `chunk_server` (`3`-replica Space, `--append-sync=none`)
  - **`fos` 6 microservices (`-tags=fstore`)**: `fos-gateway`, `fos-meta`, `fos-data`, `fos-iam`, `fos-gc`, `fos-rebalancer` with `FOS_INTERNAL_TOKEN` enabled and per-bucket multi-shard FMeta routing.
- **Reproduce**:
  ```bash
  python3 scripts/fos-s3-compat-and-bench.py /path/to/FStore "$HOME/build-fstore" /tmp/fos-bin
  ```

## Measured End-to-End Results (AWS SigV4 + CRC32C/SHA-256 + Full Microservice Chain)

| Workload | Concurrency | Throughput | P50 Latency | P99 Latency |
|---|---:|---:|---:|---:|
| Small-Object Packed PUT (4 KiB) | 12 | **466.4 QPS** | 24.46 ms | 34.42 ms |
| Small-Object GET (4 KiB) | 12 | **3,031.7 QPS** | 3.27 ms | 7.59 ms |
| Large Streaming PUT (1 MiB) | 4 | **87.5 MB/s** (~262.5 MB/s 3× raw) | — | — |
| Large Streaming GET (1 MiB) | 4 | **364.0 MB/s** | — | — |
