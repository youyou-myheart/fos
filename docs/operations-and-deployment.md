# `fos` 运维管控与云原生部署指南

## 1. `fosctl` 统一管理 CLI
编译：`go build -o ./bin/fosctl ./cmd/fosctl`（已集成至 `Makefile`）。

常用命令示例（支持 `FOS_INTERNAL_TOKEN` 与 `--meta/--data/--gc/--rebalancer` 覆盖地址）：
```bash
# 集群与多 Pool 管理
fosctl cluster add --id=c1 --region=cn-beijing --fmaster=http://10.0.0.1:18080 --token=secret
fosctl cluster list
fosctl pool add --id=c1-ec42 --cluster=c1 --class=GLACIER_EC --ec=4+2 --weight=100
fosctl pool mount --id=c1-ec42 --backend=fstore --master=10.0.0.1:18000 --fstore-pool=ec-pool
fosctl pool stats

# Bucket 配额与 IAM
fosctl quota set --bucket=ai-lake --max-bytes=1099511627776 --max-objects=10000000
fosctl iam create-key --ak=AKIA_USER --sk=SECRET --tenant=team-a --roles=read,write
fosctl iam invalidate --ak=AKIA_USER

# QoS 动态热调
fosctl qos get --service=data
fosctl qos set --service=data --max-concurrent=128 --max-bg=8 --fg-yield=16 --bg-bps=52428800

# 后台 GC / Pack Compaction / Rebalance
fosctl gc run
fosctl gc compact
fosctl gc lifecycle
fosctl rebalance plan
fosctl rebalance execute
```

---

## 2. Docker Compose 与 Kubernetes Helm 部署
- **Docker Compose**：`docker compose -f deploy/docker-compose.yml up --build`
- **Kubernetes Helm Chart**：位于 `deploy/helm/fos/`
  - 包含 6 个微服务 Deployment、健康探针、Prometheus 采集注解及 `FOS_INTERNAL_TOKEN` 环境变量。
  - 为无状态高吞吐层 `fos-gateway` 与 `fos-data` 内置 **HPA（HorizontalPodAutoscaler）**（默认 2..16 副本，按 CPU 70% 自动扩缩）。
  ```bash
  helm upgrade --install fos ./deploy/helm/fos \
    --set fstore.master=fmaster.fstore.svc:18000 \
    --set fstore.pool=fos-pool \
    --set internalToken=your-strong-secret
  ```

---

## 3. 监控大盘与告警规则
- **Grafana Dashboard**：导入 `deploy/grafana/fos-dashboard.json`，覆盖 S3 QPS、读写吞吐、QoS P0–P3 并发与限流、小对象 Packing、GC/Compaction 与容量倾斜。
- **Prometheus Alerts**：加载 `deploy/prometheus/alerts.yml`，内置容量倾斜超限（`FosPoolCapacityHigh`）、后台重度限流（`FosQoSBackgroundThrottledHeavy`）与 IAM 鉴权拒绝突刺（`FosIAMAuthDeniedSpike`）告警规则。
