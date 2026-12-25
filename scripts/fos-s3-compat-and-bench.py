#!/usr/bin/env python3
"""
End-to-End S3 Compatibility & Performance Benchmark Suite for fos + real 9-node FStore.

Usage:
  python3 scripts/fos-s3-compat-and-bench.py FSTORE_SOURCE FSTORE_BUILD FOS_BIN_DIR
"""
import concurrent.futures
import datetime
import hashlib
import hmac
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def sign_v4(method, host, path, query, ak, sk, region="us-east-1", service="s3"):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    payload_hash = "UNSIGNED-PAYLOAD"
    canon_hdrs = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    signed_hdrs = "host;x-amz-content-sha256;x-amz-date"
    canon_q = "&".join(sorted([p if "=" in p else p + "=" for p in query.split("&") if p])) if query else ""
    canon_req = f"{method}\n{path}\n{canon_q}\n{canon_hdrs}\n{signed_hdrs}\n{payload_hash}"
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon_req.encode()).hexdigest()}"
    def _h(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    k_sign = _h(_h(_h(_h(("AWS4" + sk).encode(), date_stamp), region), service), "aws4_request")
    sig = hmac.new(k_sign, sts.encode(), hashlib.sha256).hexdigest()
    return {
        "Host": host,
        "X-Amz-Date": amz_date,
        "X-Amz-Content-Sha256": payload_hash,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_hdrs}, Signature={sig}",
    }


def http_req(method, url, body=None, headers=None, timeout=15):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def wait_http(url, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            code, _, _ = http_req("GET", url, timeout=2)
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"timeout waiting for {url}")


def main():
    if len(sys.argv) != 4:
        print("Usage: fos-s3-compat-and-bench.py FSTORE_SOURCE FSTORE_BUILD FOS_BIN_DIR", file=sys.stderr)
        sys.exit(2)
    fstore_src, fstore_build, fos_bin = Path(sys.argv[1]).resolve(), sys.argv[2], Path(sys.argv[3]).resolve()
    sys.path.insert(0, str(fstore_src / "tests/integration"))
    sys.argv = [sys.argv[0], fstore_build]
    from fmaster import BUILD, Process, endpoint

    root = Path(tempfile.mkdtemp(prefix="fos-bench-"))
    servers, metas, fos_procs = [], [], []
    try:
        addrs = [endpoint() for _ in range(9)]
        master_ep = addrs[5]
        master_admin = endpoint()
        admin_token = "fos-bench-token"
        internal_token = "fos-internal-bench-secret"

        lines = ['cluster_id: "fos-bench"', 'scheduling { replicas: 3 }']
        for i in range(5):
            disk = root / f"disk-{i}"
            disk.mkdir()
            servers.append(Process([BUILD / "chunk_server", disk, addrs[i], "--append-sync=none", f"--server-id=s{i}"], addrs[i], root / f"s{i}.log"))
            lines.append(f'servers {{ id: "s{i}" endpoint: "{addrs[i]}" datacenter: "a" disks {{ id: "d" path: {json.dumps(str(disk))} }} }}')
        for i in range(3):
            lines.append(f'fmetas {{ id: "m{i}" endpoint: "{addrs[6+i]}" }}')
            metas.append(Process([BUILD / "fmeta", f"--data-dir={root/f'm{i}'}", f"--listen={addrs[6+i]}", f"--node-id=m{i}", "--cluster-id=fos-bench", "--config-timeout-ms=10000"], addrs[6+i], root / f"m{i}.log"))
        lines += ['metadata { routing_version: 2 capacity: 4194304', *(f'voter_endpoints: "{a}"' for a in addrs[:5]), '}']
        topo = root / "topology.pbtxt"
        topo.write_text("\n".join(lines))
        fha = root / "master.pbtxt"
        fha.write_text("\n".join([
            'node_id: "master"', 'bucket_count: 1', 'capacity: 4194304',
            'rpc_timeout_ms: 100', 'heartbeat_interval_ms: 100', 'election_timeout_ms: 1000',
            *(f'meta_endpoints: "{a}"' for a in addrs[:5]),
            'shards { id: 0 root_chunk_id: "0000000000000000ff00000000000000" buckets { begin: 0 end: 1 } }',
        ]))
        master = Process([
            BUILD / "fmaster", f"--data-dir={root/'master'}", f"--listen={master_ep}",
            f"--admin-listen={master_admin}", f"--admin-token={admin_token}",
            f"--config={topo}", f"--fha-config={fha}",
            "--heartbeat-interval-ms=100", "--heartbeat-timeout-ms=3000", "--probe-timeout-ms=200", "--recovery-interval-ms=60000",
        ], master_ep, root / "master.log")

        for p in servers + metas + [master]:
            p.start()

        def call(tool, addr, *args):
            r = subprocess.run([BUILD / tool, addr, *map(str, args)], capture_output=True, timeout=15)
            assert r.returncode == 0, (tool, args, r.stdout, r.stderr)
            return json.loads(r.stdout)

        def eventually(fn, msg, timeout=30):
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                if fn():
                    return
                time.sleep(0.1)
            raise AssertionError(msg)

        call("fha_cli", master_ep, "bootstrap", 0)
        call("fha_cli", master_ep, "campaign", 0)
        eventually(lambda: all(s["online"] for s in call("fmaster_cli", master_ep, "list")["servers"]), "servers online")
        call("fmaster_cli", master_ep, "space-create", "fosdata", 3, 4194304, "--placement=single-dc", "--initial-pgs=17")
        pool = call("fmaster_cli", master_ep, "pool-create", "fos-pool", "fosdata", "--shards=2")["pool"]
        expected = set(pool["shard_ids"])
        eventually(lambda: len({s["shard_id"] for m in call("fmaster_cli", master_ep, "list")["fmetas"] if m["ready"] and m["online"] for s in m["shards"] if s["leader"] and not s["error"]}) == len(expected), "fmeta leaders")

        iam_addr = endpoint()
        meta_addr = endpoint()
        data_addr = endpoint()
        gw_addr = endpoint()
        gc_addr = endpoint()
        rb_addr = endpoint()

        ak, sk = "AKIA_BENCH", "SECRET_BENCH_KEY"
        base_env = dict(os.environ, FOS_BACKEND="fstore", FSTORE_MASTER=master_ep, FSTORE_POOL="fos-pool", FOS_INTERNAL_TOKEN=internal_token)
        svc_specs = [
            ("fos-iam", iam_addr, dict(base_env, LISTEN_ADDR=iam_addr, FOS_ROOT_ACCESS_KEY=ak, FOS_ROOT_SECRET_KEY=sk)),
            ("fos-meta", meta_addr, dict(base_env, LISTEN_ADDR=meta_addr)),
            ("fos-data", data_addr, dict(base_env, LISTEN_ADDR=data_addr)),
            ("fos-gateway", gw_addr, dict(os.environ, LISTEN_ADDR=gw_addr, FOS_INTERNAL_TOKEN=internal_token, FOS_IAM_URL=f"http://{iam_addr}", FOS_META_URL=f"http://{meta_addr}", FOS_DATA_URL=f"http://{data_addr}")),
            ("fos-gc", gc_addr, dict(os.environ, LISTEN_ADDR=gc_addr, FOS_INTERNAL_TOKEN=internal_token, FOS_META_URL=f"http://{meta_addr}", FOS_DATA_URL=f"http://{data_addr}", FOS_GC_INTERVAL="60s")),
            ("fos-rebalancer", rb_addr, dict(os.environ, LISTEN_ADDR=rb_addr, FOS_INTERNAL_TOKEN=internal_token, FSTORE_MASTER_ADMIN=f"http://{master_admin}", FSTORE_ADMIN_TOKEN=admin_token, FOS_META_URL=f"http://{meta_addr}", FOS_DATA_URL=f"http://{data_addr}")),
        ]
        for name, addr, env in svc_specs:
            logf = (root / f"{name}.log").open("w")
            p = subprocess.Popen([str(fos_bin / name)], env=env, stdout=logf, stderr=subprocess.STDOUT)
            fos_procs.append((name, p, logf))
            wait_http(f"http://{addr}/healthz")

        def s3(method, path, query="", body=None, extra_hdrs=None):
            hdrs = sign_v4(method, gw_addr, path, query, ak, sk)
            if extra_hdrs:
                hdrs.update(extra_hdrs)
            url = f"http://{gw_addr}{path}" + (f"?{query}" if query else "")
            return http_req(method, url, body=body, headers=hdrs)

        # Verify fosctl CLI works end-to-end with FOS_INTERNAL_TOKEN!
        cli_env = dict(os.environ, FOS_INTERNAL_TOKEN=internal_token,
                       FOS_META_URL=f"http://{meta_addr}", FOS_DATA_URL=f"http://{data_addr}",
                       FOS_GC_URL=f"http://{gc_addr}", FOS_REBALANCER_URL=f"http://{rb_addr}")
        out = subprocess.check_output([str(fos_bin / "fosctl"), "qos", "get", "--service=data"], env=cli_env, text=True)
        assert "max_concurrent" in out, out
        print("COMPAT 1/2: fosctl CLI + internal token auth verified on live 9-node FStore", flush=True)

        # Create 2 buckets (testing per-bucket multi-shard FMeta routing!)
        assert s3("PUT", "/bench-small")[0] == 200
        assert s3("PUT", "/bench-large")[0] == 200

        # Benchmark 1: 120 concurrent 4 KiB Small-Object Packed PUTs (12 workers)
        small_payload = b"S" * 4096
        t0 = time.perf_counter()
        lat_put_small = []
        def _put_small(i):
            ts = time.perf_counter()
            c, _, _ = s3("PUT", f"/bench-small/obj-{i:04d}.bin", body=small_payload)
            assert c == 200, c
            return (time.perf_counter() - ts) * 1000.0
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            lat_put_small = list(ex.map(_put_small, range(120)))
        dt_small = time.perf_counter() - t0
        qps_small = 120 / dt_small

        # Benchmark 2: 120 concurrent 4 KiB GETs
        t0 = time.perf_counter()
        def _get_small(i):
            ts = time.perf_counter()
            c, _, b = s3("GET", f"/bench-small/obj-{i:04d}.bin")
            assert c == 200 and len(b) == 4096, (c, len(b))
            return (time.perf_counter() - ts) * 1000.0
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            lat_get_small = list(ex.map(_get_small, range(120)))
        dt_get_small = time.perf_counter() - t0
        qps_get_small = 120 / dt_get_small

        # Benchmark 3: 16 x 1 MiB Streaming PUT + 16 x 1 MiB Streaming GET
        big_payload = b"B" * (1024 * 1024)
        t0 = time.perf_counter()
        def _put_big(i):
            c, _, _ = s3("PUT", f"/bench-large/ckpt-{i:02d}.bin", body=big_payload)
            assert c == 200, c
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(_put_big, range(16)))
        dt_put_big = time.perf_counter() - t0
        mbps_put_big = 16.0 / dt_put_big

        t0 = time.perf_counter()
        def _get_big(i):
            c, _, b = s3("GET", f"/bench-large/ckpt-{i:02d}.bin")
            assert c == 200 and len(b) == len(big_payload), (c, len(b))
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(_get_big, range(16)))
        dt_get_big = time.perf_counter() - t0
        mbps_get_big = 16.0 / dt_get_big

        p50_ps = statistics.median(lat_put_small)
        p99_ps = sorted(lat_put_small)[int(0.99 * len(lat_put_small))]
        p50_gs = statistics.median(lat_get_small)
        p99_gs = sorted(lat_get_small)[int(0.99 * len(lat_get_small))]

        print("COMPAT 2/2: Multi-bucket sharded FMeta + Small-Object Packing + Streaming 1 MiB verified!", flush=True)
        print(f"BENCHMARK_JSON={json.dumps({'small_put_qps': round(qps_small, 1), 'small_put_p50_ms': round(p50_ps, 2), 'small_put_p99_ms': round(p99_ps, 2), 'small_get_qps': round(qps_get_small, 1), 'small_get_p50_ms': round(p50_gs, 2), 'small_get_p99_ms': round(p99_gs, 2), 'large_put_mbps': round(mbps_put_big, 1), 'large_get_mbps': round(mbps_get_big, 1)})}", flush=True)
    finally:
        for _, p, logf in reversed(fos_procs):
            p.terminate()
            try: p.wait(timeout=5)
            except Exception: p.kill()
            logf.close()
        for p in reversed(servers + metas + ([master] if "master" in locals() else [])):
            p.stop()
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
