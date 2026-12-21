#!/usr/bin/env python3
"""End-to-end verification of all 6 fos microservices compiled with -tags=fstore
connected to a real 9-node FStore cluster (5 chunk_server, 3 fmeta, 1 fmaster)."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET


def sign_v4(method, host, path, query, ak, sk, amz_date="20261221T090000Z"):
    date = amz_date[:8]
    region, service = "us-east-1", "s3"
    payload_hash = "UNSIGNED-PAYLOAD"
    q_parts = sorted((p if "=" in p else p + "=") for p in query.split("&") if p)
    canon_q = "&".join(q_parts)
    canon_hdr = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    signed = "host;x-amz-content-sha256;x-amz-date"
    canon_req = "\n".join([method, path, canon_q, canon_hdr, signed, payload_hash])
    scope = f"{date}/{region}/{service}/aws4_request"
    sts = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canon_req.encode()).hexdigest(),
    ])
    k_date = hmac.new(("AWS4" + sk).encode(), date.encode(), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode(), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode(), hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    sig = hmac.new(k_signing, sts.encode(), hashlib.sha256).hexdigest()
    return {
        "X-Amz-Date": amz_date,
        "X-Amz-Content-Sha256": payload_hash,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}",
    }


def http_req(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def wait_http(url, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            code, _, _ = http_req("GET", url)
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"service at {url} did not become healthy")


def main():
    if len(sys.argv) != 4:
        print("usage: fstore-fos-onebox.py FSTORE_SOURCE FSTORE_BUILD FOS_BIN_DIR", file=sys.stderr)
        sys.exit(2)
    source = Path(sys.argv[1]).resolve()
    fstore_build = sys.argv[2]
    fos_bin = Path(sys.argv[3]).resolve()

    sys.path.insert(0, str(source / "tests/integration"))
    sys.argv = [sys.argv[0], fstore_build]
    from fmaster import BUILD, Process, endpoint

    root = Path(tempfile.mkdtemp(prefix="fos-fstore-onebox-"))
    servers, metas, fos_procs = [], [], []
    try:
        addrs = [endpoint() for _ in range(9)]
        master_admin = endpoint()
        admin_token = "fos-fstore-admin-secret"
        lines = ['cluster_id: "fos-e2e"', 'scheduling { replicas: 3 }']
        for i in range(5):
            disk = root / f"disk-{i}"
            disk.mkdir()
            servers.append(Process([BUILD / "chunk_server", disk, addrs[i], f"--server-id=s{i}"], addrs[i], root / f"s{i}.log"))
            lines.append(f'servers {{ id: "s{i}" endpoint: "{addrs[i]}" datacenter: "a" disks {{ id: "d" path: {json.dumps(str(disk))} }} }}')
        for i in range(3):
            lines.append(f'fmetas {{ id: "m{i}" endpoint: "{addrs[6+i]}" }}')
            metas.append(Process([BUILD / "fmeta", f"--data-dir={root/f'm{i}'}", f"--listen={addrs[6+i]}", f"--node-id=m{i}", "--cluster-id=fos-e2e", "--config-timeout-ms=10000"], addrs[6+i], root / f"m{i}.log"))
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
            BUILD / "fmaster", f"--data-dir={root/'master'}", f"--listen={addrs[5]}",
            f"--admin-listen={master_admin}", f"--admin-token={admin_token}",
            f"--config={topo}", f"--fha-config={fha}",
            "--heartbeat-interval-ms=100", "--heartbeat-timeout-ms=3000", "--probe-timeout-ms=200", "--recovery-interval-ms=60000",
        ], addrs[5], root / "master.log")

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

        call("fha_cli", addrs[5], "bootstrap", 0)
        call("fha_cli", addrs[5], "campaign", 0)
        eventually(lambda: all(s["online"] for s in call("fmaster_cli", addrs[5], "list")["servers"]), "servers online")
        call("fmaster_cli", addrs[5], "space-create", "fosdata", 3, 4194304, "--placement=single-dc", "--initial-pgs=17")
        pool = call("fmaster_cli", addrs[5], "pool-create", "fos", "fosdata", "--shards=2")["pool"]
        expected = set(pool["shard_ids"])
        eventually(lambda: len({s["shard_id"] for m in call("fmaster_cli", addrs[5], "list")["fmetas"] if m["ready"] and m["online"] for s in m["shards"] if s["leader"] and not s["error"]}) == len(expected), "fmeta leaders")
        print("PASS 1/4: 9-node FStore cluster ready for fos", flush=True)

        # Launch all 6 fos microservices wired to the real FStore cluster!
        iam_addr, meta_addr, data_addr, gw_addr, gc_addr, rb_addr = [endpoint() for _ in range(6)]
        ak, sk = "AKIAFOSE2E", "real-fstore-secret-key"
        base_env = dict(os.environ, FOS_BACKEND="fstore", FSTORE_MASTER=addrs[5], FSTORE_POOL="fos")

        svc_specs = [
            ("fos-iam", iam_addr, dict(base_env, LISTEN_ADDR=iam_addr, FOS_ROOT_ACCESS_KEY=ak, FOS_ROOT_SECRET_KEY=sk)),
            ("fos-meta", meta_addr, dict(base_env, LISTEN_ADDR=meta_addr)),
            ("fos-data", data_addr, dict(base_env, LISTEN_ADDR=data_addr)),
            ("fos-gateway", gw_addr, dict(os.environ, LISTEN_ADDR=gw_addr, FOS_IAM_URL=f"http://{iam_addr}", FOS_META_URL=f"http://{meta_addr}", FOS_DATA_URL=f"http://{data_addr}")),
            ("fos-gc", gc_addr, dict(os.environ, LISTEN_ADDR=gc_addr, FOS_META_URL=f"http://{meta_addr}", FOS_DATA_URL=f"http://{data_addr}", FOS_GC_INTERVAL="60s")),
            ("fos-rebalancer", rb_addr, dict(os.environ, LISTEN_ADDR=rb_addr, FSTORE_MASTER_ADMIN=f"http://{master_admin}", FSTORE_ADMIN_TOKEN=admin_token)),
        ]
        for name, addr, env in svc_specs:
            logf = (root / f"{name}.log").open("w")
            p = subprocess.Popen([str(fos_bin / name)], env=env, stdout=logf, stderr=subprocess.STDOUT)
            fos_procs.append((name, p, logf))
            wait_http(f"http://{addr}/healthz")
        print("PASS 2/4: All 6 fos microservices online (-tags=fstore)", flush=True)

        # Signed S3 PutBucket + PutObject + Range GET + Multipart Upload + Cross-Part Range GET!
        def s3(method, path, query="", body=None, extra_hdrs=None):
            hdrs = sign_v4(method, gw_addr, path, query, ak, sk)
            if extra_hdrs:
                hdrs.update(extra_hdrs)
            url = f"http://{gw_addr}{path}" + (f"?{query}" if query else "")
            return http_req(method, url, body=body, headers=hdrs)

        code, _, _ = s3("PUT", "/datasets")
        assert code == 200, f"CreateBucket failed: {code}"

        data_bytes = b"FStore-Object-Storage-E2E-" * 4000  # ~104 KiB real FStore Blob
        code, hdrs, _ = s3("PUT", "/datasets/train/shard-001.bin", body=data_bytes, extra_hdrs={"If-None-Match": "*"})
        assert code == 200, f"PutObject failed: {code}"
        code, _, got = s3("GET", "/datasets/train/shard-001.bin", extra_hdrs={"Range": "bytes=26-51"})
        assert code == 206 and got == b"FStore-Object-Storage-E2E-", (code, got)

        # Multipart Upload on real FStore Blobs -> zero-copy stitch -> cross-part Range GET!
        code, _, body = s3("POST", "/datasets/ckpt/model.bin", query="uploads")
        assert code == 200, code
        upload_id = ET.fromstring(body).find(".//{http://s3.amazonaws.com/doc/2006-03-01/}UploadId").text
        p1, p2 = b"X" * 8192, b"Y" * 8192
        c1, h1, _ = s3("PUT", "/datasets/ckpt/model.bin", query=f"partNumber=1&uploadId={upload_id}", body=p1)
        c2, h2, _ = s3("PUT", "/datasets/ckpt/model.bin", query=f"partNumber=2&uploadId={upload_id}", body=p2)
        assert c1 == 200 and c2 == 200, (c1, c2)
        comp = f"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{h1['Etag']}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{h2['Etag']}</ETag></Part></CompleteMultipartUpload>".encode()
        cc, _, _ = s3("POST", "/datasets/ckpt/model.bin", query=f"uploadId={upload_id}", body=comp)
        assert cc == 200, cc
        code, _, cross = s3("GET", "/datasets/ckpt/model.bin", extra_hdrs={"Range": "bytes=8188-8195"})
        assert code == 206 and cross == b"XXXXYYYY", (code, cross)
        print("PASS 3/4: S3 SigV4 Put/Range/Multipart zero-copy stitch verified on real FStore Blobs", flush=True)

        # Delete -> fos-gc reclaims FStore Blobs -> fos-rebalancer evaluates real FMaster /v1/cluster!
        code, _, _ = s3("DELETE", "/datasets/train/shard-001.bin")
        assert code == 204, code
        code, _, gc_out = http_req("POST", f"http://{gc_addr}/v1/run-once")
        gc_json = json.loads(gc_out)
        assert code == 200 and gc_json["deleted"] >= 1 and gc_json["errors"] == 0, gc_json

        code, _, rb_out = http_req("POST", f"http://{rb_addr}/v1/run-once")
        rb_json = json.loads(rb_out)
        assert code == 200 and len(rb_json["servers"]) == 5, rb_json
        print(f"PASS 4/4: fos-gc reclaimed {gc_json['deleted']} real FStore Blob(s) & fos-rebalancer scraped 5 FServers (skew={rb_json['skew_percent']:.2f}%)", flush=True)
    finally:
        for _, p, logf in reversed(fos_procs):
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
            logf.close()
        for p in reversed(servers + metas + ([master] if "master" in locals() else [])):
            p.stop()
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
