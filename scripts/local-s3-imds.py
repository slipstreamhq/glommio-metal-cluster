#!/usr/bin/env python3
"""Self-contained local cluster infrastructure daemon for rootless QEMU/KVM
testing (`unshare -r -n` bridge `br0` with `10.0.42.1/24` + `169.254.169.254/32`).

Provides four services inside one zero-dependency Python 3 process so the exact
same bare-metal UEFI binary boots identically in QEMU/KVM and on AWS EC2 Nitro:
  1. RFC 2131 UDP DHCPv4 server (`br0:67`): maps MAC `52:54:00:42:00:0N` -> `10.0.42.(10+N)`
  2. EC2 IMDSv2 HTTP server (`169.254.169.254:80`): `/latest/api/token`,
     per-node `/latest/user-data`, `/latest/meta-data/placement/availability-zone`,
     and `/latest/meta-data/iam/security-credentials/metal-cluster-role`
  3. S3-compatible HTTP object store (`10.0.42.1:9000`): PUT, GET, HEAD, DELETE,
     and `ListObjectsV2` XML (`encoding-type=url`)
  4. Optional chaos/lifecycle control server (`127.0.0.1:19090`): `POST /kill/<id>`,
     `POST /spawn/<id>`, `POST /partition/<id>`, `POST /heal/<id>`, `POST /s3-fault/<mode>`,
     and `GET /s3-fault/stats` for the observer UI and bare-metal Jepsen chaos tests
"""

import argparse
import datetime
import hashlib
import http.server
import json
import os
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import xml.sax.saxutils as xmlutils

BRIDGE_IP = "10.0.42.1"
NETMASK = "255.255.255.0"
IMDS_IP = "169.254.169.254"
IMDS_TOKEN = "imds-v2-local-metal-token"
DHCP_MAGIC = b"\x63\x82\x53\x63"


def ip_bytes(ip: str) -> bytes:
    return socket.inet_aton(ip)


def run_dhcp_server(bridge_iface: str) -> None:
    """Minimal RFC 2131 UDP DHCPv4 server assigning 10.0.42.(10+N) from MAC last byte."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, 25, bridge_iface.encode() + b"\x00")
    except OSError as exc:
        print(f"[dhcp] warning: SO_BINDTODEVICE({bridge_iface}) failed: {exc}", flush=True)
    sock.bind(("0.0.0.0", 67))
    print(f"[dhcp] listening on {bridge_iface}:67 (10.0.42.11..99/24 gw={BRIDGE_IP})", flush=True)

    while True:
        try:
            data, _ = sock.recvfrom(1500)
        except OSError:
            break
        if len(data) < 240 or data[0] != 1 or data[236:240] != DHCP_MAGIC:
            continue
        xid = data[4:8]
        flags = data[10:12]
        chaddr = data[28:44]
        mac = chaddr[:6]

        # Parse DHCP option 53 (Message Type).
        msg_type = None
        i = 240
        while i < len(data):
            opt = data[i]
            if opt == 255:
                break
            if opt == 0:
                i += 1
                continue
            if i + 1 >= len(data):
                break
            olen = data[i + 1]
            val = data[i + 2 : i + 2 + olen]
            if opt == 53 and olen == 1:
                msg_type = val[0]
            i += 2 + olen

        if msg_type == 1:
            reply_type = 2  # DHCPOFFER
        elif msg_type == 3:
            reply_type = 5  # DHCPACK
        else:
            continue

        node_num = mac[5] if 1 <= mac[5] <= 80 else 1
        yiaddr = f"10.0.42.{10 + node_num}"

        resp = bytearray(236)
        resp[0] = 2  # BOOTREPLY
        resp[1] = 1  # Ethernet
        resp[2] = 6  # MAC len
        resp[4:8] = xid
        resp[10:12] = flags
        resp[16:20] = ip_bytes(yiaddr)
        resp[20:24] = ip_bytes(BRIDGE_IP)
        resp[28:44] = chaddr

        opts = bytearray(DHCP_MAGIC)
        opts += bytes([53, 1, reply_type])
        opts += bytes([54, 4]) + ip_bytes(BRIDGE_IP)
        opts += bytes([51, 4]) + struct.pack("!I", 86400)
        opts += bytes([1, 4]) + ip_bytes(NETMASK)
        opts += bytes([3, 4]) + ip_bytes(BRIDGE_IP)
        opts += bytes([6, 4]) + ip_bytes(BRIDGE_IP)
        opts += bytes([255])

        pkt = bytes(resp + opts)
        if len(pkt) < 300:
            pkt += b"\x00" * (300 - len(pkt))
        try:
            sock.sendto(pkt, ("255.255.255.255", 68))
            if reply_type == 5:
                mac_s = ":".join(f"{b:02x}" for b in mac)
                print(f"[dhcp] ACK {mac_s} -> {yiaddr}/24", flush=True)
        except OSError as exc:
            print(f"[dhcp] send error: {exc}", flush=True)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        # Skip http.server.HTTPServer's socket.getfqdn() reverse-DNS lookup,
        # which blocks for several seconds inside an isolated unshare -r -n netns.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def make_imds_handler(cfg: argparse.Namespace):
    class ImdsHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: bytes, ctype: str = "text/plain") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                _ = self.rfile.read(length)
            if self.path == "/latest/api/token":
                self._send(200, IMDS_TOKEN.encode())
            else:
                self._send(404, b"not found\n")

        def do_GET(self):
            if self.headers.get("X-aws-ec2-metadata-token") != IMDS_TOKEN:
                self._send(401, b"Unauthorized (IMDSv2 token required)\n")
                return

            peer_ip = self.client_address[0]
            try:
                last_octet = int(peer_ip.split(".")[-1])
                node_id = max(1, last_octet - 10)
            except Exception:
                node_id = 1

            az_suffix = ["a", "b", "c", "d"][(node_id - 1) % 4]
            az = f"local-az-{az_suffix}"

            if self.path == "/latest/user-data":
                extra = ""
                for line in getattr(cfg, "extra_user_data", []) or []:
                    extra += f"{line}\n"
                if getattr(cfg, "s3_discovery", False):
                    discovery_block = (
                        f"discovery_mode=s3-manifest\n"
                        f"bootstrap_expect={cfg.bootstrap_expect}\n"
                        f"discovery_ttl_ms=15000\n"
                    )
                else:
                    discovery_block = (
                        f"initial_voters={cfg.initial_voters}\n"
                        f"seeds=1@10.0.42.11:7946,2@10.0.42.12:7946,3@10.0.42.13:7946\n"
                    )
                user_data = (
                    f"cluster={cfg.cluster_name}\n"
                    f"node_id={node_id}\n"
                    f"az={az}\n"
                    f"num_tablets={cfg.num_tablets}\n"
                    f"{discovery_block}"
                    f"admin_mode={cfg.admin_mode}\n"
                    f"admin_port={cfg.admin_port}\n"
                    f"admin_prefix={cfg.admin_prefix}\n"
                    f"quarantine_grace_ms={cfg.quarantine_grace_ms}\n"
                    f"s3_checkpoint_interval_ms={cfg.s3_checkpoint_interval_ms}\n"
                    f"s3_endpoint=http://{BRIDGE_IP}:{cfg.s3_port}\n"
                    f"s3_bucket={cfg.s3_bucket}\n"
                    f"s3_region={cfg.s3_region}\n"
                    f"s3_path_style=true\n"
                    f"{extra}"
                )
                print(f"[imds] served user-data to {peer_ip} (node_id={node_id}, az={az})", flush=True)
                self._send(200, user_data.encode())
            elif self.path == "/latest/meta-data/placement/availability-zone":
                self._send(200, az.encode())
            elif self.path == "/latest/meta-data/iam/security-credentials/":
                self._send(200, b"metal-cluster-role\n")
            elif self.path == "/latest/meta-data/iam/security-credentials/metal-cluster-role":
                exp = (
                    datetime.datetime.now(datetime.timezone.utc)
                    + datetime.timedelta(hours=6)
                ).strftime("%Y-%m-%dT%H:%M:%SZ")
                payload = json.dumps(
                    {
                        "Code": "Success",
                        "Type": "AWS-HMAC",
                        "AccessKeyId": "LOCALMETALACCESS0001",
                        "SecretAccessKey": "local-metal-secret-key-000001",
                        "Token": "local-sts-session-token",
                        "Expiration": exp,
                    }
                ).encode()
                self._send(200, payload, "application/json")
            else:
                self._send(404, b"not found\n")

    return ImdsHandler


def make_s3_handler(data_dir: str, fault_state: dict, fault_lock: threading.Lock):
    lock = threading.Lock()
    os.makedirs(data_dir, exist_ok=True)

    def safe_join(bucket: str, key: str) -> str:
        norm = os.path.normpath(os.path.join(data_dir, bucket, key))
        base = os.path.normpath(os.path.join(data_dir, bucket))
        if not norm.startswith(base + os.sep) and norm != base:
            raise ValueError("path traversal")
        return norm

    class S3Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/octet-stream", etag: str | None = None, head_only: bool = False):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if etag is not None:
                self.send_header("ETag", f'"{etag}"')
            self.send_header("Connection", "close")
            self.end_headers()
            if not head_only and body:
                self.wfile.write(body)

        def _split_bucket_key(self):
            parsed = urllib.parse.urlsplit(self.path)
            raw_path = parsed.path.lstrip("/")
            if "/" in raw_path:
                bucket, raw_key = raw_path.split("/", 1)
                key = urllib.parse.unquote(raw_key)
            else:
                bucket, key = raw_path, ""
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            return bucket, key, qs

        def do_PUT(self):
            bucket, key, _ = self._split_bucket_key()
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            with fault_lock:
                fmode = fault_state["mode"]
                if fmode in ("fail-put", "fail-all") and key:
                    fault_state["injected_put_503s"] += 1
                    print(f"[s3-fault] injected 503 on PUT {bucket}/{key}", flush=True)
                    self._send(
                        503,
                        b"<Error><Code>SlowDown</Code><Message>injected put 503</Message></Error>",
                        "application/xml",
                    )
                    return
            if not bucket:
                self._send(400, b"<Error><Code>InvalidBucketName</Code></Error>", "application/xml")
                return
            if not key:
                os.makedirs(os.path.join(data_dir, bucket), exist_ok=True)
                self._send(200, b"")
                return
            try:
                fpath = safe_join(bucket, key)
            except ValueError:
                self._send(400, b"<Error><Code>InvalidKey</Code></Error>", "application/xml")
                return
            etag = hashlib.md5(body).hexdigest()
            if_none_match = self.headers.get("If-None-Match")
            if_match = self.headers.get("If-Match")
            with lock:
                exists = os.path.isfile(fpath)
                if if_none_match is not None and if_none_match.strip() == "*" and exists:
                    self._send(
                        412,
                        b"<Error><Code>PreconditionFailed</Code><Message>Object already exists</Message></Error>",
                        "application/xml",
                    )
                    return
                if if_match is not None:
                    want = if_match.strip().strip('"')
                    if not exists:
                        self._send(
                            412,
                            b"<Error><Code>PreconditionFailed</Code><Message>Object missing</Message></Error>",
                            "application/xml",
                        )
                        return
                    with open(fpath, "rb") as f:
                        cur_etag = hashlib.md5(f.read()).hexdigest()
                    if cur_etag != want:
                        self._send(
                            412,
                            b"<Error><Code>PreconditionFailed</Code><Message>ETag mismatch</Message></Error>",
                            "application/xml",
                        )
                        return
                os.makedirs(os.path.dirname(fpath), exist_ok=True)
                tmp = fpath + ".tmp"
                with open(tmp, "wb") as f:
                    f.write(body)
                os.replace(tmp, fpath)
            print(f"[s3] PUT {bucket}/{key} ({len(body)} B, etag={etag[:10]})", flush=True)
            self._send(200, b"", etag=etag)

        def do_GET(self):
            bucket, key, qs = self._split_bucket_key()
            if not bucket:
                self._send(404, b"<Error><Code>NoSuchBucket</Code></Error>", "application/xml")
                return
            with fault_lock:
                fmode = fault_state["mode"]
                if fmode in ("fail-get", "fail-all"):
                    fault_state["injected_get_503s"] += 1
                    print(f"[s3-fault] injected 503 on GET {bucket}/{key}", flush=True)
                    self._send(
                        503,
                        b"<Error><Code>SlowDown</Code><Message>injected get 503</Message></Error>",
                        "application/xml",
                    )
                    return
            if not key or "list-type" in qs:
                prefix = qs.get("prefix", [""])[0]
                enc_url = qs.get("encoding-type", [""])[0] == "url"
                bdir = os.path.join(data_dir, bucket)
                items = []
                with lock:
                    if os.path.isdir(bdir):
                        for root, _, files in os.walk(bdir):
                            for fn in files:
                                if fn.endswith(".tmp"):
                                    continue
                                full = os.path.join(root, fn)
                                rel = os.path.relpath(full, bdir).replace(os.sep, "/")
                                if rel.startswith(prefix):
                                    with open(full, "rb") as f:
                                        data = f.read()
                                    items.append((rel, len(data), hashlib.md5(data).hexdigest()))
                items.sort(key=lambda x: x[0])
                out = [
                    '<?xml version="1.0" encoding="UTF-8"?>',
                    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
                    f"<Name>{xmlutils.escape(bucket)}</Name>",
                    f"<Prefix>{xmlutils.escape(prefix)}</Prefix>",
                    f"<KeyCount>{len(items)}</KeyCount>",
                    "<MaxKeys>1000</MaxKeys>",
                    "<IsTruncated>false</IsTruncated>",
                ]
                if enc_url:
                    out.append("<EncodingType>url</EncodingType>")
                for rel, size, etag in items:
                    k_enc = urllib.parse.quote(rel, safe="/-_.~") if enc_url else rel
                    out.append(
                        f"<Contents><Key>{xmlutils.escape(k_enc)}</Key>"
                        f"<Size>{size}</Size><ETag>\"{etag}\"</ETag></Contents>"
                    )
                out.append("</ListBucketResult>")
                xml_bytes = "".join(out).encode()
                self._send(200, xml_bytes, "application/xml")
                return

            try:
                fpath = safe_join(bucket, key)
            except ValueError:
                self._send(400, b"<Error><Code>InvalidKey</Code></Error>", "application/xml")
                return
            with lock:
                if not os.path.isfile(fpath):
                    self._send(404, b"<Error><Code>NoSuchKey</Code></Error>", "application/xml")
                    return
                with open(fpath, "rb") as f:
                    data = f.read()
            with fault_lock:
                if fault_state["mode"] == "corrupt-get" and len(data) > 0:
                    fault_state["injected_corrupts"] += 1
                    mut = bytearray(data)
                    mut[len(mut) // 2] ^= 0xFF
                    data = bytes(mut)
                    print(f"[s3-fault] injected corrupt payload on GET {bucket}/{key}", flush=True)
            etag = hashlib.md5(data).hexdigest()
            print(f"[s3] GET {bucket}/{key} ({len(data)} B)", flush=True)
            self._send(200, data, etag=etag)

        def do_HEAD(self):
            bucket, key, _ = self._split_bucket_key()
            try:
                fpath = safe_join(bucket, key)
            except ValueError:
                self._send(400, b"", head_only=True)
                return
            with lock:
                if not os.path.isfile(fpath):
                    self._send(404, b"", head_only=True)
                    return
                with open(fpath, "rb") as f:
                    data = f.read()
            etag = hashlib.md5(data).hexdigest()
            self._send(200, data, etag=etag, head_only=True)

        def do_DELETE(self):
            bucket, key, _ = self._split_bucket_key()
            try:
                fpath = safe_join(bucket, key)
            except ValueError:
                self._send(400, b"")
                return
            with lock:
                if os.path.isfile(fpath):
                    os.remove(fpath)
            self._send(204, b"")

    return S3Handler


def make_control_handler(work_dir: str, spawn_helper: str, fault_state: dict, fault_lock: threading.Lock):
    pid_dir = os.path.join(work_dir, "pids")
    net_lock = threading.Lock()
    partitioned_nodes: set[int] = set()

    def apply_bridge_partitions() -> tuple[bool, str]:
        """Enforce L2 bridge isolation for partitioned VMs while keeping br0 (host client) reachable."""
        cmds = [
            ["nft", "add", "table", "bridge", "jepsen"],
            [
                "nft",
                "add",
                "chain",
                "bridge",
                "jepsen",
                "forward",
                "{",
                "type",
                "filter",
                "hook",
                "forward",
                "priority",
                "0;",
                "policy",
                "accept;",
                "}",
            ],
            ["nft", "flush", "chain", "bridge", "jepsen", "forward"],
        ]
        for nid in sorted(partitioned_nodes):
            cmds.append(["nft", "add", "rule", "bridge", "jepsen", "forward", "iifname", f"tap{nid}", "drop"])
            cmds.append(["nft", "add", "rule", "bridge", "jepsen", "forward", "oifname", f"tap{nid}", "drop"])
        for cmd in cmds:
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                return False, (res.stderr or res.stdout).strip()
        return True, ""

    def qmp_execute(nid: int, command: str) -> tuple[bool, str]:
        qmp_path = os.path.join(pid_dir, f"node-{nid}.qmp")
        if not os.path.exists(qmp_path):
            return False, f"missing QMP socket {qmp_path}"
        try:
            qs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qs.settimeout(3.0)
            qs.connect(qmp_path)
            _ = qs.recv(4096)
            qs.sendall(b'{"execute":"qmp_capabilities"}\n')
            _ = qs.recv(4096)
            qs.sendall((json.dumps({"execute": command}) + "\n").encode())
            reply = qs.recv(4096).decode(errors="replace")
            qs.close()
            if '"error"' in reply:
                return False, reply.strip()
            return True, reply.strip()
        except OSError as exc:
            return False, str(exc)

    class ControlHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, obj: dict):
            body = (json.dumps(obj) + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.rstrip("/")
            if path == "/s3-fault/stats":
                with fault_lock:
                    snap = dict(fault_state)
                self._send(200, snap)
            elif path == "/partition/status":
                with net_lock:
                    self._send(200, {"partitioned": sorted(partitioned_nodes)})
            else:
                self._send(404, {"error": "unknown control GET route"})

        def do_POST(self):
            parts = self.path.strip("/").split("/")
            if len(parts) == 2 and parts[0] == "s3-fault":
                mode = parts[1]
                if mode not in ("none", "fail-get", "fail-put", "corrupt-get", "fail-all"):
                    self._send(400, {"error": f"invalid s3-fault mode: {mode}"})
                    return
                with fault_lock:
                    fault_state["mode"] = mode
                    snap = dict(fault_state)
                print(f"[control] s3-fault mode -> {mode}", flush=True)
                self._send(200, {"ok": True, **snap})
                return

            if len(parts) == 2 and parts[0] == "heal" and parts[1] == "all":
                with net_lock:
                    partitioned_nodes.clear()
                    ok, err = apply_bridge_partitions()
                if ok:
                    print("[control] healed ALL L2 bridge partitions", flush=True)
                    self._send(200, {"ok": True, "action": "heal", "partitioned": []})
                else:
                    self._send(500, {"error": err})
                return

            if len(parts) != 2 or not parts[1].isdigit():
                self._send(400, {"error": "expected /kill/<id>, /spawn/<id>, /partition/<id>, /heal/<id>, or /s3-fault/<mode>"})
                return
            action, nid = parts[0], int(parts[1])
            if not (1 <= nid <= 16):
                self._send(400, {"error": "node id out of range 1..16"})
                return
            pid_file = os.path.join(pid_dir, f"node-{nid}.pid")

            if action == "partition":
                with net_lock:
                    partitioned_nodes.add(nid)
                    ok, err = apply_bridge_partitions()
                    cur = sorted(partitioned_nodes)
                if ok:
                    print(f"[control] L2 bridge PARTITIONED node-{nid} (tap{nid} isolated from peers)", flush=True)
                    self._send(200, {"ok": True, "action": "partition", "node_id": nid, "partitioned": cur})
                else:
                    self._send(500, {"error": err})
            elif action == "heal":
                with net_lock:
                    partitioned_nodes.discard(nid)
                    ok, err = apply_bridge_partitions()
                    cur = sorted(partitioned_nodes)
                if ok:
                    print(f"[control] L2 bridge HEALED node-{nid}", flush=True)
                    self._send(200, {"ok": True, "action": "heal", "node_id": nid, "partitioned": cur})
                else:
                    self._send(500, {"error": err})
            elif action == "pause":
                ok, detail = qmp_execute(nid, "stop")
                if ok:
                    print(f"[control] QMP STOP (vCPU freeze) node-{nid}", flush=True)
                    self._send(200, {"ok": True, "action": "pause", "node_id": nid})
                else:
                    self._send(500, {"error": detail})
            elif action == "resume":
                ok, detail = qmp_execute(nid, "cont")
                if ok:
                    print(f"[control] QMP CONT (vCPU resume) node-{nid}", flush=True)
                    self._send(200, {"ok": True, "action": "resume", "node_id": nid})
                else:
                    self._send(500, {"error": detail})
            elif action == "kill":
                if os.path.isfile(pid_file):
                    try:
                        pid = int(open(pid_file).read().strip())
                        os.kill(pid, signal.SIGKILL)
                        print(f"[control] SIGKILL node-{nid} (pid={pid})", flush=True)
                        self._send(200, {"ok": True, "action": "kill", "node_id": nid, "pid": pid})
                        return
                    except ProcessLookupError:
                        pass
                self._send(200, {"ok": True, "action": "kill", "node_id": nid, "already_stopped": True})
            elif action in ("spawn", "restart"):
                if os.path.isfile(pid_file):
                    try:
                        pid = int(open(pid_file).read().strip())
                        os.kill(pid, signal.SIGKILL)
                        time.sleep(0.15)
                    except ProcessLookupError:
                        pass
                res = subprocess.run([spawn_helper, str(nid)], capture_output=True, text=True)
                if res.returncode == 0:
                    print(f"[control] spawned node-{nid}", flush=True)
                    self._send(200, {"ok": True, "action": action, "node_id": nid})
                else:
                    self._send(500, {"error": res.stderr.strip() or res.stdout.strip()})
            else:
                self._send(404, {"error": "unknown control action"})

    return ControlHandler


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--work-dir", required=True)
    p.add_argument("--bridge", default="br0")
    p.add_argument("--cluster-name", default="metal-demo")
    p.add_argument("--num-tablets", type=int, default=16)
    p.add_argument("--initial-voters", default="1,2,3")
    p.add_argument("--admin-mode", default="dedicated")
    p.add_argument("--admin-port", type=int, default=9644)
    p.add_argument("--admin-prefix", default="/_glommio")
    p.add_argument("--quarantine-grace-ms", type=int, default=2000)
    p.add_argument("--s3-checkpoint-interval-ms", type=int, default=3000)
    p.add_argument("--s3-port", type=int, default=9000)
    p.add_argument("--s3-bucket", default="metal-cluster")
    p.add_argument("--s3-region", default="eu-north-1")
    p.add_argument("--control-port", type=int, default=0)
    p.add_argument("--spawn-helper", default="")
    p.add_argument("--s3-dir", default="")
    p.add_argument("--s3-discovery", action="store_true")
    p.add_argument("--bootstrap-expect", type=int, default=3)
    p.add_argument("--extra-user-data", action="append", default=[])
    args = p.parse_args()

    threads = [
        threading.Thread(target=run_dhcp_server, args=(args.bridge,), daemon=True),
    ]

    imds_srv = ThreadingHTTPServer((IMDS_IP, 80), make_imds_handler(args))
    threads.append(threading.Thread(target=imds_srv.serve_forever, daemon=True))
    print(f"[imds] listening on http://{IMDS_IP}:80", flush=True)

    fault_lock = threading.Lock()
    fault_state = {
        "mode": "none",
        "injected_get_503s": 0,
        "injected_put_503s": 0,
        "injected_corrupts": 0,
    }

    s3_dir = args.s3_dir if args.s3_dir else os.path.join(args.work_dir, "s3-data")
    os.makedirs(os.path.join(s3_dir, args.s3_bucket), exist_ok=True)
    s3_srv = ThreadingHTTPServer((BRIDGE_IP, args.s3_port), make_s3_handler(s3_dir, fault_state, fault_lock))
    threads.append(threading.Thread(target=s3_srv.serve_forever, daemon=True))
    print(f"[s3] listening on http://{BRIDGE_IP}:{args.s3_port} (bucket={args.s3_bucket})", flush=True)

    if args.control_port > 0 and args.spawn_helper:
        ctrl_srv = ThreadingHTTPServer(
            ("127.0.0.1", args.control_port),
            make_control_handler(args.work_dir, args.spawn_helper, fault_state, fault_lock),
        )
        threads.append(threading.Thread(target=ctrl_srv.serve_forever, daemon=True))
        print(f"[control] listening on http://127.0.0.1:{args.control_port}", flush=True)

    for t in threads:
        t.start()

    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
