#!/usr/bin/python3
"""Read private published data, never execute repository content."""
import argparse
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

ROOT = Path("/etc/edge-feed")
CACHE = Path("/var/lib/edge-feed/last-good.json")
NFT = "/usr/sbin/nft"
TABLE = "edge_feed"
SSH = ("ssh -F /dev/null -i /etc/edge-feed/reader -o IdentitiesOnly=yes -o BatchMode=yes "
       "-o UserKnownHostsFile=/etc/edge-feed/github -o StrictHostKeyChecking=yes")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fetch(repo):
    require(re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", repo), "invalid repository")
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=tmp, timeout=90)
        git("init", "--bare", "--quiet")
        git("-c", "core.sshCommand="+SSH, "fetch", "--quiet", "--depth=1",
            "git@github.com:"+repo+".git", "refs/heads/published")
        manifest = git("show", "FETCH_HEAD:SHA256SUMS").decode().splitlines()
        print("Revision", git("rev-parse", "FETCH_HEAD").decode().strip())
        for v in (4, 6):
            for source in ("ipv64", "drop"):
                key = f"{source}_v{v}"
                try:
                    raw = git("show", f"FETCH_HEAD:{key}.json")
                    require(hashlib.sha256(raw).hexdigest()+f"  {key}.json" in manifest, "checksum")
                    yield key, parse(raw, source, v)
                except (ValueError, KeyError, TypeError, IndexError, subprocess.CalledProcessError) as exc:
                    print("Rejected", key, type(exc).__name__)
                    yield key, None


def parse(raw, source, v):
    if source == "ipv64":
        meta = json.loads(raw)
        entries = meta["entries"]
        require(meta["source"] == f"https://ipv64.net/blocklists/ipv64_blocklist_v{v}_v64.txt", "source")
        low, high, width = (3000, 60000, 24) if v == 4 else (10, 5000, 48)
        expiry = 3
    else:
        rows = [json.loads(line) for line in raw.splitlines()]
        meta = rows.pop()
        require(meta["type"] == "metadata" and meta["records"] == len(rows)
                and "Spamhaus" in meta["copyright"], "metadata")
        entries = [r["cidr"] for r in rows]
        low, high, width = (900, 3500, 12) if v == 4 else (40, 500, 29)
        expiry = 10
    require(-3600 < time.time()-meta["timestamp"] < 86400*expiry, "age")
    require(low <= len(entries) <= high, "count")
    nets = {ip.ip_network(x) for x in entries}
    require(len(nets) >= .99*len(entries) and all(n.version == v and n.is_global
            and not n.is_multicast and n.prefixlen >= width for n in nets), "prefix")
    return dict(timestamp=meta["timestamp"], entries=list(map(str, sorted(nets))))


def render(config, data):
    interface = config["interface"]
    require(re.fullmatch(r"[a-zA-Z0-9_.-]+", interface), "interface")
    trusted = [ip.ip_network(x) for x in config["trusted"]]
    lines = [f"destroy table inet {TABLE}", f"add table inet {TABLE}",
             f"add chain inet {TABLE} ingress {{ type filter hook prerouting priority -110; policy accept; }}"]
    for v, family in ((4, "ip"), (6, "ip6")):
        nets = [ip.ip_network(s) for key in (f"drop_v{v}", f"ipv64_v{v}") for s in data[key]["entries"]]
        require(nets and all(n.version == v and n.is_global and not n.is_multicast for n in nets), "invalid cache")
        nets = list(ip.collapse_addresses(nets))
        print(f"IPv{v}: {len(nets)} prefixes")
        lines += [f"add set inet {TABLE} v{v} {{ type ipv{v}_addr; flags interval; auto-merge; }}",
                  f"add element inet {TABLE} v{v} {{ "+", ".join(map(str, nets))+" }"]
        base = f'add rule inet {TABLE} ingress iifname "{interface}" ct state new {family} saddr '
        allow = [str(n) for n in trusted if n.version == v]
        if allow:
            lines.append(base+"{ "+", ".join(allow)+" } return")
        for protocol in ("tcp", "udp"):
            ports = config[protocol]
            require(all(type(p) is int and 0 < p <= 65535 and p not in (22, 25) for p in ports), "port")
            if ports:
                lines.append(base+f"@v{v} {protocol} dport {{ "+", ".join(map(str, ports))+" } counter drop")
        if config["smtp"]:
            lines.append(base+f"@v{v} tcp dport 25 counter return")
    return "\n".join(lines)+"\n"


def install(config, data, check):
    rules = render(config, data)
    subprocess.run([NFT, "-c", "-f", "-"], input=rules, text=True, check=True)
    if not check:
        subprocess.run([NFT, "-f", "-"], input=rules, text=True, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--restore", action="store_true")
    args = parser.parse_args()
    config = json.loads((ROOT/"config.json").read_text())
    old = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    if args.restore:
        if old:
            install(config, old["sources"], args.check)
        return
    data = old.get("sources", {}).copy()
    failed = []
    for key, candidate in fetch(config["repo"]):
        if candidate is None or candidate["timestamp"] < data.get(key, {}).get("timestamp", 0):
            failed.append(key)
        else:
            data[key] = candidate
    require(len(data) == 4, "Initial deployment requires all four verified feeds")
    state = dict(config=config, sources=data)
    exists = subprocess.run([NFT, "list", "chain", "inet", TABLE, "ingress"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if args.check or old != state or not exists:
        install(config, data, args.check)
        if not args.check:
            tmp = CACHE.with_suffix(".tmp")
            tmp.write_text(json.dumps(state))
            tmp.replace(CACHE)
    else:
        print("unchanged")
    require(not failed, "Retained cached data for "+",".join(failed))


if __name__ == "__main__":
    main()
