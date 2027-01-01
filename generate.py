"""Build a validated, environment-neutral snapshot. No site credentials needed."""
import datetime as dt
import hashlib
from email.utils import parsedate_to_datetime
import urllib.request
import ipaddress
import json
from pathlib import Path
import re
import subprocess


def require(condition):
    if not condition:
        raise ValueError("Invalid or incomplete source")


def download(url):
    if url.startswith("https://ipv64.net/blocklists/"):
        with urllib.request.urlopen(url, timeout=30) as reply:
            require(reply.status == 200 and reply.headers.get("Last-Modified"))
            stamp = int(parsedate_to_datetime(reply.headers["Last-Modified"]).timestamp())
            body = reply.read(4194305)
            require(len(body) <= 4194304)
        return json.dumps(dict(timestamp=stamp, source=url.split("?")[0],
                               entries=body.decode("ascii").splitlines())) + "\n"
    return subprocess.check_output(["curl", "--proto", "=https", "-fsS", "--max-time", "50",
                                    "--max-filesize", "30000000", url], text=True)


def check_dns(raw, now):
    modified = re.search(r"^# Last modified: (.+) UTC$", raw, re.M)
    declared = re.search(r"^# Number of entries: ([0-9]+)$", raw, re.M)
    require(modified and declared)
    stamp = dt.datetime.strptime(modified[1], "%d %b %Y %H:%M").replace(tzinfo=dt.UTC)
    require(-3600 < now - stamp.timestamp() < 604800)
    names = {line.removeprefix("*.").lower() for line in raw.splitlines()
             if line and not line.startswith("#")}
    require(50000 <= len(names) <= 200000 and len(names) == int(declared[1]))
    domain = re.compile(r"(?:[a-z0-9_][a-z0-9_-]{0,62}\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})")
    require(all(domain.fullmatch(name) and len(name) <= 235 for name in names))
    return sorted(names)


def check_drop(raw, version, now):
    entries = [json.loads(line) for line in raw.splitlines()]
    meta = entries.pop()
    require(meta["type"] == "metadata" and meta["records"] == len(entries)
            and "Spamhaus" in meta["copyright"] and -3600 < now - meta["timestamp"] < 864000)
    require((900 if version == 4 else 40) <= len(entries) <= (3500 if version == 4 else 500))
    nets = {ipaddress.ip_network(row["cidr"]) for row in entries}
    require(len(nets) >= 0.99 * len(entries))
    require(all(n.version == version and n.prefixlen >= (12 if version == 4 else 29)
                and n.is_global and not n.is_multicast for n in nets))
    return [str(n) for n in sorted(nets)]


def check_ipv64(raw, version, now):
    doc = json.loads(raw)
    require(-3600 < now - doc["timestamp"] < 3 * 86400)
    require(doc["source"] == SOURCES[f"ipv64_v{version}"][2])
    entries = doc["entries"]
    require(isinstance(entries, list))
    require((3000 <= len(entries) <= 60000) if version == 4 else (10 <= len(entries) <= 5000))
    nets = {ipaddress.ip_network(line) for line in entries}
    require(len(nets) == len(entries))
    require(all(n.version == version and n.prefixlen >= (24 if version == 4 else 48)
                and n.is_global and not n.is_multicast for n in nets))
    return [str(n) for n in sorted(nets)]


SOURCES = {
    **{f"ipv64_v{v}": (f"ipv64_v{v}.json", f"ipv64_v{v}.txt",
                       f"https://ipv64.net/blocklists/ipv64_blocklist_v{v}_v64.txt") for v in (4, 6)},
    "dns": ("tif.mini.txt", "domains.txt", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini.txt"),
    "ipv4": ("drop_v4.json", "ipv4.txt", "https://www.spamhaus.org/drop/drop_v4.json"),
    "ipv6": ("drop_v6.json", "ipv6.txt", "https://www.spamhaus.org/drop/drop_v6.json"),
}


def timestamp(key, raw):
    if key == "dns":
        stamp = re.search(r"^# Last modified: (.+) UTC$", raw, re.M)
        require(stamp)
        return dt.datetime.strptime(stamp[1], "%d %b %Y %H:%M").replace(tzinfo=dt.UTC).timestamp()
    return int(json.loads(raw.splitlines()[-1])["timestamp"])


def select(key, old, now, fetch=download):
    import time
    minimum = timestamp(key, old) if old else 0
    for attempt in range(3):
        try:
            url = SOURCES[key][2]
            # Some edge caches serve an older revision even after a successful refresh.
            if attempt:
                url += f"?refresh={int(now)//28800}-{attempt}"
            raw = fetch(url)
            stamp = timestamp(key, raw)
            require(stamp >= minimum)
            if key == "dns":
                values = check_dns(raw, now)
            else:
                validator = check_ipv64 if key.startswith("ipv64_") else check_drop
                values = validator(raw, int(key[-1]), now)
            print(key, len(values), "age hours", round((now-stamp)/3600, 1))
            return raw, "\n".join(values)+"\n"
        except (ValueError, KeyError, TypeError, IndexError, subprocess.CalledProcessError, OSError, AttributeError) as exc:
            print(key, "attempt", attempt+1, type(exc).__name__)
            if attempt < 2:
                time.sleep(3 * 2**attempt)
    return None


def build(previous, out, now, fetch=download):
    manifest = (previous / "SHA256SUMS").read_text().splitlines() if previous.exists() else []
    data, warnings = {}, []
    for key, (src, plain, _) in SOURCES.items():
        old = {}
        initial = key.startswith("ipv64_") and not any(
            line.endswith(("  "+src, "  "+plain)) for line in manifest)
        if previous.exists() and not initial:
            for name in (src, plain):
                value = (previous / name).read_bytes()
                require(f"{hashlib.sha256(value).hexdigest()}  {name}" in manifest)
                old[name] = value.decode()
        result = select(key, old.get(src), now, fetch)
        if result is None:
            if not old and not key.startswith("ipv64_"):
                raise ValueError(f"{key}: no valid initial snapshot")
            warnings.append(key)
            print(f"::warning title={key} update rejected::Kept verified previous pair after three failures")
            data.update(old)
        else:
            data[src], data[plain] = result
    out.mkdir(exist_ok=False)
    for name, value in data.items():
        (out / name).write_bytes(value.encode())
    (out / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(value.encode()).hexdigest()}  {name}\n" for name, value in data.items()))
    return warnings


if __name__ == "__main__":
    import os
    warnings = build(Path("previous"), Path("snapshot"), dt.datetime.now(dt.UTC).timestamp())
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("stale="+",".join(warnings), file=out)
