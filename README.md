# Security feed builder

This action validates HaGeZi TIF Mini (GPL-3.0) and the two Spamhaus DROP
feeds independently. Use a private repository with a dedicated published
branch. Pin this action to a reviewed commit. Checkout the caller before
invoking it. Grant contents write only to releases on the default branch.

Each source has three bounded attempts. A rejected download, timestamp
regression or stale source retains the last checksum-verified pair.
Initial seeding requires all three sources. DNS expires after seven days
and DROP after ten. Consumers must check timestamps and apply local
exceptions before installation. The stale output lists retained sources.
A change is published as one commit. No source data belongs in this repo.

Run python3 -m unittest for offline tests. See [HaGeZi](https://github.com/hagezi/dns-blocklists)
and [DROP terms](https://www.spamhaus.org/drop/terms/) before use.

IPv64 v64 IPv4 and IPv6 are independent inputs. The JSON files preserve
source, Last-Modified time and entries. Matching text files contain CIDRs.
Only use these feeds within the scope of [IPv64 access](https://ipv64.net/v64_blocklists).
Reject data older than 72 hours. An unavailable first input produces a
source alert and no pair for that family. Existing sources continue to refresh.

The optional Linux consumer edge.py reads an operator-managed JSON file
at /etc/edge-feed/config.json (repo, interface, trusted CIDRs, tcp and udp
port arrays, smtp boolean), plus a read-only deploy key named reader and
pinned GitHub host keys in github. Run --check before the first installation.
Use --restore at boot and a timer for regular updates. Only the dedicated
inet edge_feed table is replaced. SMTP reception and SSH are excluded from
blocking. Local configuration and state stay outside Git.
