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
