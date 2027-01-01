import unittest
from generate import check_dns, check_drop


class InvalidSources(unittest.TestCase):
    def test_dns(self):
        for raw in ["", "# Last modified: 13 Dec 2026 10:58 UTC\n# Number of entries: 50001\nfoo.test"]:
            with self.assertRaises(ValueError):
                check_dns(raw, 1797859200)

    def test_drop(self):
        for version in (4, 6):
            with self.assertRaises(ValueError):
                check_drop('{"type":"metadata","records":5}', version, 0)


class Isolation(unittest.TestCase):
    def test_partial_update_retry_and_integrity(self):
        import tempfile
        import hashlib
        from pathlib import Path
        from unittest.mock import patch
        import generate as g
        with tempfile.TemporaryDirectory() as tmp, patch("builtins.print"), patch("time.sleep"), patch.object(g, "timestamp", return_value=1), \
                patch.object(g, "check_dns", return_value=["new.example"]), patch.object(g, "check_drop", return_value=["net"]):
            root = Path(tmp)
            prev = root / "previous"
            prev.mkdir()
            manifest = []
            for src, plain, _ in g.SOURCES.values():
                for name in (src, plain):
                    (prev / name).write_bytes(b"old")
                    manifest.append(hashlib.sha256(b"old").hexdigest()+"  "+name)
            (prev / "SHA256SUMS").write_text("\n".join(manifest))
            calls = []
            def fetch(url):
                calls.append(url)
                if "drop_v6" in url or len(calls) == 1:
                    raise ValueError()
                return "new"
            out = root / "result"
            with patch.object(g, "check_ipv64", return_value=["net"]):
                self.assertEqual(g.build(prev, out, 1, fetch), ["ipv6"])
            self.assertEqual(len(calls), 8)
            self.assertNotEqual(calls[-2], calls[-1])
            self.assertIn("?refresh=", calls[1])
            self.assertEqual((out / "ipv6.txt").read_text(), "old")
            self.assertEqual((out / "drop_v6.json").read_text(), "old")
            self.assertEqual((out / "domains.txt").read_text(), "new.example\n")
            self.assertEqual((out / "drop_v4.json").read_text(), "new")
            (prev / "domains.txt").write_text("changed")
            with self.assertRaises(ValueError), patch.object(g, "check_ipv64", return_value=["net"]):
                g.build(prev, root / "broken", 1, fetch)

    def test_regression(self):
        from unittest.mock import patch
        import generate as g
        with patch("time.sleep"), patch.object(g, "timestamp", side_effect=[10, 9, 8, 7]):
            self.assertIsNone(g.select("ipv6", "previous", 11, lambda url: "older"))

    def test_ipv64_limits(self):
        import json
        import generate as g
        values = [f"2606:4700:{i:x}::/64" for i in range(20)]
        def validate(now):
            return g.check_ipv64(json.dumps(dict(timestamp=500, entries=values,
                                                 source=g.SOURCES["ipv64_v6"][2])), 6, now)
        self.assertEqual(len(validate(600)), 20)
        with self.assertRaises(ValueError):
            validate(500000)
        for invalid in ("::/0", "127.0.0.1", "fc00::/64", values[1], "2606:4700::/32"):
            values[0] = invalid
            with self.assertRaises(ValueError):
                validate(600)
