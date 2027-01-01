import unittest
import edge


class TestEdge(unittest.TestCase):
    def setUp(self):
        self.config = dict(interface="eth0", tcp=[443], udp=[8080], trusted=["192.0.2.0/24"], smtp=True)
        self.data = {f"{key}_v{v}": dict(entries=[cidr]) for key in ("drop", "ipv64")
                     for v, cidr in [(4, "1.1.1.1"), (6, "2606:4700::1")]}

    def test_scope_and_exception(self):
        s = edge.render(self.config, self.data)
        self.assertEqual(s.count("counter drop"), 4)
        self.assertEqual(s.count("tcp dport 25 counter return"), 2)
        self.assertLess(s.index("192.0.2.0/24"), s.index("counter drop"))
        self.assertNotIn("flush ruleset", s)
        self.assertEqual(s.count("ct state new"), 7)

    def test_protected_ports(self):
        for port in (22, 25, 0, 65536):
            self.config["tcp"] = [port]
            with self.assertRaises(ValueError):
                edge.render(self.config, self.data)
