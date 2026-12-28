"""Offline regression tests. No public DNS, feed downloads or OS DNS changes."""

import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "ogk-agent")]
from service.dns_proxy import FAMILY_SERVERS, LocalDNSProxy
from service.domain_feeds import DomainFeeds, parse_feed

from shared.web_policy import approved_host


class WebFilterTests(unittest.TestCase):
    def setUp(self):
        self.block = Mock()
        self.warn = Mock()
        self.proxy = LocalDNSProxy(on_domain_blocked=self.block, on_domain_warning=self.warn)

    def query(self, domain, kind="A"):
        client = Mock()
        packet = DNSRecord.question(domain, kind)
        self.proxy._handle_dns_Packet(packet.pack(), ("127.0.0.1", 52001), client)
        client.sendto.assert_called_once()
        answer = DNSRecord.parse(client.sendto.call_args.args[0])
        self.assertEqual(answer.header.id, packet.header.id)
        return answer

    def test_strict_and_exceptions(self):
        self.proxy.configure_web_filter({"strict": True, "allowlist": ["sub.example.org"]})
        self.proxy.update_blocklist(["example.org", "edu.vn", "tongdai111.vn"])
        for name in [
            "tongdai111.vn",
            "www.tongdai111.vn",
            "sub.example.org.",
            "a.edu.vn",
            "b.gov.vn",
        ]:
            self.assertFalse(self.proxy._is_domain_blocked(name))
        for name in ["fakeedu.vn", "example.org", "a.sub.example.org", "www.new.example"]:
            self.assertTrue(self.proxy._is_domain_blocked(name))
        self.assertEqual(self.query("new.example", "AAAA").rr, [])
        self.assertIn("nghiêm ngặt", self.block.call_args.args[1])

    def test_group_switches_and_domain_boundaries(self):
        self.proxy.feeds.domains["gambling"] = {"blocked.example"}
        self.assertFalse(self.proxy._is_domain_blocked("blocked.example"))
        self.proxy.configure_web_filter({"gambling": True})
        self.assertFalse(self.proxy._is_domain_blocked("notblocked.example"))
        self.assertEqual(str(self.query("a.blocked.example").rr[0].rdata), "0.0.0.0")
        self.query("b.blocked.example")
        self.block.assert_called_once()
        self.assertIn("cờ bạc", self.block.call_args.args[1])

    def test_model_is_opt_in(self):
        self.assertFalse(self.proxy._is_domain_blocked("casino-jackpot.example"))
        self.proxy.configure_web_filter({"ai": True, "gambling": True})
        self.assertFalse(self.proxy._is_domain_blocked("adult-xxx.example"))
        self.assertFalse(self.proxy._is_domain_blocked("science-school.example"))
        self.assertEqual(self.proxy._decision("casino.example")[0], "warn")
        self.assertTrue(self.proxy._is_domain_blocked("casino-jackpot.example"))
        self.proxy.configure_web_filter({"ai": True, "adult": True, "threats": True})
        self.assertTrue(self.proxy._is_domain_blocked("adult-xxx.example"))
        self.assertTrue(self.proxy._is_domain_blocked("claim-prize.example"))

    @patch("service.dns_proxy.socket.socket")
    def test_family_both_servers_fail(self, socket):
        self.proxy.configure_web_filter({"family_dns": True})
        upstream = socket.return_value.__enter__.return_value
        upstream.recv.side_effect = TimeoutError()
        self.assertEqual(self.query("new.example").header.rcode, RCODE.SERVFAIL)
        self.assertEqual([c.args[0] for c in upstream.connect.call_args_list], list(FAMILY_SERVERS))

    @patch("service.dns_proxy.socket.socket")
    def test_family_sinkhole_warn_and_bypass(self, socket):
        self.proxy.configure_web_filter(
            {"family_dns": True, "ai": True, "gambling": True, "allowlist": ["allowed.example"]}
        )
        upstream = socket.return_value.__enter__.return_value

        def answer(_size):
            request = DNSRecord.parse(upstream.send.call_args.args[0])
            result = request.reply()
            if request.q.qtype == QTYPE.AAAA:
                result.add_answer(RR(request.q.qname, QTYPE.AAAA, rdata=AAAA("::")))
            else:
                result.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("192.0.2.1")))
            return result.pack()

        upstream.recv.side_effect = answer
        self.query("new.example", "AAAA")
        self.assertIn("Cloudflare", self.block.call_args.args[1])
        self.assertEqual(str(self.query("casino.example").rr[0].rdata), "192.0.2.1")
        self.warn.assert_called_once()
        for name in ("allowed.example", "school.edu.vn", "tongdai111.vn"):
            self.query(name)
            self.assertEqual(upstream.connect.call_args.args[0], ("8.8.8.8", 53))
        self.assertEqual(str(self.query("google.com").rr[0].rdata), "216.239.38.120")

    def test_last_good_cache_and_invalid_sources(self):
        data = ("# comment\n" + "".join(f"domain{i}.example\n" for i in range(1100))).encode()
        with tempfile.TemporaryDirectory() as directory:
            feeds = DomainFeeds(directory)
            with patch("service.domain_feeds.download", return_value=data):
                feeds.refresh("adult")
            with patch("service.domain_feeds.download", return_value=b"<html>failure</html>"):
                with self.assertRaises(ValueError):
                    feeds.refresh("adult")
            restarted = DomainFeeds(directory)
            restarted.load_cache()
            self.assertEqual(restarted.domains["adult"], parse_feed(data))
            restarted.configure({"auto_update": True, "adult": True})
            self.assertEqual(restarted._enabled, ("adult",))
            restarted.configure({"auto_update": True, "adult": True, "strict": True})
            self.assertFalse(restarted._enabled)

    def test_approvals_are_hosts_only(self):
        self.assertEqual(approved_host("Blog.Example."), "blog.example")
        for bad in ["notepad.exe", "https://abc.com", "*.com", "127.0.0.1", "a@b.com", "abc..com"]:
            self.assertFalse(approved_host(bad))

    def test_loopback_proxy_with_fake_resolver(self):
        # Two ephemeral ports, no changes to the operating system resolver.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver:
            resolver.bind(("127.0.0.1", 0))
            resolver.settimeout(2)
            proxy = LocalDNSProxy(
                listen_port=0, upstream_dns="127.0.0.1", upstream_port=resolver.getsockname()[1]
            )
            proxy.configure_web_filter({"ai": True, "gambling": True})
            worker = threading.Thread(target=proxy.start_background, daemon=True)
            worker.start()
            try:
                for _ in range(100):
                    if proxy.listen_port:
                        break
                    time.sleep(0.01)
                port = proxy.listen_port
                packet = DNSRecord.question("casino-jackpot.example")
                response = DNSRecord.parse(packet.send("127.0.0.1", port, timeout=2))
                self.assertEqual(str(response.rr[0].rdata), "0.0.0.0")
                proxy.configure_web_filter(
                    {"strict": True, "allowlist": ["casino-jackpot.example"]}
                )

                def serve():
                    raw, client = resolver.recvfrom(4096)
                    question = DNSRecord.parse(raw)
                    response = question.reply()
                    response.add_answer(RR(question.q.qname, QTYPE.A, rdata=A("192.0.2.2")))
                    resolver.sendto(response.pack(), client)

                responder = threading.Thread(target=serve, daemon=True)
                responder.start()
                response = DNSRecord.parse(packet.send("127.0.0.1", port, timeout=2))
                self.assertEqual(str(response.rr[0].rdata), "192.0.2.2")
                responder.join(2)
            finally:
                proxy.stop()
                worker.join(1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
