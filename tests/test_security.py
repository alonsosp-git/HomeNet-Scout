"""Security regression tests for HomeNet Scout (standard library only).

Run:  python -m unittest discover -s tests -v
They start the app's web server on a random local port (no network scan, no internet).
"""
import http.client
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
os.environ["HOMENET_SCOUT_HOME"] = tempfile.mkdtemp(prefix="hns-test-")
spec = importlib.util.spec_from_file_location("hns", HERE / "homenet_scout.py")
hns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hns)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = hns.App(lambda m: None)
        cls.httpd = hns._Server(("127.0.0.1", 0), hns.make_handler(cls.app))
        cls.app.httpd, cls.app.port = cls.httpd, cls.httpd.server_address[1]
        cls.port = cls.app.port
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        # log in once with a one-time code
        url = cls.app.new_login_url()
        code = url.split("code=")[1]
        st, hd, _ = cls.req("GET", "/login?code=" + code)
        assert st == 303, st
        cls.cookie = hd["set-cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    @classmethod
    def req(cls, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=5)
        h = {"Host": host or "127.0.0.1:%d" % cls.port}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        hd = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        return r.status, hd, data

    def authed(self, extra=None):
        h = {"Cookie": self.cookie}
        h.update(extra or {})
        return h

    def post(self, path, obj, token=True, extra=None):
        h = self.authed({"Content-Type": "application/json"})
        if token:
            h["X-HNS-Token"] = self.app.csrf
        h.update(extra or {})
        return self.req("POST", path, json.dumps(obj), h)

    # --- authentication / session (OWASP A01, A07) ---
    def test_page_locked_without_session(self):
        st, hd, body = self.req("GET", "/")
        self.assertEqual(st, 401)
        self.assertNotIn(self.app.csrf.encode(), body)

    def test_api_locked_without_session(self):
        for path in ("/api/status", "/api/monitor", "/api/packets", "/api/pcap", "/report.html"):
            self.assertEqual(self.req("GET", path)[0], 401, path)

    def test_login_code_single_use_and_cookie_flags(self):
        url = self.app.new_login_url()
        code = url.split("code=")[1]
        st, hd, _ = self.req("GET", "/login?code=" + code)
        self.assertEqual(st, 303)
        self.assertIn("HttpOnly", hd["set-cookie"])
        self.assertIn("SameSite=Strict", hd["set-cookie"])
        self.assertEqual(self.req("GET", "/login?code=" + code)[0], 403)      # replay refused
        self.assertEqual(self.req("GET", "/login?code=guess")[0], 403)

    def test_page_with_session_has_strict_csp_and_headers(self):
        st, hd, body = self.req("GET", "/", headers=self.authed())
        self.assertEqual(st, 200)
        csp = hd["content-security-policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'nonce-", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        nonce = csp.split("'nonce-")[1].split("'")[0]
        self.assertIn(('nonce="%s"' % nonce).encode(), body)
        for h, v in (("x-frame-options", "DENY"), ("x-content-type-options", "nosniff"),
                     ("referrer-policy", "no-referrer"), ("cache-control", "no-store")):
            self.assertEqual(hd[h], v)

    # --- CSRF / cross-origin (A01, CWE-352) ---
    def test_post_requires_csrf_token(self):
        self.assertEqual(self.post("/api/cancel", {}, token=False)[0], 403)
        self.assertEqual(self.post("/api/cancel", {}, extra={"X-HNS-Token": "wrong"})[0], 403)
        self.assertEqual(self.post("/api/cancel", {})[0], 200)

    def test_cross_origin_post_refused(self):
        self.assertEqual(self.post("/api/cancel", {}, extra={"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.post("/api/cancel", {}, extra={"Sec-Fetch-Site": "cross-site"})[0], 403)

    def test_dns_rebinding_host_refused(self):
        self.assertEqual(self.req("GET", "/", headers=self.authed(), host="evil.example:%d" % self.port)[0], 403)
        self.assertEqual(self.req("GET", "/api/ping", host="evil.example")[0], 403)

    def test_body_limits_and_content_type(self):
        st, _, _ = self.req("POST", "/api/scan", "x", self.authed({"X-HNS-Token": self.app.csrf,
                                                                    "Content-Type": "application/json",
                                                                    "Content-Length": "999999999"}))
        self.assertEqual(st, 413)
        st, _, _ = self.req("POST", "/api/cancel", "a=b", self.authed({"X-HNS-Token": self.app.csrf,
                                                                      "Content-Type": "application/x-www-form-urlencoded"}))
        self.assertEqual(st, 415)

    # --- input validation (A03, CWE-20) ---
    def test_public_scan_targets_refused(self):
        for net in ("8.8.8.0/24", "1.1.1.1/32", "10.0.0.0/8", "not-a-net", "::1/128"):
            st, _, body = self.post("/api/scan", {"subnet": net})
            self.assertEqual(st, 409, net)
            self.assertFalse(json.loads(body)["ok"])

    def test_analyze_rejects_unknown_ids(self):
        st, _, body = self.post("/api/analyze", {"id": "__import__('os')"})
        self.assertFalse(json.loads(body)["ok"])

    def test_handoff_requires_valid_key(self):
        self.assertEqual(self.req("GET", "/api/handoff?key=x")[0], 403)


class UnitTests(unittest.TestCase):
    def test_egress_guard_blocks_internet(self):
        hns.install_egress_guard()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with self.assertRaises(PermissionError):
            s.connect(("8.8.8.8", 53))
        s.close()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with self.assertRaises(PermissionError):
            u.sendto(b"x", ("1.1.1.1", 53))
        u.close()
        self.assertTrue(hns._dest_allowed("192.168.1.10"))
        self.assertTrue(hns._dest_allowed("224.0.0.251"))
        self.assertFalse(hns._dest_allowed("239.1.2.3"))
        self.assertFalse(hns._dest_allowed("example.com"))

    def test_script_json_cannot_break_out(self):
        out = hns._script_json({"name": "</script><script>alert(1)</script><!--"})
        self.assertNotIn("<", out)
        self.assertNotIn(">", out)
        page = hns.render_page({"devices": [], "x": "</script><img src=x onerror=alert(1)>"})
        self.assertEqual(page.count("</script>"), page.count("<script"))

    def test_static_report_has_csp_meta(self):
        page = hns.render_page(None)
        self.assertIn('http-equiv="Content-Security-Policy"', page)
        self.assertIn("connect-src 'none'", page)

    def test_xml_entities_rejected(self):
        bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>'
        self.assertIsNone(hns.safe_xml(bomb))
        self.assertIsNotNone(hns.safe_xml(b"<root><friendlyName>TV</friendlyName></root>"))

    def test_control_characters_stripped(self):
        self.assertEqual(hns.safe_text("ok\x1b[31mRED\x07‮"), "ok[31mRED")

    def test_tools_resolved_to_absolute_paths(self):
        for tool in ("ping", "arp"):
            p = hns.sys_tool(tool)
            if p:
                self.assertTrue(os.path.isabs(p))
        self.assertIsNone(hns.sys_tool("definitely-not-a-real-tool"))

    def test_packet_decoder_survives_garbage(self):
        import random
        rnd = random.Random(7)
        for _ in range(3000):
            data = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 120)))
            for link in ("eth", "ip"):
                try:
                    hns.decode_frame(data, link)
                except Exception as e:      # decoder may raise, but the monitor must not
                    pass
        import contextlib, io
        m = hns.Monitor(type("A", (), {"result": None, "oui": None})())
        m.net = hns.ipaddress.ip_network("192.168.1.0/24")
        with contextlib.redirect_stdout(io.StringIO()):
            for _ in range(500):
                m._frame(time.time(), bytes(rnd.getrandbits(8) for _ in range(60)), "eth")
        self.assertLess(len([a for a in m.alerts if a["kind"] == "unknown"]), 30)   # flood capped

    def test_names_filter_machine_tokens(self):
        self.assertIsNone(hns.meaningful_name("AC416AB0663A"))
        self.assertIsNone(hns.meaningful_name("I1k3MEz8n14AAA"))
        self.assertEqual(hns.meaningful_name("Living Room TV"), "Living Room TV")

    def test_private_files(self):
        p = Path(os.environ["HOMENET_SCOUT_HOME"]) / "t.json"
        hns.write_private(p, "{}")
        self.assertTrue(p.exists())
        if os.name != "nt":
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
