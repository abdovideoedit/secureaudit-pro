#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات حماية SSRF والتحقق من المدخلات لـ SecureAudit Pro.

شغّلها بـ:  python3 test_security.py
"""

import http.server
import socketserver
import threading

import app as A

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS  " if cond else "FAIL  ") + name + (("  -> " + extra) if extra and not cond else ""))


# ---------------------------------------------------------------- IP filtering
blocked_ips = [
    "127.0.0.1", "127.1.2.3", "10.0.0.1", "10.255.255.254", "172.16.0.1",
    "172.31.255.1", "192.168.0.1", "192.168.255.255", "169.254.169.254",
    "0.0.0.0", "100.64.0.1", "224.0.0.1", "255.255.255.255",
    "::1", "::", "fd00::1", "fc00::abcd", "fe80::1", "::ffff:127.0.0.1",
    "::ffff:10.0.0.1", "2002:7f00:1::1",
]
public_ips = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"]

import ipaddress

for ip in blocked_ips:
    check("محجوب: %s" % ip, A._is_blocked(ipaddress.ip_address(ip)))
for ip in public_ips:
    check("مسموح: %s" % ip, not A._is_blocked(ipaddress.ip_address(ip)))


# ---------------------------------------------------------------- URL parsing
def rejects(url, why):
    try:
        A.normalize_target(url)
    except A.ScanError as exc:
        check("مرفوض (%s): %s" % (why, url), True)
        return
    check("مرفوض (%s): %s" % (why, url), False, "اتقبل!")


rejects("ftp://example.com/", "بروتوكول")
rejects("file:///etc/passwd", "بروتوكول")
rejects("gopher://example.com/", "بروتوكول")
rejects("http://user:pass@example.com/", "بيانات دخول")
rejects("http://example.com:22/", "منفذ")
rejects("http://example.com:6379/", "منفذ")
rejects("", "فاضي")
rejects("http://", "بدون نطاق")
try:
    A.normalize_target("https://" + "a" * 3000 + ".com/")
    check("مرفوض (طويل)", False, "اتقبل!")
except A.ScanError:
    check("مرفوض (طويل)", True)

check("يقبل https://example.com",
      A.normalize_target("https://example.com") == "https://example.com/")
check("يضيف https:// لو مش موجودة",
      A.normalize_target("example.com") == "https://example.com/")
check("يشيل الـ fragment",
      A.normalize_target("https://example.com/a#frag") == "https://example.com/a")
check("IPv6 بيتحفظ بأقواس",
      A.normalize_target("http://[2606:4700::1111]/") == "http://[2606:4700::1111]/")


# --------------------------------------------------- redirect إلى عنوان داخلي
class RedirectToMetadata(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class RedirectLoop(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "/again")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def serve(handler, port=0):
    srv = socketserver.TCPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


orig_is_blocked = A._is_blocked
# نسمح بالـ loopback بس للاختبار (عشان نقدر نوصل للسيرفر المحلي)
A._is_blocked = lambda ip: str(ip) not in ("127.0.0.1", "::1")

srv1, port1 = serve(RedirectToMetadata)
try:
    A.fetch_target("http://127.0.0.1:%d/" % port1)
    check("redirect لعنوان داخلي مرفوض", False, "الطلب عدّ!")
except A.ScanError as exc:
    check("redirect لعنوان داخلي مرفوض", "داخلي" in str(exc), str(exc))
finally:
    srv1.shutdown()

srv2, port2 = serve(RedirectLoop, 8443)   # منفذ مسموح عشان نختبر حد التحويلات
try:
    A.fetch_target("http://127.0.0.1:%d/" % port2)
    check("حد أقصى لإعادة التوجيه", False, "الطلب عدّ!")
except A.ScanError as exc:
    check("حد أقصى لإعادة التوجيه", "إعادة توجيه" in str(exc), str(exc))
finally:
    srv2.shutdown()

A._is_blocked = orig_is_blocked

print("\n%d ناجح، %d فاشل" % (len(PASS), len(FAIL)))
raise SystemExit(1 if FAIL else 0)
