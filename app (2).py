#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SecureAudit Pro — فاحص دفاعي لرؤوس الأمان وشهادة SSL.

نسخة مُحصّنة (hardened):
  * حماية SSRF: كل نطاق بيتحل (DNS) وكل IP ناتج بيتفحص ضد النطاقات الخاصة
    والمحجوزة (loopback, private, link-local, CGNAT, IPv6 ULA ...) قبل فتح
    أي اتصال. الاتصال نفسه بيتثبّت (pinned) على الـ IP اللي اتفحص، فمفيش
    DNS تاني ممكن يغيّر الهدف. كل خطوة redirect بتتفلتر من جديد.
  * إعادة التوجيه بتتتبع يدويًا، بعدد محدود (MAX_REDIRECTS).
  * Timeouts صريحة للاتصال والقراءة + ميزانية زمنية لكل فحص.
  * http/https فقط، منافذ الويب المعتادة فقط، ومنع بيانات الدخول في الرابط.
  * Rate limit لكل IP + حد لعدد الفحوصات المتزامنة.
"""

from __future__ import annotations

import http.client
import ipaddress
import os
import re
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, urljoin, unquote

from flask import Flask, request, render_template_string, Response, abort

# --------------------------------------------------------------------------
# إعدادات
# --------------------------------------------------------------------------
USER_AGENT = "SecureAuditPro/2.0 (defensive header audit; +https://github.com/)"
CONNECT_TIMEOUT = 5.0      # ثواني
READ_TIMEOUT = 8.0         # ثواني
SCAN_BUDGET = 20.0         # أقصى زمن كلي للفحص الواحد (كل الـ redirects)
MAX_REDIRECTS = 4
MAX_URL_LEN = 2000
ALLOWED_PORTS = {80, 443, 8080, 8443}
RATE_LIMIT = 12            # فحص لكل IP
RATE_WINDOW = 600          # خلال 10 دقايق
MAX_CONCURRENT = 6
MAX_SOURCE = 2 * 1024 * 1024   # أقصى حجم لكود الصفحة اللي بنقراه (2 ميجا)
SOURCE_TTL = 600               # عمر الكاش بتاع الكود للتنزيل (10 دقايق)
SOURCE_CACHE_BYTES = 24 * 1024 * 1024
MAX_EMAILS = 15
MAX_PHONES = 15
MAX_PER_SOCIAL = 6
MAX_CONTACT_PAGES = 10

# نطاقات محجوبة صريحة فوق فحص is_global (شبكات داخلية/محجوزة/خاصة)
_BLOCKED_NETS = [
    ipaddress.ip_network(n) for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
        "::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001::/32",
        "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024
app.jinja_env.autoescape = True


class ScanError(Exception):
    """خطأ مقروء للمستخدم."""


# --------------------------------------------------------------------------
# حماية SSRF
# --------------------------------------------------------------------------
def _is_blocked(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:          # ::ffff:127.0.0.1
            return _is_blocked(ip.ipv4_mapped)
        if ip.sixtofour is not None or ip.teredo is not None:
            return True
    if not ip.is_global:                        # private / loopback / link-local / reserved / unspecified
        return True
    for net in _BLOCKED_NETS:
        if net.version == ip.version and ip in net:
            return True
    return False


def _resolve(host: str, port: int):
    """يرجّع قائمة IPs عامة مسموح بها، أو يرفع ScanError لو فيه أي عنوان داخلي."""
    if not host:
        raise ScanError("الرابط مش فيه اسم نطاق واضح.")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise ScanError("تعذّر الوصول لاسم النطاق (%s). راجع كتابة الرابط." % host)
    ips = []
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if _is_blocked(ip):
            raise ScanError(
                "الرابط ده بيشاور على عنوان داخلي أو خاص (%s) — الفحص محجوب "
                "لحماية الخادم من هجمات SSRF. الأداة بتفحص مواقع عامة على الإنترنت بس." % raw
            )
        ips.append(ip)
    if not ips:
        raise ScanError("مش قادر أحدد عنوان IP صالح للنطاق (%s)." % host)
    return ips


def normalize_target(raw: str) -> str:
    """تنظيف الرابط والتحقق من الشكل (بدون أي اتصال)."""
    raw = (raw or "").strip()
    if not raw:
        raise ScanError("اكتب رابط الموقع الأول.")
    if len(raw) > MAX_URL_LEN:
        raise ScanError("الرابط طويل جدًا (الحد %d حرف)." % MAX_URL_LEN)
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ScanError("مسموح بروابط http أو https بس.")
    if "@" in parts.netloc:
        raise ScanError("الرابط فيه بيانات دخول (user:pass@) — غير مسموح.")
    host = parts.hostname
    if not host:
        raise ScanError("الرابط مش فيه اسم نطاق واضح.")
    if any(c.isspace() for c in host):
        raise ScanError("اسم النطاق فيه مسافات.")
    try:
        port = parts.port
    except ValueError:
        raise ScanError("رقم المنفذ في الرابط غير صالح.")
    if port is not None and port not in ALLOWED_PORTS:
        raise ScanError(
            "المنفذ %d غير مسموح. الأداة بتفحص المنافذ 80 و 443 و 8080 و 8443." % port
        )
    netloc = host if port is None else "%s:%d" % (host, port)
    if ":" in host and not host.startswith("["):     # IPv6
        netloc = "[%s]" % host if port is None else "[%s]:%d" % (host, port)
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return urlunsplit((scheme, netloc, path, parts.query, ""))


# --------------------------------------------------------------------------
# اتصال HTTP مثبّت على IP تم فحصه
# --------------------------------------------------------------------------
def _connect(host: str, port: int, ip, use_tls: bool, deadline: float):
    remaining = deadline - time.monotonic()
    if remaining <= 0.5:
        raise ScanError("الفحص استغرق وقتًا أطول من المسموح — جرّب تاني.")
    try:
        sock = socket.create_connection((str(ip), port), timeout=min(CONNECT_TIMEOUT, remaining))
    except OSError as exc:
        raise ScanError("تعذّر الاتصال بالسيرفر على المنفذ %d (%s)." % (port, exc.__class__.__name__))
    sock.settimeout(min(READ_TIMEOUT, max(1.0, deadline - time.monotonic())))
    if not use_tls:
        return sock
    ctx = ssl.create_default_context()
    try:
        return ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _http_get_once(url: str, deadline: float, want_body: bool = False):
    """طلب GET واحد، بدون متابعة redirect، على اتصال مثبّت."""
    parts = urlsplit(url)
    scheme = parts.scheme
    host = parts.hostname
    port = parts.port or (443 if scheme == "https" else 80)
    ips = _resolve(host, port)              # فحص SSRF هنا

    path = parts.path or "/"
    if parts.query:
        path = "%s?%s" % (path, parts.query)

    try:
        sock = _connect(host, port, ips[0], scheme == "https", deadline)
    except ssl.SSLCertVerificationError as exc:
        raise ScanError("شهادة SSL غير موثوقة أو لا تطابق اسم النطاق (%s)."
                        % (getattr(exc, "verify_message", None) or "فشل التحقق"))
    except ssl.SSLError as exc:
        raise ScanError("فشل اتصال TLS: %s" % (getattr(exc, "reason", None) or exc))
    except ScanError:
        raise

    tls_info = None
    if scheme == "https":
        try:
            cert = sock.getpeercert() or {}
        except Exception:
            cert = {}
        cipher = sock.cipher() or (None,)
        tls_info = {"version": sock.version(), "cipher": cipher[0], "cert": cert}

    host_header = host if port in (80, 443) else "%s:%d" % (host, port)
    req = (
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: %s\r\n"
        "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n"
        "Accept-Language: ar,en;q=0.8\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n\r\n"
    ) % (path, host_header, USER_AGENT)

    body = b""
    truncated = False
    try:
        sock.sendall(req.encode("latin-1", "replace"))
        resp = http.client.HTTPResponse(sock, method="GET")
        resp.begin()
        status = resp.status
        headers = {}
        for key, value in resp.getheaders():
            key = key.strip().lower()
            headers[key] = (headers[key] + ", " + value) if key in headers else value
        if want_body:
            # بنقرأ أول 2 ميجا بس (+ بايت عشان نعرف لو فيه أكتر)
            try:
                body = resp.read(MAX_SOURCE + 1)
            except (OSError, http.client.HTTPException):
                body = b""
        resp.close()
    except (OSError, http.client.HTTPException) as exc:
        raise ScanError("فشل قراءة رد السيرفر (%s)." % exc.__class__.__name__)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    if len(body) > MAX_SOURCE:
        body = body[:MAX_SOURCE]
        truncated = True
    return status, headers, tls_info, body, truncated


def fetch_target(url: str, want_body: bool = True):
    """GET مع متابعة redirect محدودة، مع فحص SSRF في كل خطوة."""
    deadline = time.monotonic() + SCAN_BUDGET
    chain = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        status, headers, tls_info, body, truncated = _http_get_once(current, deadline, want_body)
        chain.append({"url": current, "status": status})
        location = headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(current, location.strip())
            if (urlsplit(nxt).scheme or "").lower() not in ("http", "https"):
                raise ScanError("الموقع حاول يحوّلك على بروتوكول غير مدعوم.")
            current = normalize_target(nxt)   # تحقق + فحص SSRF في الخطوة الجاية
            continue
        return {
            "status": status,
            "headers": headers,
            "tls": tls_info,
            "final_url": current,
            "chain": chain,
            "redirects": len(chain) - 1,
            "body": body,
            "truncated": truncated,
        }
    raise ScanError("الموقع عمل إعادة توجيه أكتر من %d مرات — الفحص اتوقف." % MAX_REDIRECTS)


# --------------------------------------------------------------------------
# فحص الشهادة
# --------------------------------------------------------------------------
def _fill_cert(result, cert, version, cipher):
    if not cert:
        return
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    subject = dict(x[0] for x in cert.get("subject", ()))
    result["issuer"] = issuer.get("organizationName") or issuer.get("commonName") or "غير معروف"
    result["subject"] = subject.get("commonName")
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry_epoch = ssl.cert_time_to_seconds(not_after)
            result["expiry"] = datetime.fromtimestamp(expiry_epoch, timezone.utc).strftime("%Y-%m-%d")
            result["days_left"] = int((expiry_epoch - time.time()) // 86400)
        except (ValueError, OverflowError):
            pass
    result["version"] = version
    result["cipher"] = cipher[0] if cipher else None


def check_tls(url: str):
    parts = urlsplit(url)
    host = parts.hostname
    port = parts.port or 443
    deadline = time.monotonic() + SCAN_BUDGET
    result = {
        "checked": True, "status": "fail", "message": "",
        "issuer": None, "subject": None, "expiry": None, "days_left": None,
        "version": None, "cipher": None, "chain_valid": None,
    }
    try:
        ips = _resolve(host, port)
    except ScanError as exc:
        result["message"] = str(exc)
        return result

    try:
        sock = _connect(host, port, ips[0], True, deadline)
    except ssl.SSLCertVerificationError as exc:
        result["chain_valid"] = False
        result["message"] = "سلسلة الشهادة غير موثوقة: %s" % (
            getattr(exc, "verify_message", None) or "فشل التحقق")
        # محاولة ثانية بدون تحقق بس لقراءة بيانات الشهادة للعرض
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection((str(ips[0]), port), timeout=CONNECT_TIMEOUT)
            probe = ctx.wrap_socket(raw, server_hostname=host)
            _fill_cert(result, probe.getpeercert() or {}, probe.version(), probe.cipher())
            probe.close()
        except Exception:
            pass
        return result
    except (ssl.SSLError, ScanError, OSError) as exc:
        result["message"] = "فشل الاتصال الآمن: %s" % (getattr(exc, "reason", None) or exc)
        return result

    result["chain_valid"] = True
    try:
        _fill_cert(result, sock.getpeercert() or {}, sock.version(), sock.cipher())
    finally:
        try:
            sock.close()
        except Exception:
            pass

    days = result["days_left"]
    version = result["version"] or ""
    problems = []
    if days is not None and days < 0:
        problems.append("الشهادة منتهية الصلاحية!")
    elif days is not None and days <= 30:
        problems.append("الشهادة هتنتهي خلال %d يوم." % days)
    if version not in ("TLSv1.2", "TLSv1.3"):
        problems.append("إصدار TLS قديم (%s)." % (version or "غير معروف"))

    if problems:
        result["status"] = "warn" if (days is not None and days > 0) else "fail"
        result["message"] = " ".join(problems)
    else:
        result["status"] = "pass"
        result["message"] = "الشهادة صالحة وسلسلتها موثوقة — باقي %s يوم." % days
    return result


# --------------------------------------------------------------------------
# فحص رؤوس الأمان
# --------------------------------------------------------------------------
NGINX_HSTS = 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
NGINX_CSP = ("add_header Content-Security-Policy \"default-src 'self'; img-src 'self' data:; "
             "style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'self'\" always;")
NGINX_XFO = 'add_header X-Frame-Options "SAMEORIGIN" always;'
NGINX_NOSNIFF = 'add_header X-Content-Type-Options "nosniff" always;'
NGINX_REFERRER = 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'
NGINX_PERMISSIONS = ('add_header Permissions-Policy "geolocation=(), microphone=(), '
                     'camera=(), payment=(), usb=()" always;')


def _item(name, status, message, value=None, fix=None):
    return {"name": name, "status": status, "message": message, "value": value, "fix": fix}


def _csp_directive(csp, name):
    """يرجّع قيم التوجيه (directive) المطلوب من داخل CSP، أو None."""
    for part in (csp or "").split(";"):
        bits = part.split()
        if bits and bits[0].lower() == name:
            return [b.lower() for b in bits[1:]]
    return None


def check_security_headers(headers, final_url):
    scheme = urlsplit(final_url).scheme
    out = []

    # 1) HSTS
    hsts = headers.get("strict-transport-security")
    if scheme != "https":
        out.append(_item("Strict-Transport-Security", "fail",
                         "الموقع شغال على HTTP، و HSTS بيشتغل على HTTPS بس. لازم تشغّل HTTPS الأول.",
                         hsts, NGINX_HSTS))
    elif not hsts:
        out.append(_item("Strict-Transport-Security", "fail",
                         "مفقود — من غيره المتصفح يقدر يفتح الموقع على HTTP ويسمح بهجمات downgrade.",
                         None, NGINX_HSTS))
    else:
        low = hsts.lower()
        if "max-age=0" in low:
            out.append(_item("Strict-Transport-Security", "warn",
                             "موجود بس max-age=0 — يعني HSTS متعطّل فعليًا.", hsts, NGINX_HSTS))
        else:
            out.append(_item("Strict-Transport-Security", "pass",
                             "موجود ومفعّل.", hsts, None))

    # 2) CSP
    csp = headers.get("content-security-policy")
    if not csp:
        out.append(_item("Content-Security-Policy", "fail",
                         "مفقود — الحماية الأساسية من XSS وحقن السكربتات مش موجودة.",
                         None, NGINX_CSP))
    else:
        script_src = _csp_directive(csp, "script-src")
        if script_src is None:
            script_src = _csp_directive(csp, "default-src") or []
        weak = [v for v in script_src if v in ("'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:")]
        if weak:
            out.append(_item("Content-Security-Policy", "warn",
                             "موجود بس السكربتات مسموحة بشكل فضفاض (%s) — بيضعّف الحماية من XSS."
                             % "، ".join(weak), csp, NGINX_CSP))
        else:
            out.append(_item("Content-Security-Policy", "pass", "موجود.", csp, None))

    # 3) X-Frame-Options (أو frame-ancestors جوه CSP)
    xfo = headers.get("x-frame-options")
    csp_low = (csp or "").lower()
    if xfo and xfo.strip().lower() in ("deny", "sameorigin"):
        out.append(_item("X-Frame-Options", "pass", "موجود — الحماية من Clickjacking شغالة.", xfo, None))
    elif "frame-ancestors" in csp_low:
        out.append(_item("X-Frame-Options", "pass",
                         "مش موجود، بس CSP فيه frame-ancestors — الحماية من Clickjacking موجودة.",
                         xfo, None))
    else:
        out.append(_item("X-Frame-Options", "fail",
                         "مفقود — الموقع ممكن يتحمّل جوه iframe في صفحة تانية (Clickjacking).",
                         xfo, NGINX_XFO))

    # 4) X-Content-Type-Options
    nosniff = headers.get("x-content-type-options")
    if nosniff and nosniff.strip().lower() == "nosniff":
        out.append(_item("X-Content-Type-Options", "pass", "موجود بالقيمة الصحيحة nosniff.", nosniff, None))
    elif nosniff:
        out.append(_item("X-Content-Type-Options", "warn",
                         "موجود بس بقيمة غلط — لازم تكون nosniff.", nosniff, NGINX_NOSNIFF))
    else:
        out.append(_item("X-Content-Type-Options", "fail",
                         "مفقود — المتصفح ممكن يخمّن نوع الملف ويعمل MIME sniffing.",
                         None, NGINX_NOSNIFF))

    # 5) Referrer-Policy
    ref = headers.get("referrer-policy")
    if not ref:
        out.append(_item("Referrer-Policy", "fail",
                         "مفقود — المتصفح ممكن يبعت الرابط الكامل لمواقع تانية.",
                         None, NGINX_REFERRER))
    elif "unsafe-url" in ref.lower():
        out.append(_item("Referrer-Policy", "warn",
                         "موجود بس unsafe-url — بيبعت الرابط كامل مع كل طلب.", ref, NGINX_REFERRER))
    else:
        out.append(_item("Referrer-Policy", "pass", "موجود.", ref, None))

    # 6) Permissions-Policy
    perms = headers.get("permissions-policy")
    if perms:
        out.append(_item("Permissions-Policy", "pass", "موجود — بيتحكم في صلاحيات المتصفح (كاميرا/موقع/ميكروفون).", perms, None))
    else:
        out.append(_item("Permissions-Policy", "warn",
                         "مفقود — مش إلزامي، بس بيقلل تعرّض الموقع لاستخدام صلاحيات حساسة.",
                         None, NGINX_PERMISSIONS))
    return out


def check_redirect_and_https(original_url, fetch):
    """هل الموقع بيحوّل HTTP → HTTPS؟ وهل شغال على HTTPS؟"""
    chain = fetch["chain"]
    final_url = fetch["final_url"]
    original_scheme = urlsplit(original_url).scheme
    final_scheme = urlsplit(final_url).scheme
    hops = " → ".join("%s (%d)" % (c["url"], c["status"]) for c in chain)

    if original_scheme == "http" and final_scheme == "https":
        return _item("التحويل من HTTP إلى HTTPS", "pass",
                     "الموقع بيحوّل تلقائيًا على HTTPS.", hops, None)
    if original_scheme == "https":
        return _item("التحويل من HTTP إلى HTTPS", "pass",
                     "الرابط اللي اتفحص HTTPS بالفعل.", hops, None)
    return _item("التحويل من HTTP إلى HTTPS", "fail",
                 "الموقع بيقدّم المحتوى على HTTP بدون تشفير — أي حاجة بتتبعت بتقرأها الشبكة. "
                 "شغّل شهادة SSL وحوّل كل HTTP على HTTPS.",
                 hops,
                 "server {\n    listen 80;\n    server_name example.com;\n"
                 "    return 301 https://$host$request_uri;\n}")


# --------------------------------------------------------------------------
# كود الصفحة (المصدر) — قراءة وتنزيل
# --------------------------------------------------------------------------
_source_lock = threading.Lock()
_source_cache = {}          # id -> {"text", "filename", "expires"}


def decode_body(body: bytes, content_type: str) -> str:
    charset = "utf-8"
    match = re.search(r"charset=([\w\-]+)", content_type or "", re.I)
    if match:
        charset = match.group(1).lower()
    try:
        return body.decode(charset, "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def source_filename(final_url: str, content_type: str) -> str:
    host = (urlsplit(final_url).hostname or "site").replace(":", "_")
    ext = "html" if "html" in (content_type or "").lower() else "txt"
    return "%s.%s" % (host, ext)


def store_source(text: str, filename: str) -> str:
    sid = secrets.token_urlsafe(12)
    now = time.time()
    with _source_lock:
        for key in [k for k, v in _source_cache.items() if v["expires"] < now]:
            _source_cache.pop(key, None)
        total = sum(len(v["text"]) for v in _source_cache.values())
        while _source_cache and total + len(text) > SOURCE_CACHE_BYTES:
            oldest = min(_source_cache, key=lambda k: _source_cache[k]["expires"])
            total -= len(_source_cache[oldest]["text"])
            _source_cache.pop(oldest, None)
        _source_cache[sid] = {"text": text, "filename": filename, "expires": now + SOURCE_TTL}
    return sid


def build_source_section(fetched):
    body = fetched.get("body") or b""
    content_type = fetched["headers"].get("content-type", "")
    if not body:
        return None, "السيرفر مردّش أي كود للصفحة دي (رد فاضي)."
    text = decode_body(body, content_type)
    truncated = bool(fetched.get("truncated"))
    filename = source_filename(fetched["final_url"], content_type)
    sid = store_source(text, filename)
    size_kb = len(body) / 1024.0
    size_label = "%.0f كيلو بايت" % size_kb if size_kb < 1024 else "%.2f ميجا" % (size_kb / 1024.0)
    note = "الكود زي ما السيرفر رجّعه بالظبط، معروض كنص (مش بيتنفّذ)."
    if truncated:
        note += " الصفحة أكبر من 2 ميجا، فاتقص عند أول 2 ميجا."
    return {
        "text": text,
        "content_type": content_type.split(";")[0] or None,
        "size_label": size_label,
        "truncated": truncated,
        "note": note,
        "download_url": "/download/" + sid,
        "ext": filename.rsplit(".", 1)[-1],
        "filename": filename,
    }, None


# --------------------------------------------------------------------------
# استخراج وسائل التواصل من نفس كود الصفحة (مفيش طلب جديد للموقع)
# --------------------------------------------------------------------------
_TAG_STRIP_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.S | re.I)
_MAILTO_RE = re.compile(r"""href\s*=\s*["']?mailto:([^"'<>\s?]+)""", re.I)
_TEL_RE = re.compile(r"""href\s*=\s*["']?tel:([^"'<>\s]+)""", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(
    r"(?:(?:\+|00)\d{1,3}[\s.\-]?(?:\(?\d{1,4}\)?[\s.\-]?){2,5}\d{2,4}"
    r"|0\d{1,4}[\s.\-]?\d{3,4}[\s.\-]?\d{3,4})"
)
_SOCIAL = [
    ("فيسبوك", r"(?:https?:)?//(?:[a-z0-9\-]+\.)?(?:facebook\.com|fb\.com)/[^\s\x22'<>\\]+"),
    ("إنستجرام", r"(?:https?:)?//(?:[a-z0-9\-]+\.)?instagram\.com/[^\s\x22'<>\\]+"),
    ("إكس / تويتر", r"(?:https?:)?//(?:[a-z0-9\-]+\.)?(?:twitter\.com|x\.com)/[^\s\x22'<>\\]+"),
    ("تيك توك", r"(?:https?:)?//(?:[a-z0-9\-]+\.)?tiktok\.com/[^\s\x22'<>\\]+"),
    ("لينكدإن", r"(?:https?:)?//(?:[a-z0-9\-]+\.)?linkedin\.com/[^\s\x22'<>\\]+"),
    ("يوتيوب", r"(?:https?:)?//(?:[a-z0-9\-]+\.)?(?:youtube\.com|youtu\.be)/[^\s\x22'<>\\]+"),
    ("واتساب", r"(?:https?:)?//(?:wa\.me|api\.whatsapp\.com|chat\.whatsapp\.com|web\.whatsapp\.com)/[^\s\x22'<>\\]+"),
    ("تليجرام", r"(?:https?:)?//(?:t\.me|telegram\.me)/[^\s\x22'<>\\]+"),
]
_CONTACT_HREF_RE = re.compile(
    r"""href\s*=\s*["']([^"']*(?:contact|kontakt|اتصل|تواصل)[^"']*)["']""", re.I
)
_SOCIAL_JUNK = ("sharer", "share.php", "dialog", "plugins", "intent/tweet", "sharearticle", "share?")
_CONTACT_JUNK = ("login", "signin", "sign-in", "returnurl", "logout", "register", "cart", "javascript:", "mailto:", "tel:")
_BAD_EMAIL_DOMAINS = ("example.com", "example.org", "domain.com", "email.com", "sentry.io")
_BAD_EMAIL_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".css", ".js")


def _clean_url(raw: str, base: str) -> str:
    url = raw.strip().strip("'\"<>),;")
    if url.startswith("//"):
        url = "https:" + url
    elif url.startswith("/"):
        url = urljoin(base, url)
    elif not url.lower().startswith(("http://", "https://")):
        return ""
    return url


def _norm_phone(raw: str):
    digits = re.sub(r"\D", "", raw)
    if not 9 <= len(digits) <= 15:
        return None
    if len(set(digits)) <= 2:          # 111111111 وأمثالها
        return None
    if raw.strip().startswith("+"):
        return "+" + digits
    if digits.startswith("00") and len(digits) > 11:
        return "+" + digits[2:]
    return digits


def extract_contacts(html: str, final_url: str):
    if not html:
        return None
    # بنشيل السكربتات والستايلات، وبعدها كل الوسوم وسماتها (عشان href="tel:..." ميتحسبش رقم في النص)
    text_only = _TAG_STRIP_RE.sub(" ", html)
    text_only = re.sub(r"<[^>]{0,4000}>", " ", text_only)

    emails, seen_e = [], set()

    def add_email(value):
        value = value.strip().strip(".").lower()
        if "@" not in value or len(value) > 120:
            return
        if value.endswith(_BAD_EMAIL_EXT):
            return
        domain = value.rsplit("@", 1)[-1]
        if domain in _BAD_EMAIL_DOMAINS or "." not in domain:
            return
        if value in seen_e:
            return
        seen_e.add(value)
        emails.append(value)

    for match in _MAILTO_RE.findall(html):
        add_email(unquote(match))
    for match in _EMAIL_RE.findall(text_only):
        add_email(match)

    phones, seen_p = [], set()

    def add_phone(value):
        norm = _norm_phone(value)
        if not norm or norm in seen_p:
            return
        seen_p.add(norm)
        # بنعرض الرقم زي ما هو مكتوب في الصفحة، وبالنسخ بيطلع بالصيغة القابلة للاتصال
        phones.append({"display": re.sub(r"\s+", " ", value).strip(), "value": norm})

    for match in _TEL_RE.findall(html):
        add_phone(unquote(match))
    for match in _PHONE_RE.findall(text_only):
        add_phone(match)

    social = []
    seen_s = set()
    for label, pattern in _SOCIAL:
        hits = 0
        for match in re.findall(pattern, html, re.I):
            url = _clean_url(match, final_url)
            if not url or hits >= MAX_PER_SOCIAL:
                continue
            low = url.lower()
            if any(junk in low for junk in _SOCIAL_JUNK):
                continue
            key = low.split("?")[0].rstrip("/")
            if key in seen_s:
                continue
            seen_s.add(key)
            social.append({"network": label, "url": url})
            hits += 1

    pages, seen_c = [], set()
    for match in _CONTACT_HREF_RE.findall(html):
        url = _clean_url(unquote(match), final_url)
        if not url or len(pages) >= MAX_CONTACT_PAGES:
            continue
        low = url.lower()
        if any(junk in low for junk in _CONTACT_JUNK):
            continue
        key = low.split("?")[0].rstrip("/")
        if key in seen_c or key == final_url.lower().rstrip("/"):
            continue
        seen_c.add(key)
        pages.append(url)

    total = len(emails) + len(phones) + len(social) + len(pages)
    return {
        "emails": emails[:MAX_EMAILS],
        "phones": phones[:MAX_PHONES],
        "social": social,
        "contact_pages": pages,
        "total": total,
    }


COPY_JS = """
document.addEventListener('click', function (ev) {
  var btn = ev.target.closest('[data-copy]');
  if (!btn) return;
  var value = btn.getAttribute('data-copy') || '';
  var done = function () {
    var old = btn.textContent;
    btn.textContent = 'تم النسخ \u2713';
    setTimeout(function () { btn.textContent = old; }, 1400);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(value).then(done, function () {});
  } else {
    var ta = document.createElement('textarea');
    ta.value = value; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch (e) {}
    document.body.removeChild(ta);
  }
});
"""


# --------------------------------------------------------------------------
# Rate limit
# --------------------------------------------------------------------------
_rate_lock = threading.Lock()
_rate_hits = {}
_scan_slots = threading.BoundedSemaphore(MAX_CONCURRENT)


def _client_key():
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _rate_ok(key):
    now = time.time()
    with _rate_lock:
        hits = [t for t in _rate_hits.get(key, []) if now - t < RATE_WINDOW]
        if len(hits) >= RATE_LIMIT:
            _rate_hits[key] = hits
            return False
        hits.append(now)
        _rate_hits[key] = hits
        if len(_rate_hits) > 5000:          # تنظيف بسيط
            for k in list(_rate_hits)[:1000]:
                if not _rate_hits.get(k):
                    _rate_hits.pop(k, None)
    return True


# --------------------------------------------------------------------------
# القالب
# --------------------------------------------------------------------------
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>SecureAudit Pro — الفاحص الأمني الدفاعي</title>
<style>
  :root{
    --bg:#0d1120; --card:#151b2e; --card2:#1b2340; --line:#28304f;
    --txt:#e8ecf6; --muted:#93a0bf; --accent:#e94560;
    --ok:#25c281; --bad:#ef4a5e; --warn:#e8b13a;
  }
  *{box-sizing:border-box}
  body{
    margin:0; padding:16px; line-height:1.7;
    font-family:"Segoe UI",Tahoma,system-ui,-apple-system,sans-serif;
    background:radial-gradient(1200px 600px at 50% -10%, #1b2440, #0d1120 60%);
    color:var(--txt); min-height:100vh;
  }
  .wrap{max-width:840px; margin:0 auto}
  header{text-align:center; margin:10px 0 18px}
  h1{font-size:clamp(1.4rem,5.5vw,2rem); margin:0 0 6px; letter-spacing:.2px}
  .sub{color:var(--muted); font-size:.92rem; margin:0}
  .card{background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px; margin-bottom:14px}
  .disclaimer{background:#3a2f13; border:1px solid #6b5518; color:#f4e0a4; font-size:.86rem; border-radius:12px; padding:12px 14px; margin-bottom:16px}
  form{display:flex; flex-wrap:wrap; gap:10px}
  input[type=url]{
    flex:1 1 260px; min-width:0; padding:13px 14px; font-size:16px;
    border-radius:10px; border:1px solid var(--line); background:#0f1425; color:#fff;
    direction:ltr; text-align:left;
  }
  input[type=url]:focus{outline:2px solid var(--accent); outline-offset:1px}
  button{
    flex:0 0 auto; padding:13px 22px; border:0; border-radius:10px; cursor:pointer;
    background:var(--accent); color:#fff; font-size:16px; font-weight:700;
  }
  button:hover{background:#c72c41}
  button:active{transform:translateY(1px)}
  @media (max-width:540px){ button{flex:1 1 100%} }
  h2{font-size:1.08rem; margin:22px 0 10px; padding-bottom:6px; border-bottom:1px solid var(--line)}
  h3{font-size:1rem; margin:0 0 10px}
  .summary{display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:10px}
  .stat{background:var(--card2); border-radius:10px; padding:10px 12px}
  .stat .k{color:var(--muted); font-size:.78rem; display:block}
  .stat .v{font-weight:700; font-size:.95rem; word-break:break-all; direction:ltr; text-align:left; display:block}
  .item{border-radius:11px; padding:12px 14px; margin-bottom:10px; border:1px solid var(--line); background:var(--card2)}
  .item.pass{border-right:5px solid var(--ok)}
  .item.fail{border-right:5px solid var(--bad)}
  .item.warn{border-right:5px solid var(--warn)}
  .item .head{display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-weight:700}
  .num{min-width:26px; height:26px; padding:0 7px; border-radius:8px; background:#2a3352; color:#cfd8ee;
       display:inline-flex; align-items:center; justify-content:center; font-weight:800; font-size:.85rem; flex:0 0 auto}
  .verdict{font-size:1.02rem; font-weight:700; margin-bottom:12px}
  .chips{display:flex; gap:8px; flex-wrap:wrap}
  .chip{padding:7px 13px; border-radius:999px; font-size:.86rem; font-weight:700; border:1px solid var(--line)}
  .chip.ok{background:rgba(37,194,129,.14); color:var(--ok); border-color:rgba(37,194,129,.35)}
  .chip.bad{background:rgba(239,74,94,.14); color:var(--bad); border-color:rgba(239,74,94,.35)}
  .chip.warn{background:rgba(232,177,58,.14); color:var(--warn); border-color:rgba(232,177,58,.35)}
  .ico{width:22px; height:22px; border-radius:50%; display:inline-flex; align-items:center; justify-content:center;
       font-size:.8rem; font-weight:800; color:#08121a; flex:0 0 auto}
  .pass .ico{background:var(--ok)} .fail .ico{background:var(--bad); color:#fff} .warn .ico{background:var(--warn)}
  details{margin-top:8px}
  details summary{cursor:pointer; color:#8fb6ff; font-size:.82rem; padding:4px 0}
  .urlrow{display:flex; flex-direction:column; gap:2px; margin-bottom:10px}
  .urlrow .k{color:var(--muted); font-size:.78rem}
  .urlrow .v{direction:ltr; text-align:left; font-weight:700; font-size:.92rem; overflow-wrap:anywhere}
  .item .head .name{direction:ltr; text-align:left; font-family:ui-monospace,Consolas,monospace; font-size:.92rem}
  .tag{font-size:.72rem; padding:2px 9px; border-radius:999px; font-weight:700}
  .pass .tag{background:rgba(37,194,129,.16); color:var(--ok)}
  .fail .tag{background:rgba(239,74,94,.16); color:var(--bad)}
  .warn .tag{background:rgba(232,177,58,.16); color:var(--warn)}
  .msg{color:#c8d2e8; font-size:.9rem; margin-top:4px}
  .val{display:block; margin-top:8px; padding:8px 10px; border-radius:8px; background:#0f1425; color:#9fe8c4;
       font-family:ui-monospace,Consolas,monospace; font-size:.8rem; direction:ltr; text-align:left; word-break:break-all; white-space:pre-wrap}
  pre{margin:8px 0 0; padding:10px; border-radius:8px; background:#0b1020; color:#a8ff78;
      white-space:pre-wrap; word-break:break-all; direction:ltr; text-align:left; font-size:.8rem;
      font-family:ui-monospace,Consolas,monospace}
  .chip.plain{background:rgba(147,160,191,.12); color:#c8d2e8; border-color:var(--line)}
  .btn{display:inline-block; margin:12px 0 4px; padding:11px 18px; border-radius:10px;
       background:#2563eb; color:#fff; text-decoration:none; font-weight:700; font-size:.92rem}
  .btn:hover{background:#1d4ed8}
  .src{max-height:520px; overflow:auto; margin:10px 0 0; padding:12px; border-radius:10px;
       background:#0b1020; color:#cfe3ff; font-size:.76rem; line-height:1.5;
       direction:ltr; text-align:left; white-space:pre-wrap; word-break:break-all;
       font-family:ui-monospace,Consolas,monospace}
  .clist{display:flex; flex-direction:column; gap:6px; margin:6px 0 16px}
  .crow{display:flex; align-items:center; gap:10px; background:#0f1425; border:1px solid var(--line);
        border-radius:9px; padding:8px 10px}
  .crow .cv{flex:1 1 auto; min-width:0; direction:ltr; text-align:left; font-family:ui-monospace,Consolas,monospace;
            font-size:.82rem; color:#cfe3ff; word-break:break-all}
  .copy{flex:0 0 auto; padding:6px 12px; border-radius:8px; border:1px solid var(--line); background:#1b2340;
        color:#cfd8ee; font-size:.78rem; font-weight:700; cursor:pointer; font-family:inherit}
  .copy:hover{background:#243055}
  .net{display:inline-block; min-width:78px; color:var(--muted); font-size:.76rem}
  .error{background:rgba(239,74,94,.14); border:1px solid var(--bad); color:#ffd2d8; border-radius:12px; padding:14px}
  .foot{color:var(--muted); font-size:.78rem; text-align:center; margin:18px 0 8px; line-height:1.6}
  .score{font-size:1.5rem; font-weight:800}
  a{color:#8fb6ff}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>SecureAudit Pro</h1>
    <p class="sub">&#128737;&#65039; فاحص دفاعي لرؤوس الأمان وشهادة SSL — مع حلول جاهزة لـ Nginx</p>
  </header>

  <div class="disclaimer">
    &#9888;&#65039; <strong>إخلاء مسؤولية:</strong> الأداة دي للفحص الدفاعي على أنظمة تملكها أو عندك تصريح بفحصها.
    فحص أنظمة مش بتاعتك ممكن يكون مخالف للقانون. الأداة بتمنع فحص العناوين الداخلية والشبكات الخاصة.
  </div>

  <div class="card">
    <form method="POST" action="/scan">
      <input type="url" name="target_url" value="{{ form_url }}" placeholder="https://example.com"
             inputmode="url" autocomplete="url" spellcheck="false" required
             aria-label="رابط الموقع">
      <button type="submit">ابدأ الفحص</button>
    </form>
  </div>

  {% if error %}
    <div class="error"><strong>خطأ:</strong> {{ error }}</div>
  {% endif %}

  {% if results %}
    <h2>تقرير الفحص</h2>
    <div class="card">
      <div class="urlrow"><span class="k">الهدف</span><span class="v">{{ results.target }}</span></div>
      {% if results.final_url != results.target %}
      <div class="urlrow"><span class="k">الرابط النهائي بعد التحويل</span><span class="v">{{ results.final_url }}</span></div>
      {% endif %}
      <div class="summary">
        <div class="stat"><span class="k">كود الحالة</span><span class="v">{{ results.status }}</span></div>
        <div class="stat"><span class="k">عدد التحويلات</span><span class="v">{{ results.redirects }}</span></div>
        <div class="stat"><span class="k">وقت الفحص</span><span class="v">{{ results.timestamp }}</span></div>
        <div class="stat"><span class="k">نتيجة الرؤوس</span><span class="v score">{{ results.score }}%</span></div>
      </div>
    </div>

    <div class="card">
      <div class="verdict">{{ results.verdict }}</div>
      <div class="chips">
        <span class="chip bad">ناقص: {{ results.counts.fail }}</span>
        <span class="chip warn">تحذير: {{ results.counts.warn }}</span>
        <span class="chip ok">سليم: {{ results.counts.pass }}</span>
      </div>
    </div>

    <h2>1. رؤوس الأمان (Security Headers)</h2>
    {% for item in results.headers %}
      <div class="item {{ item.status }}">
        <div class="head">
          <span class="num">{{ item.n }}</span>
          <span class="ico">{{ '&#10003;'|safe if item.status == 'pass' else ('!' if item.status == 'warn' else '&#10005;'|safe) }}</span>
          <span class="name">{{ item.name }}</span>
          <span class="tag">{{ 'سليم' if item.status == 'pass' else ('تحذير' if item.status == 'warn' else 'ناقص') }}</span>
        </div>
        <div class="msg">{{ item.message }}</div>
        {% if item.value %}
          {% if item.value|length > 220 %}
            <details><summary>عرض قيمة الرأس ({{ item.value|length }} حرف)</summary><code class="val">{{ item.value }}</code></details>
          {% else %}
            <code class="val">{{ item.value }}</code>
          {% endif %}
        {% endif %}
        {% if item.status != 'pass' and item.fix %}<pre>{{ item.fix }}</pre>{% endif %}
      </div>
    {% endfor %}

    <h2>2. شهادة SSL / TLS</h2>
    <div class="item {{ results.ssl.status }}">
      <div class="head">
        <span class="num">{{ results.ssl.n }}</span>
        <span class="ico">{{ '&#10003;'|safe if results.ssl.status == 'pass' else ('!' if results.ssl.status == 'warn' else '&#10005;'|safe) }}</span>
        <span class="name">SSL/TLS</span>
        <span class="tag">{{ 'سليم' if results.ssl.status == 'pass' else ('تحذير' if results.ssl.status == 'warn' else 'ناقص') }}</span>
      </div>
      <div class="msg">{{ results.ssl.message }}</div>
      <div class="summary" style="margin-top:10px">
        {% if results.ssl.issuer %}<div class="stat"><span class="k">الجهة المصدرة</span><span class="v">{{ results.ssl.issuer }}</span></div>{% endif %}
        {% if results.ssl.expiry %}<div class="stat"><span class="k">تاريخ الانتهاء</span><span class="v">{{ results.ssl.expiry }}</span></div>{% endif %}
        {% if results.ssl.days_left is not none %}<div class="stat"><span class="k">الأيام الباقية</span><span class="v">{{ results.ssl.days_left }}</span></div>{% endif %}
        {% if results.ssl.version %}<div class="stat"><span class="k">إصدار TLS</span><span class="v">{{ results.ssl.version }}</span></div>{% endif %}
        {% if results.ssl.cipher %}<div class="stat"><span class="k">التشفير</span><span class="v">{{ results.ssl.cipher }}</span></div>{% endif %}
      </div>
    </div>

    <h2>3. HTTPS وإعادة التوجيه</h2>
    <div class="item {{ results.redirect.status }}">
      <div class="head">
        <span class="num">{{ results.redirect.n }}</span>
        <span class="ico">{{ '&#10003;'|safe if results.redirect.status == 'pass' else ('!' if results.redirect.status == 'warn' else '&#10005;'|safe) }}</span>
        <span class="name">HTTP &rarr; HTTPS</span>
        <span class="tag">{{ 'سليم' if results.redirect.status == 'pass' else ('تحذير' if results.redirect.status == 'warn' else 'ناقص') }}</span>
      </div>
      <div class="msg">{{ results.redirect.message }}</div>
      {% if results.redirect.value %}<code class="val">{{ results.redirect.value }}</code>{% endif %}
      {% if results.redirect.status != 'pass' and results.redirect.fix %}<pre>{{ results.redirect.fix }}</pre>{% endif %}
    </div>

    <h2>4. كود الموقع (المصدر)</h2>
    {% if results.source %}
      <div class="card">
        <div class="chips" style="margin-bottom:8px">
          <span class="chip plain">{{ results.source.content_type or 'نوع غير معروف' }}</span>
          <span class="chip plain">{{ results.source.size_label }}</span>
          {% if results.source.truncated %}<span class="chip warn">اتقص عند 2 ميجا</span>{% endif %}
        </div>
        <div class="msg">{{ results.source.note }}</div>
        <a class="btn" href="{{ results.source.download_url }}" download="{{ results.source.filename }}">
          &#11015;&#65039; تنزيل الكود ({{ results.source.filename }})
        </a>
        <pre class="src">{{ results.source.text }}</pre>
        <p class="foot">بيتم قراءة الصفحات العلنية بس — مفيش أي محاولة تسجيل دخول أو تجاوز حماية.</p>
      </div>
    {% else %}
      <div class="card"><div class="msg">{{ results.source_error }}</div></div>
    {% endif %}

    <h2>5. وسائل التواصل</h2>
    {% if results.contacts and results.contacts.total %}
      <div class="card">
        {% if results.contacts.emails %}
          <h3>الإيميلات ({{ results.contacts.emails|length }})</h3>
          <div class="clist">
            {% for item in results.contacts.emails %}
              <div class="crow"><span class="cv">{{ item }}</span>
                <button type="button" class="copy" data-copy="{{ item }}">نسخ</button></div>
            {% endfor %}
          </div>
        {% endif %}
        {% if results.contacts.phones %}
          <h3>الأرقام ({{ results.contacts.phones|length }})</h3>
          <div class="clist">
            {% for item in results.contacts.phones %}
              <div class="crow"><span class="cv">{{ item.display }}</span>
                <button type="button" class="copy" data-copy="{{ item.value }}">نسخ</button></div>
            {% endfor %}
          </div>
        {% endif %}
        {% if results.contacts.social %}
          <h3>لينكات السوشيال ({{ results.contacts.social|length }})</h3>
          <div class="clist">
            {% for item in results.contacts.social %}
              <div class="crow"><span class="cv"><span class="net">{{ item.network }}</span> {{ item.url }}</span>
                <button type="button" class="copy" data-copy="{{ item.url }}">نسخ</button></div>
            {% endfor %}
          </div>
        {% endif %}
        {% if results.contacts.contact_pages %}
          <h3>صفحات التواصل ({{ results.contacts.contact_pages|length }})</h3>
          <div class="clist">
            {% for item in results.contacts.contact_pages %}
              <div class="crow"><span class="cv">{{ item }}</span>
                <button type="button" class="copy" data-copy="{{ item }}">نسخ</button></div>
            {% endfor %}
          </div>
        {% endif %}
        <p class="foot">القيم دي مستخرجة نصيًا من كود الصفحة نفسه — معروضة كنص ومش بيتنفّذ منها أي حاجة.</p>
      </div>
    {% else %}
      <div class="card"><div class="msg">مفيش إيميلات أو أرقام أو لينكات تواصل ظاهرة في كود الصفحة.</div></div>
    {% endif %}

    {% if results.server_info %}
      <p class="foot">{{ results.server_info }}</p>
    {% endif %}
  {% endif %}

  <p class="foot">
    الفحص بيقرأ رؤوس الرد بس — مش بيبعت فورمات ولا بيحاول يستغل أي ثغرة.<br>
    المنافذ المسموحة: 80, 443, 8080, 8443 &middot; حد أقصى {{ max_redirects }} تحويلات &middot; مهلة {{ budget }} ثانية
  </p>
</div>
<script src="/copy.js" defer></script>
</body>
</html>
"""


# --------------------------------------------------------------------------
# المسارات
# --------------------------------------------------------------------------
@app.after_request
def _harden_self(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    )
    return resp


def _render(**kwargs):
    ctx = {
        "form_url": "",
        "error": None,
        "results": None,
        "max_redirects": MAX_REDIRECTS,
        "budget": int(SCAN_BUDGET),
    }
    ctx.update(kwargs)
    return render_template_string(HTML_TEMPLATE, **ctx)


@app.route("/", methods=["GET"])
def home():
    return _render()


@app.route("/healthz", methods=["GET"])
def healthz():
    return "ok", 200


@app.route("/copy.js", methods=["GET"])
def copy_js():
    return Response(COPY_JS, mimetype="application/javascript",
                    headers={"Cache-Control": "public, max-age=3600"})


@app.route("/download/<sid>", methods=["GET"])
def download(sid):
    with _source_lock:
        entry = _source_cache.get(sid)
    if not entry or entry["expires"] < time.time():
        abort(404)
    return Response(
        entry["text"],
        mimetype="text/plain",
        headers={
            "Content-Disposition": 'attachment; filename="%s"' % entry["filename"],
            "Cache-Control": "no-store",
        },
    )


@app.route("/scan", methods=["POST"])
def scan():
    raw = request.form.get("target_url", "")
    if not _rate_ok(_client_key()):
        return _render(form_url=raw,
                       error="عدد الفحوصات كبير من نفس الجهاز. جرّب بعد شوية."), 429
    if not _scan_slots.acquire(blocking=False):
        return _render(form_url=raw,
                       error="الأداة مشغولة بفحوصات تانية دلوقتي. جرّب بعد ثواني."), 503

    try:
        target = normalize_target(raw)
        fetched = fetch_target(target)
        headers = check_security_headers(fetched["headers"], fetched["final_url"])

        final_scheme = urlsplit(fetched["final_url"]).scheme
        if final_scheme == "https":
            ssl_result = check_tls(fetched["final_url"])
        else:
            ssl_result = {
                "checked": False, "status": "fail",
                "message": "الموقع مش شغال على HTTPS، فمفيش شهادة تتفحص.",
                "issuer": None, "subject": None, "expiry": None,
                "days_left": None, "version": None, "cipher": None, "chain_valid": None,
            }

        redirect_check = check_redirect_and_https(target, fetched)
        source, source_error = build_source_section(fetched)
        contacts = extract_contacts(source["text"] if source else "", fetched["final_url"])

        # ترقيم كل النتائج: 1..6 رؤوس، بعدها SSL، بعدها HTTPS
        for idx, item in enumerate(headers, start=1):
            item["n"] = idx
        ssl_result["n"] = len(headers) + 1
        redirect_check["n"] = len(headers) + 2

        all_checks = headers + [ssl_result, redirect_check]
        counts = {
            "pass": sum(1 for c in all_checks if c["status"] == "pass"),
            "warn": sum(1 for c in all_checks if c["status"] == "warn"),
            "fail": sum(1 for c in all_checks if c["status"] == "fail"),
        }
        total = len(all_checks)
        if counts["fail"] == 0 and counts["warn"] == 0:
            verdict = "النتيجة: %d من %d فحص سليم — الوضع كويس." % (counts["pass"], total)
        elif counts["fail"] == 0:
            verdict = "النتيجة: مفيش ثغرات ناقصة، بس فيه %d تحذير من %d فحص." % (counts["warn"], total)
        else:
            verdict = "النتيجة: %d ثغرة ناقصة و%d تحذير من إجمالي %d فحص." % (counts["fail"], counts["warn"], total)

        passed = counts["pass"]
        score = int(round(100.0 * passed / total)) if total else 0

        server_info = None
        if fetched["headers"].get("server"):
            server_info = "سيرفر الموقع بيعرّف نفسه كـ: %s" % fetched["headers"]["server"]

        results = {
            "target": target,
            "final_url": fetched["final_url"],
            "status": fetched["status"],
            "redirects": fetched["redirects"],
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "headers": headers,
            "ssl": ssl_result,
            "redirect": redirect_check,
            "score": score,
            "source": source,
            "source_error": source_error,
            "contacts": contacts,
            "counts": counts,
            "verdict": verdict,
            "server_info": server_info,
        }
        return _render(form_url=target, results=results)
    except ScanError as exc:
        return _render(form_url=raw, error=str(exc))
    except Exception:
        return _render(form_url=raw, error="حصل خطأ غير متوقع أثناء الفحص. جرّب تاني.")
    finally:
        _scan_slots.release()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "127.0.0.1")
    print("SecureAudit Pro -> http://%s:%d" % (host, port))
    app.run(host=host, port=port, debug=False)
