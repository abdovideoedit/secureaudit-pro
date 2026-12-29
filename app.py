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
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
import urllib.error
import urllib.request
from urllib.parse import urlsplit, urlunsplit, urljoin, unquote, quote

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

# فحص التغطية الموسّع
DOH_ENDPOINT = "https://dns.google/resolve"
DOH_TIMEOUT = 4.0
DOH_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "TXT": 16}
MAX_PATHS = 9
PATH_BODY_CAP = 4096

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

MARK_SVG = (
    '<svg viewBox="0 0 40 40" aria-hidden="true" focusable="false">'
    '<path d="M20 3.2 34.4 11.4v17.2L20 36.8 5.6 28.6V11.4Z" fill="none" stroke="currentColor" '
    'stroke-width="2.4" stroke-linejoin="round"/>'
    '<path d="M13.2 26 20 12.4 26.8 26" fill="none" stroke="currentColor" stroke-width="2.4" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="M16.4 21.2h7.2" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/>'
    '</svg>'
)

STATUS_LABELS = {"pass": "سليم", "warn": "تحذير", "fail": "ناقص"}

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


def _http_get_once(url: str, deadline: float, want_body: bool = False, max_body: int = None,
                   method: str = "GET"):
    """طلب GET واحد، بدون متابعة redirect، على اتصال مثبّت."""
    parts = urlsplit(url)
    scheme = parts.scheme
    host = parts.hostname
    port = parts.port or (443 if scheme == "https" else 80)
    ips = _resolve(host, port)              # فحص SSRF هنا

    path = parts.path or "/"
    if parts.query:
        path = "%s?%s" % (path, parts.query)
    limit = max_body or MAX_SOURCE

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
        "%s %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: %s\r\n"
        "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n"
        "Accept-Language: ar,en;q=0.8\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n\r\n"
    ) % (method, path, host_header, USER_AGENT)

    body = b""
    truncated = False
    try:
        sock.sendall(req.encode("latin-1", "replace"))
        resp = http.client.HTTPResponse(sock, method=method)
        resp.begin()
        status = resp.status
        headers = {}
        cookies = []
        for key, value in resp.getheaders():
            key = key.strip().lower()
            if key == "set-cookie":
                cookies.append(value)
                continue
            headers[key] = (headers[key] + ", " + value) if key in headers else value
        if cookies:
            # القائمة الخام محفوظة عشان تحليل أعلام الكوكيز يبقى دقيق
            headers["set-cookie"] = ", ".join(cookies)
            headers["x-set-cookie-list"] = cookies
        if want_body:
            # بنقرأ أول 2 ميجا بس (+ بايت عشان نعرف لو فيه أكتر)
            try:
                body = resp.read(limit + 1)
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

    if len(body) > limit:
        body = body[:limit]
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
    result["cipher_bits"] = cipher[2] if cipher and len(cipher) > 2 else None


def _probe_protocols(host, ip, port, deadline):
    """هل السيرفر بيقبل كل إصدار TLS لوحده؟ None = مش قادرين نختبره من العميل."""
    out = {}
    for label, version in (
        ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
        ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
    ):
        if version is None or deadline - time.monotonic() < 1.0:
            out[label] = None
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
        except (ValueError, ssl.SSLError):
            out[label] = None      # OpenSSL عندنا رافض الإصدار ده — مش دليل على السيرفر
            continue
        raw = None
        try:
            raw = socket.create_connection((str(ip), port), timeout=CONNECT_TIMEOUT)
            sock = ctx.wrap_socket(raw, server_hostname=host)
            try:
                sock.close()
            except Exception:
                pass
            out[label] = True
        except (ssl.SSLError, OSError):
            out[label] = False
        finally:
            if raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass
    return out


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

    try:
        result["protocols"] = _probe_protocols(host, ips[0], port, deadline)
    except Exception:
        result["protocols"] = {}
    protos = result.get("protocols") or {}
    result["protocols_label"] = " · ".join(
        "%s %s" % (name.replace("TLSv", ""), "✓" if state else ("✗" if state is False else "؟"))
        for name, state in protos.items()) or None

    days = result["days_left"]
    version = result["version"] or ""
    problems = []
    if days is not None and days < 0:
        problems.append("الشهادة منتهية الصلاحية!")
    elif days is not None and days <= 30:
        problems.append("الشهادة هتنتهي خلال %d يوم." % days)
    if version not in ("TLSv1.2", "TLSv1.3"):
        problems.append("إصدار TLS قديم (%s)." % (version or "غير معروف"))
    protos = result.get("protocols") or {}
    legacy = [name for name in ("TLSv1.0", "TLSv1.1") if protos.get(name) is True]
    if legacy:
        problems.append("السيرفر لسه بيقبل %s — إصدارات مكسورة وممنوعة في PCI DSS." % " و".join(legacy))
    if not protos.get("TLSv1.2") and protos.get("TLSv1.2") is False:
        problems.append("مش بيقبل TLS 1.2.")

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



# --------------------------------------------------------------------------
# «إيه اللي ممكن يحصل» — أثر واقعي لكل نقطة، معايَر حسب الشدة
# --------------------------------------------------------------------------
IMPACT = {
    "Strict-Transport-Security":
        "من غير HSTS، أول طلب من الزائر بيفضل HTTP عادي، وأي حد على نفس الشبكة (واي فاي كافيه أو مطار) "
        "يقدر يحوّله لنسخة مزوّرة من الموقع. اللي بيخسره صاحب الموقع: زوار بيدخلوا بياناتهم في مكان غلط "
        "وهو مش عارف. دي مش اختراق لوحدها — بتزيد الخطر لما تتركب مع حاجة تانية.",
    "Content-Security-Policy":
        "المتصفح مش هيبقى عنده خط دفاع تاني لو ظهرت ثغرة XSS. الأثر الواقعي: أي مكان في الموقع بيعرض "
        "مدخلات مستخدمين يبقى ممكن يحمّل سكربت يقرأ اللي قدام المستخدم — كوكيز جلسة أو بيانات فورم. "
        "التكلفة: حسابات مستخدمين تتسرب. لوحدها مش ثغرة، بس بتحوّل أي XSS صغيرة لمشكلة كبيرة.",
    "X-Frame-Options":
        "صفحتك ممكن تتحمّل جوه صفحة تانية. النتيجة العملية: مستخدم بيدوس زرار وهو فاكر إنه في موقعك، "
        "فعمليات زي تحويل أو تأكيد تحصل باسمه. التكلفة: شكاوى واحتيال باسم الموقع، والثقة هي اللي بتتدفع.",
    "X-Content-Type-Options":
        "المتصفح ممكن يخمّن نوع الملف بدل ما ياخده من الرأس. عمليًا: ملف مرفوع أو محتوى من المستخدمين "
        "ممكن يتفسّر كصفحة ويشتغل. التكلفة: أي مكان في الموقع بيسمح برفع أو عرض محتوى بيبقى أخطر.",
    "Referrer-Policy":
        "الرابط الكامل للصفحة — وأحيانًا توكنات مكتوبة جواه — بيتبعت لمواقع تانية. اللي بيتكشف: مسارات "
        "المستخدمين ومعرّفات ممكن تكون جلسات. التكلفة: خصوصية المستخدمين، وتسهيل استغلال أي توكن مسرّب.",
    "Permissions-Policy":
        "صلاحيات المتصفح (كاميرا، ميكروفون، موقع) مفتوحة من غير قيد. الأثر: لو ظهر أي سكربت غريب في "
        "صفحتك، بيطلب الصلاحية في سياق موقعك وبيبان مقنع للمستخدم. التكلفة: طلبات صلاحيات مشروعة الشكل.",
    "SSL / TLS":
        "المشكلة هنا في الثقة والوقت مش في تسريب مباشر: لو الشهادة قربت تنتهي أو الإصدار قديم، المتصفح "
        "بيوقف الزائر بصفحة تحذير، وإصدارات TLS القديمة بتضعّف التشفير نفسه. التكلفة: زوار بيرجعوا "
        "ومبيعات/تسجيلات بتضيع، ومحتوى الاتصال ممكن يتقرأ في الظروف الغلط.",
    "التحويل من HTTP إلى HTTPS":
        "لو الموقع بيقدّم HTTP، كل اللي بيتبعت بيعدّي على الشبكة مقروء. التكلفة: كلمات سر وكوكيز "
        "ممكن تتقرأ على واي فاي عام، ومحتوى الصفحة ممكن يتغيّر قبل ما يوصل للزائر.",
    "سجلات A / AAAA":
        "مفيش أثر أمني مباشر — بس غياب IPv6 معناه إن مستخدمين على شبكات IPv6 بس مش هيوصلوا للموقع، "
        "وده بيبان كـ«الموقع واقع» عند جزء من الجمهور.",
    "سجلات MX (البريد)":
        "لو مفيش MX بالغلط، إيميلات العملاء (طلبات، شكاوى، استرجاع حساب) بترجع فاضية ومحدش بياخد باله. "
        "التكلفة: عملاء بيعتقدوا إنك مش بترد، وصفقات بتضيع في صمت.",
    "SPF (منع تزوير الإيميل)":
        "أي حد يقدر يبعت إيميلات باسم دومينك، والمستقبِل مش هيقدر يفرّق. التكلفة: حملات تصيّد باسم "
        "علامتك، وإيميلاتك الحقيقية تبدأ تترمي في السبام، وسمعة الدومين تنزل مع الوقت.",
    "DMARC":
        "من غير DMARC، مفيش سياسة بتقول للمستقبِل يعمل إيه مع الإيميل المزوّر، ومفيش تقارير توصلك. "
        "التكلفة: تصيّد باسمك بيمشي، وإنت آخر واحد يعرف إنه حصل.",
    "أعلام الكوكيز (Set-Cookie)":
        "الكوكي بدون Secure ممكن يتبعت على HTTP، وبدون HttpOnly أي سكربت في الصفحة يقدر يقراه، وبدون "
        "SameSite بيتبعت مع طلبات من مواقع تانية. التكلفة الواقعية: انتحال جلسة — حد ياخد الكوكي ويدخل "
        "مكان المستخدم من غير كلمة سر.",
    "مسارات حساسة مكشوفة":
        "ملف زي .git أو .env أو نسخة احتياطية لو متاح، أي حد يقدر يقرا محتواه. اللي بيتكشف: كود المصدر "
        "وبيانات الاتصال (قاعدة بيانات، مفاتيح API). التكلفة: تسريب بيانات ومفاتيح، وإعادة بناء الخدمة "
        "على حسابك — وده أخطر بند في التقرير لما يظهر.",
    "بصمة التقنيات":
        "إعلان إصدار السيرفر أو التقنية بيوفر على المهاجم خطوة: يعرف على طول أنهي ثغرات معروفة تنطبق. "
        "لوحده مش ثغرة — بس بيقلّل الوقت والمجهود المطلوبين.",
    "طرق HTTP المسموحة":
        "لو السيرفر بيقبل طرق كتابة أو تتبّع من أي حد، السطح المتاح للعبث بيكبر من غير داعي، وTRACE "
        "بيستخدم في هجمات على المتصفح نفسه. التكلفة: مساحة أكبر لأي محاولة، وإشعار أقل لو حصل تغيير.",
    "المحتوى المختلط (Mixed Content)":
        "الصفحة نفسها آمنة، بس ملف جواها بيتحمّل على HTTP — واللي بيعدّي على الشبكة يقدر يغيّره. "
        "النتيجة: كود مش بتاعك بيشتغل في صفحة بتاعتك، ونفس مخاطر XSS على صفحة حساسة. التكلفة: "
        "بيانات مستخدمين على صفحة واثقين فيها.",
    "robots.txt":
        "robots.txt ملف علني بيقراه أي حد. لو فيه مسارات إدارية أو نسخ احتياطية، فإنت بتدل الناس عليها "
        "بدل ما تخبيها. التكلفة: المهاجم بيوصل لصفحات مش المفروض يشوفها من غير أي تخمين.",
    "تخزين الردود الحساسة":
        "رد فيه بيانات مستخدم وبيتخزن في كاش مشترك (CDN أو بروكسي) ممكن يظهر لمستخدم تاني. التكلفة: "
        "تسريب بيانات حساب من غير أي اختراق — وده بيحصل فعلاً في مواقع كبيرة.",
    "السمعة في قوائم الحظر":
        "لو العنوان ظهر في قائمة حظر، إيميلات الموقع بتترفض عند كتير من المستقبِلين، والوصول لبعض "
        "الخدمات بيتقيّد. التكلفة: عملاء مش بيوصلهم الرد، ونماذج التسجيل بتفشل من غير سبب واضح.",
    "تسريبات معروفة للنطاق":
        "لما نطاقك يظهر في تسريب معروف، اللي بيتكشف غالبًا بيانات حسابات مستخدمينك: إيميلات وكلمات سر "
        "(مشفّرة أو لا)، وأحيانًا أسماء وأرقام. اللي بيحصل بعدها: تجربة نفس كلمات السر على مواقع تانية، "
        "ورسائل تصيّد مقنعة لأن اللي بيسأل عارف إن الشخص ده عميل عندك. التكلفة الحقيقية مش عندك انت — "
        "عند المستخدمين اللي وثقوا فيك.",
}


def _impact_default(item):
    if item.get("status") == "pass":
        return "مفيش أثر أمني معروف للنقطة دي — الفحص سليم ومفيش حاجة مستغلة من هنا."
    if item.get("status") == "warn":
        return ("مش ثغرة لوحدها، بس بتقلل هامش الأمان: بتزوّد فرصة نجاح أي مشكلة تانية، "
                "وبتخلّي اكتشافها أصعب على صاحب الموقع.")
    return ("بتفتح باب عملي: اللي بيلاقيها بيقدر يوصل لمعلومة أو يعمل حاجة كان المفروض متتاحش، "
            "والتكلفة بتظهر كبيانات مكشوفة أو ثقة مهدودة — مش لازم تتحوّل لهجوم كامل عشان توجع.")


def results_host(target):
    return urlsplit(target).hostname or target


def _item(name, status, message, value=None, fix=None):
    return {"name": name, "status": status, "message": message, "value": value, "fix": fix}


def _ar_count(n, one, two, few, many):
    """صيغة العدد بالعربي: 1، 2، 3-10، 11+."""
    if n == 1:
        return one
    if n == 2:
        return two
    if 3 <= n <= 10:
        return "%d %s" % (n, few)
    return "%d %s" % (n, many)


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
# DNS: A/AAAA و MX و SPF و DMARC (عبر DNS-over-HTTPS، من غير أي مكتبة زيادة)
# --------------------------------------------------------------------------
def _doh(name, rtype, deadline):
    """استعلام DNS واحد عبر DoH. بيرجّع ليستة نصية (ممكن تكون فاضية)."""
    remaining = min(DOH_TIMEOUT, deadline - time.monotonic())
    if remaining <= 0.5:
        raise ScanError("مفيش وقت كافي لاستعلام DNS.")
    url = "%s?name=%s&type=%s" % (DOH_ENDPOINT, quote(name, safe=""), quote(rtype, safe=""))
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json",
                                               "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=remaining) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ScanError("خدمة DNS مش متاحة من هنا (%s)." % exc.__class__.__name__)
    want = DOH_TYPES.get(rtype)
    out = []
    for answer in payload.get("Answer") or []:
        if want is not None and answer.get("type") != want:
            continue
        data = (answer.get("data") or "").strip()
        if data:
            out.append(data)
    return out


def _txt_clean(records):
    """TXT بيرجع بين علامات اقتباس وممكن يتقسم لأجزاء — بنلزقهم في نص واحد."""
    out = []
    for raw in records:
        out.append(raw.strip().strip('"').replace('" "', "").strip())
    return out


def check_dns(host, deadline):
    items = []
    apex = host[4:] if host.lower().startswith("www.") else host

    # --- A / AAAA
    a_list, aaaa_list = [], []
    for family, bucket in ((socket.AF_INET, a_list), (socket.AF_INET6, aaaa_list)):
        try:
            for info in socket.getaddrinfo(host, None, family, socket.SOCK_STREAM):
                ip = info[4][0]
                if ip not in bucket:
                    bucket.append(ip)
        except (socket.gaierror, OSError):
            pass
    if a_list:
        msg = "النطاق بيتحل على %s." % "، ".join(a_list[:3])
        if aaaa_list:
            msg += " وفيه عنوان IPv6 كمان (%s)." % aaaa_list[0]
        else:
            msg += " مفيش سجل AAAA — يعني مفيش وصول على شبكات IPv6 فقط."
        value = "A: %s" % "، ".join(a_list)
        if aaaa_list:
            value += " | AAAA: %s" % "، ".join(aaaa_list)
        items.append(_item("سجلات A / AAAA", "pass", msg, value, None))
    else:
        items.append(_item("سجلات A / AAAA", "fail",
                           "مفيش عنوان IPv4 ظاهر للنطاق ده من هنا.", None,
                           "اتأكد إن سجل A موجود عند مزوّد الـDNS."))

    # --- MX
    try:
        mx = _doh(apex, "MX", deadline)
        if mx:
            cleaned = sorted(mx, key=lambda r: int(r.split()[0]) if r.split() and r.split()[0].isdigit() else 999)
            shown = "، ".join(cleaned[:3])
            items.append(_item("سجلات MX (البريد)", "pass",
                               "الدومين عنده %s لاستقبال الإيميل." % _ar_count(len(cleaned), "سجل MX واحد", "سجلين MX", "سجلات MX", "سجل MX"),
                               shown, None))
        else:
            items.append(_item("سجلات MX (البريد)", "warn",
                               "مفيش سجل MX — الدومين مش بيستقبل إيميل. لو ده مقصود، تمام؛ لو لأ، الرسائل هتضيع.",
                               None, "example.com.  MX  10  mail.example.com."))
    except ScanError as exc:
        items.append(_item("سجلات MX (البريد)", "warn", str(exc), None, None))

    # --- SPF
    try:
        txts = _txt_clean(_doh(apex, "TXT", deadline))
        spf = [t for t in txts if t.lower().startswith("v=spf1")]
        if not spf:
            items.append(_item("SPF (منع تزوير الإيميل)", "warn",
                               "مفيش سجل SPF — أي حد يقدر يبعت إيميلات باسم الدومين ده ومن غير ما يبان.",
                               None, "example.com.  TXT  \"v=spf1 include:_spf.google.com -all\""))
        else:
            record = spf[0]
            low = record.lower()
            if "+all" in low:
                items.append(_item("SPF (منع تزوير الإيميل)", "fail",
                                   "الـSPF فيه +all — يعني بيسمح لأي سيرفر في الدنيا يبعت باسم الدومين. ده أسوأ من إنه مش موجود.",
                                   record, "استبدل +all بـ -all بعد ما تحدد السيرفرات المسموحة."))
            elif low.rstrip().endswith("-all") or "-all" in low:
                items.append(_item("SPF (منع تزوير الإيميل)", "pass",
                                   "سجل SPF موجود وبيقفل السيرفرات غير المسموحة (-all).", record, None))
            else:
                items.append(_item("SPF (منع تزوير الإيميل)", "warn",
                                   "سجل SPF موجود بس مش بيقفل بصرامة (~all أو ?all) — التزوير بيعدي على الأغلب.",
                                   record, "خلّي آخر السجل -all."))
    except ScanError as exc:
        items.append(_item("SPF (منع تزوير الإيميل)", "warn", str(exc), None, None))

    # --- DMARC
    try:
        dmarc_txt = _txt_clean(_doh("_dmarc." + apex, "TXT", deadline))
        dmarc = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            items.append(_item("DMARC", "warn",
                               "مفيش سجل DMARC — مفيش سياسة بتقول للمستقبِل يعمل إيه مع الإيميل المزوّر، ومفيش تقارير توصلك.",
                               None, "_dmarc.example.com.  TXT  \"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com\""))
        else:
            record = dmarc[0]
            low = record.lower()
            if "p=none" in low:
                items.append(_item("DMARC", "warn",
                                   "DMARC موجود بس p=none — بيراقب بس ومش بيمنع أي حاجة.", record,
                                   "ابدأ بـ p=quarantine وبعدها p=reject."))
            else:
                items.append(_item("DMARC", "pass",
                                   "DMARC موجود بسياسة بتوقف التزوير.", record, None))
    except ScanError as exc:
        items.append(_item("DMARC", "warn", str(exc), None, None))

    return items


# --------------------------------------------------------------------------
# أعلام الكوكيز
# --------------------------------------------------------------------------
def check_cookies(headers):
    raw = headers.get("x-set-cookie-list") or []
    if not raw:
        return [_item("أعلام الكوكيز (Set-Cookie)", "pass",
                      "الصفحة دي مش بتحط أي كوكي في ردها الأول — مفيش كوكيز محتاجة تأمين.", None, None)]
    details, bad_secure, bad_http, bad_same, names = [], 0, 0, 0, []
    for cookie in raw:
        parts = [p.strip() for p in cookie.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip() or "(بدون اسم)"
        names.append(name)
        flags = [p.lower() for p in parts[1:]]
        missing = []
        if not any(f == "secure" for f in flags):
            missing.append("Secure")
            bad_secure += 1
        if not any(f == "httponly" for f in flags):
            missing.append("HttpOnly")
            bad_http += 1
        if not any(f.startswith("samesite") for f in flags):
            missing.append("SameSite")
            bad_same += 1
        details.append("%s — %s" % (name, "ناقص: " + "، ".join(missing) if missing else "كله تمام"))
    total = len(names)
    if not total:
        return [_item("أعلام الكوكيز (Set-Cookie)", "pass", "مفيش كوكيز مفهومة في رد الصفحة.", None, None)]
    if bad_secure:
        status = "fail"
        msg = "%s فيهم %s من غير Secure — الكوكي بيتبعت على HTTP عادي وممكن يتسرق على شبكة مفتوحة." % (
            _ar_count(total, "كوكي واحد", "كوكيز", "كوكيز", "كوكي"), _ar_count(bad_secure, "واحد", "اتنين", "أعلام", "علم"))
    elif bad_http or bad_same:
        status = "warn"
        msg = "%s، وفيهم %s من غير HttpOnly و%s من غير SameSite — ده بيوسّع تأثير أي XSS أو CSRF." % (
            _ar_count(total, "كوكي واحد", "كوكيز", "كوكيز", "كوكي"),
            _ar_count(bad_http, "واحد", "اتنين", "أعلام", "علم"),
            _ar_count(bad_same, "واحد", "اتنين", "أعلام", "علم"))
    else:
        status = "pass"
        msg = "%s وكلهم بـ Secure و HttpOnly و SameSite." % _ar_count(total, "كوكي واحد", "كوكيز", "كوكيز", "كوكي")
    fix = None
    if status != "pass":
        fix = ('Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Path=/\n'
               '# Nginx: proxy_cookie_path / "/; Secure; HttpOnly; SameSite=Lax";')
    return [_item("أعلام الكوكيز (Set-Cookie)", status, msg, " · ".join(details), fix)]


# --------------------------------------------------------------------------
# مسارات حساسة معتادة (GET سلبي، من غير أي استغلال)
# --------------------------------------------------------------------------
SENSITIVE_PATHS = [
    ("/.git/HEAD", "ref:"),
    ("/.env", "="),
    ("/.env.bak", "="),
    ("/backup.zip", None),
    ("/backup.sql", None),
    ("/wp-config.php.bak", None),
    ("/server-status", "apache server status"),
    ("/.DS_Store", None),
    ("/phpinfo.php", "phpinfo"),
]

PATH_FIX = ("location ~ /\.(git|env|ds_store) { deny all; return 404; }\n"
            "location ~* \\.(bak|sql|zip|old|swp|tar|gz)$ { deny all; return 404; }\n"
            "location = /server-status { deny all; return 404; }")


def check_paths(base_url, deadline):
    base = base_url.rstrip("/")
    found, errors = [], 0
    for path, marker in SENSITIVE_PATHS:
        if deadline - time.monotonic() < 1.5:
            errors += 1
            break
        try:
            status, headers, _tls, body, _tr = _http_get_once(
                base + path, deadline, want_body=True, max_body=PATH_BODY_CAP)
        except ScanError:
            errors += 1
            continue
        if status != 200:
            continue
        ctype = (headers.get("content-type") or "").lower()
        if marker:
            text = body.decode("latin-1", "replace").lower()
            if marker not in text:
                continue
        else:
            if "text/html" in ctype and path not in ("/backup.zip", "/backup.sql"):
                continue
        size = headers.get("content-length")
        found.append("%s (200%s)" % (path, ", %s بايت" % size if size else ""))
    total = len(SENSITIVE_PATHS)
    if found:
        return [_item("مسارات حساسة مكشوفة", "fail",
                      "%s من %s مسار معتاد متاح للقراءة من أي حد على النت." % (
                          _ar_count(len(found), "مسار واحد", "مسارين", "مسارات", "مسار"), total),
                      " · ".join(found), PATH_FIX)]
    msg = "اتفحص %s معتاد (‎.git، ‎.env، نسخ احتياطية، server-status، phpinfo) ومفيش حاجة منهم متاحة." % _ar_count(total, "مسار واحد", "مسارين", "مسارات", "مسار")
    if errors:
        msg += " (فيه %s مقدرناش نكمله بسبب المهلة.)" % _ar_count(errors, "مسار", "مسارين", "مسارات", "مسار")
    return [_item("مسارات حساسة مكشوفة", "pass" if not errors else "warn", msg, None, None)]


# --------------------------------------------------------------------------
# بصمة التقنيات من الرؤوس والكود
# --------------------------------------------------------------------------
_TECH_HTML = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"/_next/static", "Next.js"),
    (r"__NEXT_DATA__", "Next.js"),
    (r"cdn\.shopify\.com", "Shopify"),
    (r"drupal-settings-json|sites/default/files", "Drupal"),
    (r'csrf-token" content="[^"]*"', "Rails"),
    (r"laravel", "Laravel"),
    (r"jquery[.-]?([0-9]+\.[0-9]+\.[0-9]+)?", "jQuery"),
    (r"bootstrap[.-]?([0-9]+\.[0-9]+)", "Bootstrap"),
    (r"react(?:-dom)?(?:\.production)?\.min\.js", "React"),
    (r"googletagmanager\.com", "Google Tag Manager"),
    (r"google-analytics\.com|gtag\(", "Google Analytics"),
    (r"cloudflare", "Cloudflare"),
]
_COOKIE_TECH = [
    ("phpsessid", "PHP"), ("jsessionid", "Java"), ("laravel_session", "Laravel"),
    ("asp.net_sessionid", "ASP.NET"), ("cf_clearance", "Cloudflare (cookie)"),
]


def fingerprint_tech(headers, html):
    found, leaks = [], []
    server = headers.get("server")
    if server:
        found.append(server)
        if re.search(r"\d+\.\d+", server):
            leaks.append(server)
    powered = headers.get("x-powered-by")
    if powered:
        found.append("X-Powered-By: %s" % powered)
        leaks.append(powered)
    if headers.get("cf-ray") and not any("cloudflare" in f.lower() for f in found):
        found.append("Cloudflare")
    if headers.get("x-aspnet-version"):
        found.append("ASP.NET %s" % headers["x-aspnet-version"])
        leaks.append("ASP.NET " + headers["x-aspnet-version"])
    for cookie in (headers.get("x-set-cookie-list") or []):
        low = cookie.lower()
        for needle, label in _COOKIE_TECH:
            if needle in low and label not in found:
                found.append(label)
    text = html or ""
    for pattern, label in _TECH_HTML:
        if any(label.lower() in f.lower() for f in found):
            continue
        m = re.search(pattern, text, re.I)
        if m:
            found.append(label)
            g = m.group(1) if m.lastindex else None
            if g and re.match(r"^[0-9]", g) and label in ("jQuery", "Bootstrap"):
                leaks.append("%s %s" % (label, g))
    if not found:
        return [_item("بصمة التقنيات", "pass",
                      "مفيش بصمة واضحة من الرؤوس أو الكود — الموقع مخبّي تفاصيل السيرفر.", None, None)]
    msg = "التقنيات الظاهرة: %s." % "، ".join(found[:8])
    if leaks:
        msg += " وفيه %s بيعلن إصداره — بيسهّل على المهاجم يعرف الثغرات المناسبة." % "، ".join(leaks[:4])
        return [_item("بصمة التقنيات", "warn", msg, " · ".join(found[:10]), None)]
    return [_item("بصمة التقنيات", "pass", msg, " · ".join(found[:10]), None)]


# --------------------------------------------------------------------------
# السمعة: قوائم حظر عامة عبر DNSBL (DoH)
# --------------------------------------------------------------------------
DNSBL_ZONES = [("zen.spamhaus.org", "Spamhaus ZEN"), ("bl.spamcop.net", "SpamCop")]


def check_reputation(ips, deadline):
    v4 = [str(ip) for ip in (ips or []) if ":" not in str(ip)]
    if not v4:
        return [_item("السمعة في قوائم الحظر", "warn",
                      "مفيش عنوان IPv4 نقدر نفحصه في قوائم الحظر العامة.", None, None)]
    rev = ".".join(reversed(v4[0].split(".")))
    listed, clean, unknown = [], [], []
    for zone, label in DNSBL_ZONES:
        try:
            answers = _doh("%s.%s" % (rev, zone), "A", deadline)
        except ScanError:
            unknown.append(label)
            continue
        if not answers:
            clean.append(label)
            continue
        if any(a.startswith("127.255.255.") for a in answers):
            unknown.append(label)      # استعلام محجوب/مرفوض — مش معناها إنه نضيف
            continue
        listed.append(label)
    if listed:
        return [_item("السمعة في قوائم الحظر", "fail",
                      "عنوان السيرفر (%s) ظاهر في: %s — يعني إيميلات الموقع ممكن تترفض عند ناس كتير." % (
                          v4[0], "، ".join(listed)), None,
                      "اطلب رفع الحظر من القائمة، واتأكد إن السيرفر مش بيبعت سبام.")]
    if clean and not unknown:
        return [_item("السمعة في قوائم الحظر", "pass",
                      "اتأكدنا من %s — عنوان السيرفر مش موجود فيهم." % " و".join(clean), None, None)]
    if clean:
        return [_item("السمعة في قوائم الحظر", "warn",
                      "نضيف في %s، بس مقدرناش نتحقق من %s (الخدمة مش متاحة من هنا). مش بنخمّن نتيجة." % (
                          " و".join(clean), " و".join(unknown)), None, None)]
    return [_item("السمعة في قوائم الحظر", "warn",
                  "مقدرناش نتحقق من قوائم الحظر (%s) — الخدمة مش متاحة من هنا، فمفيش نتيجة بنخترعها." % "، ".join(unknown),
                  None, None)]



# --------------------------------------------------------------------------
# تسريبات معروفة (Have I Been Pwned)
#   * قائمة التسريبات العامة (breaches) مجانية من غير مفتاح، فبنفحص بيها
#     النطاق نفسه: هل النطاق ده ظهر في تسريب معروف؟
#   * فحص إيميل بعينه محتاج مفتاح HIBP API (مدفوع). من غير مفتاح بنقول كده
#     صراحةً في كارت واضح — مش بنخترع نتيجة ولا بنلمّح إننا فحصنا.
# --------------------------------------------------------------------------
HIBP_BREACHES_URL = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_ACCOUNT_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/%s"
HIBP_TIMEOUT = 8.0
HIBP_CACHE_TTL = 6 * 3600
HIBP_UA = "SecureAuditPro/2.0 (defensive breach lookup)"
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}$")
BREACH_NAME = "تسريبات معروفة للنطاق"

_hibp_cache = {"at": 0.0, "data": None}
_hibp_lock = threading.Lock()


def _hibp_get(url, api_key=None):
    headers = {"User-Agent": HIBP_UA, "Accept": "application/json"}
    if api_key:
        headers["hibp-api-key"] = api_key
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=HIBP_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def hibp_all_breaches():
    """كل التسريبات المسجّلة — مجاني من غير مفتاح، ومخزّن 6 ساعات في الذاكرة."""
    with _hibp_lock:
        cached = _hibp_cache["data"]
        fresh = (time.time() - _hibp_cache["at"]) < HIBP_CACHE_TTL
    if cached and fresh:
        return cached
    try:
        data = _hibp_get(HIBP_BREACHES_URL)
    except Exception:
        raise ScanError("مقدرناش نوصل لقائمة التسريبات (Have I Been Pwned) دلوقتي، فمفيش نتيجة بنخترعها.")
    if not isinstance(data, list):
        raise ScanError("رد قائمة التسريبات مش بالشكل المتوقع، فمفيش نتيجة بنخترعها.")
    with _hibp_lock:
        _hibp_cache["data"] = data
        _hibp_cache["at"] = time.time()
    return data


def _apex(host):
    h = (host or "").lower().strip(".")
    if h.startswith("www."):
        h = h[4:]
    return h


def _breach_facts(b):
    bits = []
    if b.get("BreachDate"):
        bits.append("تاريخ التسريب: %s" % b["BreachDate"])
    if b.get("PwnCount"):
        try:
            bits.append("حسابات متأثرة: %s" % format(int(b["PwnCount"]), ","))
        except (TypeError, ValueError):
            pass
    classes = b.get("DataClasses") or []
    if classes:
        bits.append("أنواع البيانات: %s" % "، ".join(classes[:8]))
    return " | ".join(bits) or None


def check_breach_domain(host):
    """فحص مجاني: هل نطاق الموقع ظاهر في أي تسريب معروف في HIBP؟"""
    apex = _apex(host)
    if not apex:
        return [_item(BREACH_NAME, "warn", "مقدرناش نحدد نطاق الموقع من الرابط، فمفيش فحص تسريبات.", None, None)]
    try:
        all_breaches = hibp_all_breaches()
    except ScanError as exc:
        return [_item(BREACH_NAME, "warn", str(exc), None, None)]
    matches = []
    for b in all_breaches:
        dom = (b.get("Domain") or "").lower().strip(".")
        if dom and (apex == dom or apex.endswith("." + dom)):
            matches.append(b)
    if not matches:
        return [_item(BREACH_NAME, "pass",
                      "النطاق مش موجود في أي تسريب من %d تسريب مسجّل في Have I Been Pwned. "
                      "ده مش ضمان إن مفيش تسريب حصل ومحدش عرفه، بس مفيش تسريب معروف مرتبط بالنطاق ده."
                      % len(all_breaches), None, None)]
    matches.sort(key=lambda b: (b.get("BreachDate") or ""), reverse=True)
    names = "، ".join("«%s» (%s)" % (b.get("Title") or b.get("Name") or "؟", b.get("BreachDate") or "؟")
                      for b in matches[:5])
    more = "" if len(matches) <= 5 else " وغيرها %d" % (len(matches) - 5)
    value = " | ".join(v for v in [_breach_facts(b) for b in matches[:3]] if v) or None
    return [_item(BREACH_NAME, "fail",
                  "النطاق ظهر في %s: %s%s." % (
                      _ar_count(len(matches), "تسريب واحد", "تسريبين", "تسريبات", "تسريب"), names, more),
                  value,
                  "غيّر كلمات السر المرتبطة بالنطاق، فعّل التحقق بخطوتين، وبلّغ المستخدمين لو بياناتهم اتكشفت.")]


def _clean_domain_input(raw):
    h = (raw or "").strip().lower()
    if "://" in h:
        h = urlsplit(h).hostname or ""
    else:
        h = h.split("/")[0].split("?")[0]
    h = h.split(":")[0].strip(".")
    if not h or "." not in h or " " in h or len(h) > 253:
        raise ScanError("ده مش نطاق صالح. اكتب زي example.com")
    return h


def breach_domain_report(raw):
    apex = _clean_domain_input(raw)
    items = check_breach_domain(apex)
    status = items[0]["status"]
    if status == "fail":
        verdict = "النطاق ده ظاهر في تسريبات معروفة."
    elif status == "pass":
        verdict = "النطاق مش ظاهر في أي تسريب معروف."
    else:
        verdict = "مقدرناش نتحقق من قائمة التسريبات دلوقتي."
    return items, verdict


def breach_email_report(addr):
    addr = (addr or "").strip()
    if not EMAIL_RE.match(addr):
        raise ScanError("ده مش إيميل صالح.")
    key = (os.environ.get("HIBP_API_KEY") or "").strip()
    if not key:
        return ([_item("فحص الإيميل: محتاج مفتاح API", "warn",
                       "فحص إيميل بعينه في Have I Been Pwned محتاج مفتاح HIBP API مدفوع. "
                       "من غير مفتاح الأداة مش بتعمل الفحص ومش بتدّعي إنها عملته. "
                       "اللي الكارت ده بيمثله: طلب واحد للـAPI بيرجّع كل التسريبات اللي الإيميل ده ظهر فيها، "
                       "بتاريخ كل تسريب وأنواع البيانات المكشوفة. "
                       "ولو عايز تفحص دلوقتي مجانًا، اعملها يدويًا على haveibeenpwned.com — نفس المصدر ونفس النتيجة.",
                       None,
                       "HIBP_API_KEY=<المفتاح>   # في متغيرات بيئة السيرفر على Render")],
                "مفيش فحص إيميل من غير مفتاح HIBP API — الكارت تحت بيقول بالظبط إيه اللي كان هيتعمل.")
    try:
        data = _hibp_get(HIBP_ACCOUNT_URL % quote(addr, safe=""), api_key=key)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return ([_item("تسريبات الإيميل", "pass", "الإيميل مش موجود في أي تسريب معروف في HIBP.", None, None)],
                    "الإيميل مش ظاهر في أي تسريب معروف.")
        if exc.code == 401:
            return ([_item("تسريبات الإيميل", "warn", "مفتاح HIBP API مرفوض (401). اتأكد إنه صح ومفعّل.", None, None)],
                    "المفتاح مرفوض.")
        if exc.code == 429:
            return ([_item("تسريبات الإيميل", "warn", "حد الطلبات على HIBP خلص دلوقتي (429). جرّب بعد شوية.", None, None)],
                    "الخدمة رفضت الطلب مؤقتًا.")
        return ([_item("تسريبات الإيميل", "warn", "الخدمة رجّعت خطأ (%d)، فمفيش نتيجة بنخترعها." % exc.code, None, None)],
                "حصل خطأ من الخدمة.")
    except Exception:
        return ([_item("تسريبات الإيميل", "warn", "مقدرناش نوصل لـHave I Been Pwned دلوقتي، فمفيش نتيجة بنخترعها.", None, None)],
                "مقدرناش نتحقق دلوقتي.")
    if not isinstance(data, list) or not data:
        return ([_item("تسريبات الإيميل", "pass", "الإيميل مش موجود في أي تسريب معروف في HIBP.", None, None)],
                "الإيميل مش ظاهر في أي تسريب معروف.")
    data.sort(key=lambda b: (b.get("BreachDate") or ""), reverse=True)
    items = []
    for b in data[:10]:
        items.append(_item("تسريب: %s" % (b.get("Title") or "؟"), "fail",
                           "الإيميل ظهر في تسريب «%s» بتاريخ %s. البيانات المكشوفة: %s." % (
                               b.get("Title") or "؟", b.get("BreachDate") or "غير معلن",
                               "، ".join((b.get("DataClasses") or [])[:6]) or "غير محددة"),
                           _breach_facts(b),
                           "غيّر كلمة السر بتاعة الإيميل ده على الموقع ده فورًا، وفعّل التحقق بخطوتين."))
    return items, "الإيميل ظاهر في %s." % _ar_count(len(data), "تسريب واحد", "تسريبين", "تسريبات", "تسريب")


# --------------------------------------------------------------------------
# فحوصات إضافية: طرق HTTP، محتوى مختلط، robots.txt، تخزين مؤقت
# --------------------------------------------------------------------------
RISKY_METHODS = ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT")


def check_methods(base_url, deadline):
    base = base_url.rstrip("/")
    try:
        status, headers, _t, _b, _tr = _http_get_once(base, deadline, want_body=False, method="OPTIONS")
    except ScanError:
        return [_item("طرق HTTP المسموحة", "warn",
                      "مقدرناش نقرأ طرق HTTP من السيرفر (الطلب اترفض أو ما ردّش).", None, None)]
    allow = headers.get("allow")
    if not allow:
        return [_item("طرق HTTP المسموحة", "pass",
                      "السيرفر مش بيعلن طرق غير معتادة (رد %d من غير Allow)." % status, None, None)]
    upper = allow.upper()
    bad = [m for m in RISKY_METHODS if m in upper]
    if not bad:
        return [_item("طرق HTTP المسموحة", "pass",
                      "الطرق المعلنة معتادة للقراءة بس.", allow, None)]
    if "TRACE" in bad:
        return [_item("طرق HTTP المسموحة", "fail",
                      "السيرفر معلن TRACE — ده بيسمح برد الطلب زي ما هو، وبيستخدم في هجمات على المتصفح.",
                      allow, "if ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }")]
    return [_item("طرق HTTP المسموحة", "warn",
                  "السيرفر معلن طرق كتابة (%s) — لو مش مستخدمة فعلاً، الأفضل تتقفل." % "، ".join(bad),
                  allow, "if ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }")]


def check_mixed_content(html, final_url):
    if not html or urlsplit(final_url).scheme != "https":
        return []
    insecure = re.findall(r'(?:src|href)\s*=\s*["\']http://([^"\'/\s>]+)', html, re.I)
    if not insecure:
        return [_item("المحتوى المختلط (Mixed Content)", "pass",
                      "كل الملفات المربوطة في الصفحة بتتحمّل على HTTPS — مفيش محتوى مختلط.", None, None)]
    hosts = sorted({h.lower() for h in insecure})
    return [_item("المحتوى المختلط (Mixed Content)", "fail",
                  "الصفحة HTTPS بس بتحمّل %s على HTTP — المتصفح بيمنع بعضهم وبيحمّل بعض، واللي بيتحمّل مش مضمون."
                  % _ar_count(len(hosts), "ملف واحد", "ملفين", "ملفات", "ملف"),
                  " · ".join(hosts[:6]),
                  "خلّي كل الروابط absolute على https:// أو relative، وحدّث أي مورد خارجي لنسخته الآمنة.")]


ROBOTS_SENSITIVE = ("admin", "backup", "config", ".git", "phpmyadmin", "private", "db", "sql", "staging", "test")


def check_robots(base_url, deadline):
    base = base_url.rstrip("/")
    try:
        status, _h, _t, body, _tr = _http_get_once(base + "/robots.txt", deadline,
                                                   want_body=True, max_body=64 * 1024)
    except ScanError:
        return [_item("robots.txt", "warn", "مقدرناش نقرأ robots.txt من هنا.", None, None)]
    if status != 200:
        return [_item("robots.txt", "pass", "مفيش robots.txt متاح (رد %d) — مفيش مسارات مكشوفة منه." % status, None, None)]
    text = body.decode("latin-1", "replace")
    disallows = [ln.split(":", 1)[1].strip() for ln in text.splitlines()
                 if ln.strip().lower().startswith("disallow:") and ":" in ln]
    risky = [p for p in disallows if any(word in p.lower() for word in ROBOTS_SENSITIVE)]
    if risky:
        return [_item("robots.txt", "warn",
                      "robots.txt بيعلن %s حساسة — الملف علني، فأي حد بيقراه بيعرف فين تلف وتدور."
                      % _ar_count(len(risky), "مسار", "مسارين", "مسارات", "مسار"),
                      " · ".join(risky[:6]),
                      "شيل المسارات الإدارية من robots.txt، وامنع الوصول لها بالصلاحيات مش بالإخفاء.")]
    return [_item("robots.txt", "pass",
                  "robots.txt موجود ومفيهوش مسارات إدارية أو نسخ احتياطية معلنة.", None, None)]


def check_caching(headers):
    cache = (headers.get("cache-control") or "").lower()
    cookies = headers.get("x-set-cookie-list") or []
    if "no-store" in cache or "private" in cache:
        return [_item("تخزين الردود الحساسة", "pass",
                      "الرد معلّم إنه مش يتخزن (%s)." % (cache or "no-store"), cache or None, None)]
    if cookies and ("public" in cache or not cache):
        return [_item("تخزين الردود الحساسة", "warn",
                      "الرد بيحط كوكيز وفي نفس الوقت مش معلّم private/no-store — كاش مشترك (CDN أو بروكسي) "
                      "ممكن يخزنه ويوريه لمستخدم تاني.",
                      cache or None,
                      "add_header Cache-Control \"no-store, private\" always;")]
    if not cache:
        return [_item("تخزين الردود الحساسة", "pass",
                      "مفيش كوكيز في الرد، فغياب Cache-Control مش مشكلة أمنية هنا.", None, None)]
    return [_item("تخزين الردود الحساسة", "pass",
                  "الرد معلّم بكاش عام ومفيش كوكيز جواه — طبيعي لصفحة علنية.", cache, None)]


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
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>SecureAudit Pro — Abdelrahman Mohammed</title>
<link rel="stylesheet" href="/ui.css">
</head>
<body class="{{ page_class }}">

<div class="progress" id="progress" aria-hidden="true">
  <div class="progress-inner">
    <div class="progress-mark">{{ mark_svg|safe }}</div>
    <p class="progress-title">جاري فحص الموقع…</p>
    <div class="bar"><span class="bar-fill" id="barfill"></span></div>
    <ul class="steps" id="steps">
      <li class="step is-active" data-step="0">بنحل اسم النطاق ونتأكد إنه مش عنوان داخلي</li>
      <li class="step" data-step="1">بنفتح اتصال آمن ونقرأ رؤوس الأمان</li>
      <li class="step" data-step="2">بنفحص شهادة SSL وإصدار TLS</li>
      <li class="step" data-step="3">بنجهّز التقرير وكود الصفحة</li>
    </ul>
  </div>
</div>

<header class="topbar">
  <a class="brand" href="/">
    <span class="mark">{{ mark_svg|safe }}</span>
    <span class="brand-text">
      <strong>SecureAudit<span class="brand-accent">Pro</span></strong>
      <small>by Abdelrahman Mohammed</small>
    </span>
  </a>
  <nav class="topnav">
    <a class="navlink" href="/">فحص جديد</a>
    <a class="navlink" href="/breach">التسريبات</a>
  </nav>
</header>

<main class="page">
{% if results %}
  <section class="report-head">
    <p class="eyebrow">تقرير الفحص</p>
    <h1 class="report-title">نتيجة فحص <span class="mono">{{ results.host }}</span></h1>
    <p class="lede">{{ results.verdict }}</p>
  </section>

  <section class="summary card reveal" style="--d:0ms">
    <div class="score">
      <svg class="ring" viewBox="0 0 120 120" role="img" aria-label="نسبة الرؤوس السليمة">
        <circle class="ring-track" cx="60" cy="60" r="52"></circle>
        <circle class="ring-value" id="ringValue" cx="60" cy="60" r="52"
                data-score="{{ results.score }}" data-tone="{{ results.tone }}"
                style="stroke-dashoffset:{{ results.ring_offset }}"></circle>
      </svg>
      <div class="score-label">
        <span class="score-num" id="scoreNum" data-target="{{ results.score }}">{{ results.score }}</span><span class="score-pct">%</span>
        <small>رؤوس سليمة</small>
      </div>
    </div>
    <div class="summary-body">
      <dl class="facts">
        <div><dt>الهدف</dt><dd class="mono">{{ results.target }}</dd></div>
        {% if results.final_url != results.target %}
        <div><dt>الرابط النهائي</dt><dd class="mono">{{ results.final_url }}</dd></div>
        {% endif %}
        <div><dt>كود الحالة</dt><dd class="mono">{{ results.status }}</dd></div>
        <div><dt>تحويلات</dt><dd class="mono">{{ results.redirects }}</dd></div>
        <div><dt>وقت الفحص</dt><dd class="mono">{{ results.timestamp }}</dd></div>
      </dl>
      <div class="meters">
        <div class="meter">
          <span class="meter-label">ناقص</span>
          <span class="meter-track"><span class="meter-fill fail" data-w="{{ results.bars.fail }}" style="width:{{ results.bars.fail }}%"></span></span>
          <span class="meter-num mono">{{ results.counts.fail }}</span>
        </div>
        <div class="meter">
          <span class="meter-label">تحذير</span>
          <span class="meter-track"><span class="meter-fill warn" data-w="{{ results.bars.warn }}" style="width:{{ results.bars.warn }}%"></span></span>
          <span class="meter-num mono">{{ results.counts.warn }}</span>
        </div>
        <div class="meter">
          <span class="meter-label">سليم</span>
          <span class="meter-track"><span class="meter-fill pass" data-w="{{ results.bars.pass }}" style="width:{{ results.bars.pass }}%"></span></span>
          <span class="meter-num mono">{{ results.counts.pass }}</span>
        </div>
      </div>
    </div>
  </section>

  <h2 class="section-title"><span class="section-num">01</span> رؤوس الأمان</h2>
  <ol class="findings">
    {% for item in results.headers %}
    <li class="finding {{ item.status }} reveal" style="--d:{{ loop.index0 * 45 }}ms">
      <span class="finding-num mono">{{ '%02d'|format(item.n) }}</span>
      <div class="finding-body">
        <div class="finding-top">
          <h3 class="mono">{{ item.name }}</h3>
          <span class="chip {{ item.status }}">{{ item.label }}</span>
        </div>
        <p class="finding-text">{{ item.message }}</p>
        {% if item.value %}
          {% if item.value|length > 220 %}
            <details class="value-fold"><summary>عرض قيمة الرأس ({{ item.value|length }} حرف)</summary><code class="value mono">{{ item.value }}</code></details>
          {% else %}
            <code class="value mono">{{ item.value }}</code>
          {% endif %}
        {% endif %}
        {% if item.impact %}<div class="impact"><span class="impact-label">إيه اللي ممكن يحصل</span><p>{{ item.impact }}</p></div>{% endif %}
        {% if item.status != 'pass' and item.fix %}<pre class="fix mono">{{ item.fix }}</pre>{% endif %}
      </div>
    </li>
    {% endfor %}
  </ol>

  <h2 class="section-title"><span class="section-num">02</span> الشهادة و TLS</h2>
  <ol class="findings" start="{{ results.ssl.n }}">
    <li class="finding {{ results.ssl.status }} reveal" style="--d:0ms">
      <span class="finding-num mono">{{ '%02d'|format(results.ssl.n) }}</span>
      <div class="finding-body">
        <div class="finding-top">
          <h3 class="mono">SSL / TLS</h3>
          <span class="chip {{ results.ssl.status }}">{{ results.ssl.label }}</span>
        </div>
        <p class="finding-text">{{ results.ssl.message }}</p>
        <dl class="mini-facts">
          {% if results.ssl.issuer %}<div><dt>الجهة المصدرة</dt><dd>{{ results.ssl.issuer }}</dd></div>{% endif %}
          {% if results.ssl.expiry %}<div><dt>تاريخ الانتهاء</dt><dd class="mono">{{ results.ssl.expiry }}</dd></div>{% endif %}
          {% if results.ssl.days_left is not none %}<div><dt>الأيام الباقية</dt><dd class="mono">{{ results.ssl.days_left }}</dd></div>{% endif %}
          {% if results.ssl.version %}<div><dt>إصدار TLS</dt><dd class="mono">{{ results.ssl.version }}</dd></div>{% endif %}
          {% if results.ssl.cipher %}<div><dt>التشفير</dt><dd class="mono">{{ results.ssl.cipher }}</dd></div>{% endif %}
          {% if results.ssl.protocols %}<div><dt>الإصدارات المدعومة</dt><dd class="mono">{{ results.ssl.protocols_label }}</dd></div>{% endif %}
        </dl>
        {% if results.ssl.impact %}<div class="impact"><span class="impact-label">إيه اللي ممكن يحصل</span><p>{{ results.ssl.impact }}</p></div>{% endif %}
      </div>
    </li>
  </ol>

  <h2 class="section-title"><span class="section-num">03</span> HTTPS والتحويل</h2>
  <ol class="findings" start="{{ results.redirect.n }}">
    <li class="finding {{ results.redirect.status }} reveal" style="--d:0ms">
      <span class="finding-num mono">{{ '%02d'|format(results.redirect.n) }}</span>
      <div class="finding-body">
        <div class="finding-top">
          <h3 class="mono">HTTP &rarr; HTTPS</h3>
          <span class="chip {{ results.redirect.status }}">{{ results.redirect.label }}</span>
        </div>
        <p class="finding-text">{{ results.redirect.message }}</p>
        {% if results.redirect.value %}<code class="value mono">{{ results.redirect.value }}</code>{% endif %}
        {% if results.redirect.impact %}<div class="impact"><span class="impact-label">إيه اللي ممكن يحصل</span><p>{{ results.redirect.impact }}</p></div>{% endif %}
        {% if results.redirect.status != 'pass' and results.redirect.fix %}<pre class="fix mono">{{ results.redirect.fix }}</pre>{% endif %}
      </div>
    </li>
  </ol>

  {% for sec in results.extra_sections %}
  <h2 class="section-title"><span class="section-num">{{ sec.num }}</span> {{ sec.title }}</h2>
  <ol class="findings">
    {% for item in sec['items'] %}
    <li class="finding {{ item.status }} reveal" style="--d:{{ loop.index0 * 45 }}ms">
      <span class="finding-num mono">{{ '%02d'|format(item.n) }}</span>
      <div class="finding-body">
        <div class="finding-top">
          <h3 class="mono">{{ item.name }}</h3>
          <span class="chip {{ item.status }}">{{ item.label }}</span>
        </div>
        <p class="finding-text">{{ item.message }}</p>
        {% if item.value %}
          {% if item.value|length > 220 %}
            <details class="value-fold"><summary>عرض التفاصيل ({{ item.value|length }} حرف)</summary><code class="value mono">{{ item.value }}</code></details>
          {% else %}
            <code class="value mono">{{ item.value }}</code>
          {% endif %}
        {% endif %}
        {% if item.impact %}<div class="impact"><span class="impact-label">إيه اللي ممكن يحصل</span><p>{{ item.impact }}</p></div>{% endif %}
        {% if item.status != 'pass' and item.fix %}<pre class="fix mono">{{ item.fix }}</pre>{% endif %}
      </div>
    </li>
    {% endfor %}
  </ol>
  {% endfor %}

  <h2 class="section-title"><span class="section-num">11</span> كود الموقع</h2>
  {% if results.source %}
  <section class="card reveal" style="--d:0ms">
    <div class="tag-row">
      <span class="tag">{{ results.source.content_type or 'نوع غير معروف' }}</span>
      <span class="tag">{{ results.source.size_label }}</span>
      {% if results.source.truncated %}<span class="tag warn">اتقص عند 2 ميجا</span>{% endif %}
    </div>
    <p class="muted">{{ results.source.note }}</p>
    <a class="btn" href="{{ results.source.download_url }}" download="{{ results.source.filename }}">
      تنزيل الكود ({{ results.source.filename }})
    </a>
    <pre class="source mono">{{ results.source.text }}</pre>
    <p class="note">بيتم قراءة الصفحات العلنية بس — مفيش أي محاولة تسجيل دخول أو تجاوز حماية.</p>
  </section>
  {% else %}
  <section class="card reveal"><p class="muted">{{ results.source_error }}</p></section>
  {% endif %}

  <h2 class="section-title"><span class="section-num">12</span> وسائل التواصل</h2>
  {% if results.contacts and results.contacts.total %}
  <section class="card reveal" style="--d:0ms">
    {% if results.contacts.emails %}
      <h3 class="group-title">الإيميلات <span class="count mono">{{ results.contacts.emails|length }}</span></h3>
      <ul class="rows">
        {% for item in results.contacts.emails %}
        <li class="row"><span class="row-val mono">{{ item }}</span><button type="button" class="copy" data-copy="{{ item }}">نسخ</button></li>
        {% endfor %}
      </ul>
    {% endif %}
    {% if results.contacts.phones %}
      <h3 class="group-title">الأرقام <span class="count mono">{{ results.contacts.phones|length }}</span></h3>
      <ul class="rows">
        {% for item in results.contacts.phones %}
        <li class="row"><span class="row-val mono">{{ item.display }}</span><button type="button" class="copy" data-copy="{{ item.value }}">نسخ</button></li>
        {% endfor %}
      </ul>
    {% endif %}
    {% if results.contacts.social %}
      <h3 class="group-title">السوشيال <span class="count mono">{{ results.contacts.social|length }}</span></h3>
      <ul class="rows">
        {% for item in results.contacts.social %}
        <li class="row"><span class="row-net">{{ item.network }}</span><span class="row-val mono">{{ item.url }}</span><button type="button" class="copy" data-copy="{{ item.url }}">نسخ</button></li>
        {% endfor %}
      </ul>
    {% endif %}
    {% if results.contacts.contact_pages %}
      <h3 class="group-title">صفحات التواصل <span class="count mono">{{ results.contacts.contact_pages|length }}</span></h3>
      <ul class="rows">
        {% for item in results.contacts.contact_pages %}
        <li class="row"><span class="row-val mono">{{ item }}</span><button type="button" class="copy" data-copy="{{ item }}">نسخ</button></li>
        {% endfor %}
      </ul>
    {% endif %}
    <p class="note">القيم دي مستخرجة نصيًا من كود الصفحة نفسه — معروضة كنص ومش بيتنفّذ منها أي حاجة.</p>
  </section>
  {% else %}
  <section class="card reveal"><p class="muted">مفيش إيميلات أو أرقام أو لينكات تواصل ظاهرة في كود الصفحة.</p></section>
  {% endif %}

  <p class="footnote">
    {% if results.server_info %}{{ results.server_info }} · {% endif %}
    الفحص بيقرأ رؤوس الرد وكود الصفحة بس، ومش بيبعت فورمات ولا بيحاول يستغل أي ثغرة.
    المنافذ المسموحة: 80 و443 و8080 و8443 · حد أقصى {{ max_redirects }} تحويلات · مهلة {{ budget }} ثانية.
  </p>

{% else %}
  <section class="hero">
    <div class="hero-mark">{{ mark_large_svg|safe }}</div>
    <p class="eyebrow">فاحص دفاعي · رؤوس الأمان · SSL/TLS</p>
    <h1 class="hero-title">اعرف نقاط ضعف موقعك<br><span class="hero-underline">قبل ما حد تاني يعرفها</span></h1>
    <p class="lede">أداة بتفحص رؤوس الأمان وشهادة SSL وتطلعلك تقرير عربي بحلول Nginx جاهزة، مع كود الصفحة ووسائل التواصل اللي فيها.</p>

    {% if error %}<div class="alert" role="alert">{{ error }}</div>{% endif %}

    <form class="scan-card card" method="POST" action="/scan" id="scanForm">
      <label class="field">
        <span class="field-label">رابط الموقع</span>
        <input type="url" name="target_url" value="{{ form_url }}" placeholder="https://example.com"
               inputmode="url" autocomplete="url" spellcheck="false" required>
      </label>
      <label class="check">
        <input type="checkbox" name="authorized" value="1" required>
        <span>أؤكد إني مالك الموقع ده أو عندي تصريح خطي بفحصه.</span>
      </label>
      <button class="btn primary" type="submit">ابدأ الفحص</button>
    </form>

    <ol class="howto">
      <li><span class="howto-num mono">01</span><strong>اتصال محمي</strong><p>بنحل النطاق ونتأكد إن العنوان عام، وبعدين بنفتح اتصال مثبّت على نفس الـIP.</p></li>
      <li><span class="howto-num mono">02</span><strong>تحليل</strong><p>رؤوس الأمان، شهادة SSL، إصدار TLS، والتحويل من HTTP لـ HTTPS.</p></li>
      <li><span class="howto-num mono">03</span><strong>تقرير</strong><p>كل ثغرة في كارت لوحدها مع حل Nginx جاهز، وكود الصفحة ووسائل التواصل.</p></li>
    </ol>

    <div class="disclaimer">
      <strong>قبل ما تبدأ:</strong> الأداة دي للفحص الدفاعي على أنظمة تملكها أو عندك تصريح بفحصها.
      فحص أنظمة مش بتاعتك ممكن يكون مخالف للقانون. الأداة بتمنع فحص العناوين الداخلية والشبكات الخاصة.
    </div>
  </section>
{% endif %}
</main>

<footer class="site-foot">
  <div class="foot-brand">
    <span class="mark small">{{ mark_svg|safe }}</span>
    <span>SecureAudit Pro</span>
  </div>
  <p class="foot-owner">صُنع وطُوّر بواسطة <strong>Abdelrahman Mohammed</strong></p>
  <p class="foot-meta">أداة دفاعية مفتوحة الكود · {{ year }} · بتشتغل على Flask ومحصّنة ضد SSRF</p>
</footer>

<script src="/ui.js" defer></script>
</body>
</html>
"""

HTML_BREACH = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>فحص التسريبات — SecureAudit Pro</title>
<link rel="stylesheet" href="/ui.css">
</head>
<body class="is-home">

<header class="topbar">
  <a class="brand" href="/">
    <span class="mark">{{ mark_svg|safe }}</span>
    <span class="brand-text">
      <strong>SecureAudit<span class="brand-accent">Pro</span></strong>
      <small>by Abdelrahman Mohammed</small>
    </span>
  </a>
  <nav class="topnav">
    <a class="navlink" href="/">فحص جديد</a>
    <a class="navlink" href="/breach">التسريبات</a>
  </nav>
</header>

<main class="page">
{% if results %}
  <section class="report-head">
    <p class="eyebrow">تقرير فحص التسريبات</p>
    <h1 class="report-title">نتيجة فحص <span class="mono">{{ results.q }}</span></h1>
    <p class="lede">{{ results.verdict }}</p>
  </section>

  <ol class="findings">
    {% for item in results['items'] %}
    <li class="finding {{ item.status }}">
      <span class="finding-num mono">{{ '%02d'|format(loop.index) }}</span>
      <div class="finding-body">
        <div class="finding-top">
          <h3 class="mono">{{ item.name }}</h3>
          <span class="chip {{ item.status }}">{{ item.label }}</span>
        </div>
        <p class="finding-text">{{ item.message }}</p>
        {% if item.value %}<code class="value mono">{{ item.value }}</code>{% endif %}
        {% if item.status != 'pass' and item.fix %}<pre class="fix mono">{{ item.fix }}</pre>{% endif %}
      </div>
    </li>
    {% endfor %}
  </ol>

  <p class="footnote">المصدر: قائمة التسريبات العامة في Have I Been Pwned. الفحص قراءة بس — مفيش أي بيانات بتتبعت لأي موقع تاني.</p>
  <p class="note"><a href="/breach">افحص إيميل أو نطاق تاني</a></p>
{% else %}
  <section class="hero">
    <p class="eyebrow">تسريبات معروفة · Have I Been Pwned</p>
    <h1 class="hero-title">افحص إيميل أو نطاق<br><span class="hero-underline">في التسريبات المعروفة</span></h1>
    <p class="lede">النطاق بيتفحص من قائمة التسريبات المجانية في Have I Been Pwned. فحص إيميل بعينه محتاج مفتاح HIBP API، ولو المفتاح مش متظبط الأداة بتقولك كده صراحةً بدل ما تدّعي إنها فحصت.</p>

    {% if error %}<div class="alert" role="alert">{{ error }}</div>{% endif %}

    <form class="scan-card card" method="POST" action="/breach">
      <label class="field">
        <span class="field-label">إيميل أو نطاق</span>
        <input type="text" name="q" value="{{ q }}" placeholder="you@example.com أو example.com"
               autocomplete="off" spellcheck="false" required>
      </label>
      <button class="btn primary" type="submit">افحص</button>
    </form>

    <div class="disclaimer">
      <strong>إيه اللي بيتفحص بالظبط:</strong> النطاق = مقارنة مع قائمة التسريبات المسجّلة (مجاني).
      الإيميل = استعلام مباشر عن الإيميل ده، ومحتاج مفتاح HIBP API مدفوع. مفيش تخمين ومفيش نتيجة متصنّعة.
    </div>
  </section>
{% endif %}
</main>

<footer class="site-foot">
  <div class="foot-brand">
    <span class="mark small">{{ mark_svg|safe }}</span>
    <span>SecureAudit Pro</span>
  </div>
  <p class="foot-owner">صُنع وطُوّر بواسطة <strong>Abdelrahman Mohammed</strong></p>
  <p class="foot-meta">أداة دفاعية مفتوحة الكود · {{ year }} · بتشتغل على Flask ومحصّنة ضد SSRF</p>
</footer>
</body>
</html>
"""


def _render_breach(**kwargs):
    ctx = {
        "q": "",
        "error": None,
        "results": None,
        "mark_svg": MARK_SVG,
        "year": datetime.now().year,
    }
    ctx.update(kwargs)
    return render_template_string(HTML_BREACH, **ctx)


@app.route("/breach", methods=["GET", "POST"])
def breach():
    q = (request.form.get("q") or "").strip()
    if request.method != "POST" or not q:
        return _render_breach(q=q)
    if not _rate_ok(_client_key()):
        return _render_breach(q=q, error="عدد الفحوصات كبير من نفس الجهاز. جرّب بعد شوية.")
    try:
        if "@" in q:
            items, verdict = breach_email_report(q)
        else:
            items, verdict = breach_domain_report(q)
    except ScanError as exc:
        return _render_breach(q=q, error=str(exc))
    except Exception:
        return _render_breach(q=q, error="حصل خطأ غير متوقع في الفحص. جرّب تاني.")
    for item in items:
        item["label"] = STATUS_LABELS.get(item["status"], "ناقص")
    return _render_breach(q=q, results={"q": q, "items": items, "verdict": verdict})


UI_CSS = """/* SecureAudit Pro — design system
   palette: warm paper + ink + vermilion accent + deep green brand
   motion: transform/opacity only, disabled under prefers-reduced-motion */

:root{
  --paper:#F3F0E8;
  --paper-2:#EDE9DE;
  --card:#FFFFFF;
  --ink:#14181F;
  --ink-2:#59617180;
  --ink-soft:#5A6272;
  --line:#DFD9CA;
  --line-strong:#C9C1AE;
  --accent:#C8452D;
  --accent-dark:#9E3220;
  --brand:#1B4D3E;
  --pass:#1F7A5C;
  --warn:#A9701A;
  --fail:#BE3A2A;
  --r-sm:10px; --r:14px; --r-lg:20px;
  --s1:6px; --s2:10px; --s3:16px; --s4:24px; --s5:34px; --s6:52px;
  --f-xs:12px; --f-sm:13.5px; --f-md:15.5px; --f-lg:19px; --f-xl:24px;
  --shadow:0 1px 2px rgba(20,24,31,.05), 0 10px 26px -16px rgba(20,24,31,.22);
  --shadow-lift:0 2px 4px rgba(20,24,31,.06), 0 18px 34px -18px rgba(20,24,31,.3);
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Courier New",monospace;
  --sans:"Segoe UI",Tahoma,system-ui,-apple-system,"Noto Sans Arabic",sans-serif;
  --serif:Georgia,"Times New Roman",serif;
}

*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0;
  font-family:var(--sans);
  font-size:var(--f-md);
  line-height:1.75;
  color:var(--ink);
  background:
    linear-gradient(180deg, rgba(255,255,255,.55), rgba(255,255,255,0) 320px),
    repeating-linear-gradient(0deg, transparent 0 27px, rgba(20,24,31,.028) 27px 28px),
    var(--paper);
  min-height:100vh;
}
.mono{font-family:var(--mono); font-feature-settings:"tnum"; letter-spacing:-.2px;
  direction:ltr; unicode-bidi:isolate}
h1,h2,h3{margin:0; line-height:1.3; letter-spacing:-.3px}
p{margin:0}
a{color:var(--accent-dark)}
:focus-visible{outline:3px solid var(--accent); outline-offset:2px; border-radius:6px}

/* ---------- top bar ---------- */
.topbar{
  display:flex; align-items:center; justify-content:space-between; gap:var(--s3);
  padding:14px var(--s4);
  border-bottom:1px solid var(--line);
  background:var(--paper);
  position:sticky; top:0; z-index:20;
}
.brand{display:flex; align-items:center; gap:12px; text-decoration:none; color:inherit}
.mark{display:inline-flex; width:38px; height:38px; color:var(--brand)}
.mark svg{width:100%; height:100%; display:block}
.mark.small{width:26px; height:26px}
.brand-text{display:flex; flex-direction:column; line-height:1.2}
.brand-text strong{font-size:var(--f-md); letter-spacing:-.4px}
.brand-accent{color:var(--accent)}
.brand-text small{font-size:11.5px; color:var(--ink-soft); font-family:var(--mono); letter-spacing:0}
.navlink{
  text-decoration:none; color:var(--ink); font-size:var(--f-sm); font-weight:600;
  border:1px solid var(--line-strong); padding:7px 14px; border-radius:999px; background:#fff;
  transition:border-color .18s ease, transform .18s ease; white-space:nowrap;
}
.navlink:hover{border-color:var(--accent); transform:translateY(-1px)}

/* ---------- layout ---------- */
.page{max-width:920px; margin:0 auto; padding:var(--s5) var(--s4) var(--s6)}
.card{
  background:var(--card); border:1px solid var(--line); border-radius:var(--r);
  box-shadow:var(--shadow); padding:var(--s4);
}

/* ---------- hero ---------- */
.hero{padding-top:var(--s4)}
.hero-mark{width:74px; height:74px; color:var(--brand); margin-bottom:var(--s3)}
.hero-mark svg{width:100%; height:100%}
.eyebrow{
  font-family:var(--mono); font-size:var(--f-xs); letter-spacing:.14em;
  color:var(--ink-soft); text-transform:uppercase; margin-bottom:var(--s2);
}
.hero-title{
  font-family:var(--serif); font-weight:700; letter-spacing:-1px;
  font-size:clamp(30px,7.2vw,46px); line-height:1.22; margin-bottom:var(--s3);
}
.hero-underline{
  background-image:linear-gradient(transparent 62%, rgba(200,69,45,.22) 62%);
  background-repeat:no-repeat; background-size:100% 100%;
}
.lede{color:var(--ink-soft); font-size:var(--f-md); max-width:60ch}

/* ---------- form ---------- */
.scan-card{margin-top:var(--s4); display:flex; flex-direction:column; gap:var(--s3)}
.field{display:flex; flex-direction:column; gap:6px}
.field-label{font-size:var(--f-sm); font-weight:700; color:var(--ink)}
.field input[type=url]{
  width:100%; padding:14px 15px; font-size:16px; font-family:var(--mono);
  border:1.5px solid var(--line-strong); border-radius:var(--r-sm);
  background:#FDFCF9; color:var(--ink); direction:ltr; text-align:left;
  transition:border-color .18s ease, box-shadow .18s ease;
}
.field input[type=url]:focus{
  border-color:var(--accent); box-shadow:0 0 0 4px rgba(200,69,45,.12); outline:none;
}
.check{display:flex; align-items:flex-start; gap:10px; font-size:var(--f-sm); color:var(--ink-soft); cursor:pointer}
.check input{margin-top:4px; width:18px; height:18px; accent-color:var(--accent); flex:0 0 auto}
.btn{
  display:inline-flex; align-items:center; justify-content:center; gap:8px;
  padding:13px 20px; border-radius:var(--r-sm); border:1.5px solid var(--line-strong);
  background:#fff; color:var(--ink); font-weight:700; font-size:var(--f-md);
  text-decoration:none; cursor:pointer; font-family:inherit;
  transition:transform .16s ease, box-shadow .18s ease, background .18s ease, border-color .18s ease;
}
.btn:hover{transform:translateY(-1px); box-shadow:var(--shadow-lift); border-color:var(--ink-soft)}
.btn.primary{background:var(--accent); border-color:var(--accent); color:#fff}
.btn.primary:hover{background:var(--accent-dark); border-color:var(--accent-dark)}
.alert{
  margin-top:var(--s3); padding:14px 16px; border-radius:var(--r-sm);
  background:#FCEDEA; border:1px solid #E9B7AD; color:#7E2415; font-size:var(--f-sm); font-weight:600;
}

/* ---------- how it works ---------- */
.howto{list-style:none; margin:var(--s5) 0 0; padding:0; display:grid; gap:var(--s3); grid-template-columns:1fr}
.howto li{
  background:rgba(255,255,255,.6); border:1px solid var(--line); border-radius:var(--r);
  padding:var(--s3) var(--s3) var(--s3);
}
.howto-num{display:block; font-size:var(--f-xs); color:var(--accent); margin-bottom:4px}
.howto strong{display:block; font-size:var(--f-md); margin-bottom:2px}
.howto p{font-size:var(--f-sm); color:var(--ink-soft)}
.disclaimer{
  margin-top:var(--s4); font-size:var(--f-sm); color:#6B5316;
  background:#FBF3DC; border:1px solid #E8D6A2; border-radius:var(--r); padding:14px 16px;
}

/* ---------- report head ---------- */
.report-head{margin-bottom:var(--s4)}
.report-title{font-family:var(--serif); font-size:clamp(24px,5.4vw,34px); margin-bottom:6px}
.report-title .mono{font-size:.8em; color:var(--brand); word-break:break-all}

/* ---------- summary ---------- */
.summary{display:grid; grid-template-columns:1fr; gap:var(--s4); align-items:center}
.score{position:relative; display:flex; align-items:center; justify-content:center; width:132px; height:132px; margin:0 auto}
.ring{width:132px; height:132px; transform:rotate(-90deg)}
.ring-track{fill:none; stroke:var(--paper-2); stroke-width:10}
.ring-value{
  fill:none; stroke:var(--brand); stroke-width:10; stroke-linecap:round;
  stroke-dasharray:326.7; stroke-dashoffset:326.7;
  transition:stroke-dashoffset 1.1s cubic-bezier(.2,.7,.3,1), stroke .3s ease;
}
.ring-value[data-tone="warn"]{stroke:var(--warn)}
.ring-value[data-tone="fail"]{stroke:var(--fail)}
.score-label{position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:0}
.score-num{font-family:var(--mono); font-size:30px; font-weight:700; line-height:1}
.score-pct{font-family:var(--mono); font-size:14px; color:var(--ink-soft)}
.score-label small{font-size:11px; color:var(--ink-soft); margin-top:2px}
.facts{display:grid; gap:8px; margin:0 0 var(--s3)}
.facts>div{display:flex; gap:10px; align-items:baseline; font-size:var(--f-sm); border-bottom:1px dashed var(--line); padding-bottom:6px}
.facts dt{color:var(--ink-soft); min-width:88px; flex:0 0 auto}
.facts dd{margin:0; word-break:break-all; text-align:right}
.meters{display:grid; gap:8px}
.meter{display:grid; grid-template-columns:58px 1fr 28px; gap:10px; align-items:center; font-size:var(--f-sm)}
.meter-label{color:var(--ink-soft)}
.meter-track{height:8px; background:var(--paper-2); border-radius:999px; overflow:hidden}
.meter-fill{display:block; height:100%; width:0; border-radius:999px; transition:width .9s cubic-bezier(.2,.7,.3,1) .15s}
.meter-fill.fail{background:var(--fail)}
.meter-fill.warn{background:var(--warn)}
.meter-fill.pass{background:var(--pass)}
.meter-num{text-align:center; font-weight:700}

/* ---------- sections & findings ---------- */
.section-title{
  display:flex; align-items:center; gap:10px;
  font-size:var(--f-lg); margin:var(--s5) 0 var(--s3);
}
.section-num{
  font-family:var(--mono); font-size:var(--f-xs); color:#fff; background:var(--brand);
  padding:3px 8px; border-radius:6px; letter-spacing:.06em;
}
.findings{list-style:none; margin:0; padding:0; display:grid; gap:var(--s2)}
.finding{
  display:grid; grid-template-columns:auto 1fr; gap:var(--s3);
  background:var(--card); border:1px solid var(--line); border-radius:var(--r);
  padding:var(--s3); box-shadow:var(--shadow);
  border-inline-start:4px solid var(--line-strong);
}
.finding.pass{border-inline-start-color:var(--pass)}
.finding.warn{border-inline-start-color:var(--warn)}
.finding.fail{border-inline-start-color:var(--fail)}
.finding-num{font-size:var(--f-xs); color:var(--ink-soft); padding-top:3px}
.finding-body{min-width:0}
.finding-top{display:flex; align-items:center; gap:10px; flex-wrap:wrap; justify-content:space-between}
.finding-top h3{font-size:14.5px; word-break:break-all}
.chip{
  font-size:11.5px; font-weight:800; padding:3px 10px; border-radius:999px;
  border:1px solid transparent; white-space:nowrap;
}
.chip.pass{background:#E7F3ED; color:var(--pass); border-color:#BFDDD0}
.chip.warn{background:#FBF0DA; color:var(--warn); border-color:#E9D3A4}
.chip.fail{background:#FBEAE7; color:var(--fail); border-color:#EEC3BA}
.impact{margin-top:var(--s2);padding:12px 14px;border-radius:var(--r-sm);background:linear-gradient(180deg,rgba(27,77,62,.055),rgba(27,77,62,.02));border:1px solid rgba(27,77,62,.14)}
.impact-label{display:block;font-size:var(--f-xs);font-weight:700;color:var(--brand);letter-spacing:.02em;margin-bottom:4px}
.impact p{margin:0;font-size:var(--f-sm);line-height:1.75;color:var(--ink-soft)}
.finding-text{font-size:var(--f-sm); color:var(--ink-soft); margin-top:6px}
.value{
  display:block; margin-top:10px; padding:9px 11px; border-radius:var(--r-sm);
  background:#F7F5EF; border:1px solid var(--line);
  font-size:12.5px; color:#2A3A34; direction:ltr; text-align:left;
  word-break:break-all; white-space:pre-wrap; max-height:180px; overflow:auto;
}
.fix{
  margin:10px 0 0; padding:11px; border-radius:var(--r-sm); background:#14181F; color:#B8E6C9;
  font-size:12px; direction:ltr; text-align:left; white-space:pre-wrap; word-break:break-all; overflow:auto;
}
.value-fold{margin-top:10px}
.value-fold summary{cursor:pointer; font-size:var(--f-xs); color:var(--accent-dark); font-weight:700}
.mini-facts{display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:8px; margin:12px 0 0}
.mini-facts>div{background:#F7F5EF; border:1px solid var(--line); border-radius:var(--r-sm); padding:8px 10px}
.mini-facts dt{font-size:11px; color:var(--ink-soft)}
.mini-facts dd{margin:0; font-size:var(--f-sm); font-weight:600; word-break:break-all}
.tag-row{display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px}
.tag{
  font-size:11.5px; font-family:var(--mono); padding:3px 9px; border-radius:999px;
  background:#F1EEE4; border:1px solid var(--line); color:var(--ink-soft);
}
.tag.warn{background:#FBF0DA; border-color:#E9D3A4; color:var(--warn)}
.muted{font-size:var(--f-sm); color:var(--ink-soft); margin-bottom:var(--s3)}
.note{font-size:12.5px; color:var(--ink-soft); margin-top:var(--s3)}
.source{
  margin:var(--s3) 0 0; padding:12px; border-radius:var(--r-sm);
  background:#14181F; color:#CBD5E1; font-size:12px; line-height:1.65;
  direction:ltr; text-align:left; white-space:pre-wrap; word-break:break-all;
  max-height:460px; overflow:auto;
}

/* ---------- contacts ---------- */
.group-title{display:flex; align-items:center; gap:8px; font-size:var(--f-md); margin:var(--s3) 0 8px}
.count{font-size:11px; background:var(--brand); color:#fff; padding:1px 7px; border-radius:999px}
.rows{list-style:none; margin:0 0 var(--s3); padding:0; display:grid; gap:6px}
.row{
  display:flex; align-items:center; gap:10px;
  background:#F9F7F1; border:1px solid var(--line); border-radius:var(--r-sm); padding:8px 10px;
}
.row-val{flex:1 1 auto; min-width:0; font-size:12.5px; direction:ltr; text-align:left; word-break:break-all; color:#22303A}
.row-net{font-size:11.5px; color:var(--ink-soft); flex:0 0 auto; min-width:62px}
.copy{
  flex:0 0 auto; font-family:inherit; font-size:12px; font-weight:700; cursor:pointer;
  padding:5px 11px; border-radius:8px; border:1px solid var(--line-strong); background:#fff; color:var(--ink);
  transition:background .15s ease, transform .15s ease;
}
.copy:hover{background:var(--paper-2); transform:translateY(-1px)}
@media (max-width:560px){
  .row{flex-wrap:wrap}
  .row-net{flex:1 1 100%; min-width:0; margin-bottom:2px}
  .row-val{flex:1 1 auto; min-width:0}
}

/* ---------- footer ---------- */
.site-foot{
  border-top:1px solid var(--line); padding:var(--s4);
  text-align:center; color:var(--ink-soft); font-size:var(--f-sm);
}
.foot-brand{display:flex; align-items:center; justify-content:center; gap:8px; color:var(--ink); font-weight:700; margin-bottom:6px}
.foot-owner{margin-bottom:2px}
.foot-owner strong{font-family:var(--serif); font-size:var(--f-md); letter-spacing:-.2px; color:var(--ink)}
.foot-meta{font-size:12px}
.footnote{font-size:12.5px; color:var(--ink-soft); margin-top:var(--s4); line-height:1.8}

/* ---------- progress overlay ---------- */
.progress{
  position:fixed; inset:0; z-index:60; display:none;
  background:var(--paper); align-items:center; justify-content:center; padding:var(--s4);
}
.progress.is-on{display:flex}
.progress-inner{width:100%; max-width:420px; text-align:center}
.progress-mark{width:56px; height:56px; color:var(--brand); margin:0 auto 14px}
.progress-mark svg{width:100%; height:100%}
.progress-title{font-size:var(--f-lg); font-weight:700; margin-bottom:14px}
.bar{height:8px; border-radius:999px; background:var(--paper-2); overflow:hidden; border:1px solid var(--line)}
.bar-fill{
  display:block; height:100%; width:0; border-radius:999px;
  background:linear-gradient(90deg,var(--accent),var(--brand));
  transition:width .6s cubic-bezier(.2,.7,.3,1);
}
.steps{list-style:none; margin:18px 0 0; padding:0; text-align:right; display:grid; gap:8px}
.step{font-size:var(--f-sm); color:var(--ink-soft); padding-right:22px; position:relative}
.step::before{
  content:""; position:absolute; right:0; top:9px; width:10px; height:10px; border-radius:50%;
  border:2px solid var(--line-strong); background:#fff;
}
.step.is-active{color:var(--ink); font-weight:600}
.step.is-active::before{border-color:var(--accent); background:var(--accent)}
.step.is-done::before{border-color:var(--pass); background:var(--pass)}

/* ---------- responsive ---------- */
@media (min-width:720px){
  .summary{grid-template-columns:132px 1fr; gap:var(--s4)}
  .score{margin:0}
  .howto{grid-template-columns:repeat(3,1fr)}
  .page{padding:var(--s6) var(--s4)}
  .facts{grid-template-columns:1fr 1fr}
  .facts>div:nth-child(odd){border-bottom:1px dashed var(--line)}
}

/* ---------- motion ---------- */
@media (prefers-reduced-motion: no-preference){
  .reveal{animation:rise .5s cubic-bezier(.2,.7,.3,1) backwards; animation-delay:var(--d,0ms)}
  @keyframes rise{from{opacity:0; transform:translateY(10px)} to{opacity:1; transform:none}}
  .finding{transition:box-shadow .2s ease, transform .2s ease}
  .finding:hover{box-shadow:var(--shadow-lift); transform:translateY(-1px)}
  .progress.is-on .progress-mark{animation:pulse 1.6s ease-in-out infinite}
  @keyframes pulse{0%,100%{transform:scale(1); opacity:1} 50%{transform:scale(.94); opacity:.75}}
}
@media (prefers-reduced-motion: reduce){
  *{animation:none !important; transition:none !important}
  .reveal{opacity:1; transform:none}
}
"""

UI_JS = r"""/* SecureAudit Pro — interface behaviour
   كل الحركة transform/opacity بس، وبتتقفل لو المستخدم طالب reduced motion */

(function () {
  'use strict';

  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  /* ---------- reveal + meters + score ---------- */
  function reveal() {
    var items = $$('.reveal');
    if (reduce) {
      items.forEach(function (el) { el.classList.add('is-in'); });
      return;
    }
    requestAnimationFrame(function () {
      items.forEach(function (el) { el.classList.add('is-in'); });
    });
  }

  function animateMeters() {
    var fills = $$('.meter-fill');
    if (!fills.length) return;
    if (reduce) return;                       // القيم النهائية مطبوعة من السيرفر أصلًا
    var targets = fills.map(function (el) { return el.style.width; });
    fills.forEach(function (el) { el.style.width = '0%'; });
    setTimeout(function () {
      fills.forEach(function (el, i) { el.style.width = targets[i]; });
    }, 180);
  }

  function animateScore() {
    var ring = $('#ringValue');
    var num = $('#scoreNum');
    if (!ring || !num) return;
    var score = Math.max(0, Math.min(100, parseFloat(ring.getAttribute('data-score') || '0')));
    var circumference = 326.7;
    var finalOffset = ring.style.strokeDashoffset;   // القيمة اللي السيرفر طبعها

    if (reduce) return;                              // سيبها زي ما هي

    ring.style.strokeDashoffset = String(circumference);
    num.textContent = '0';
    setTimeout(function () { ring.style.strokeDashoffset = finalOffset; }, 120);

    var start = null, dur = 950;
    function tick(ts) {
      if (start === null) start = ts;
      var p = Math.min(1, (ts - start) / dur);
      var eased = 1 - Math.pow(1 - p, 3);
      num.textContent = String(Math.round(score * eased));
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  /* ---------- copy buttons ---------- */
  document.addEventListener('click', function (ev) {
    var btn = ev.target.closest ? ev.target.closest('[data-copy]') : null;
    if (!btn) return;
    var value = btn.getAttribute('data-copy') || '';
    var old = btn.textContent;
    var done = function () {
      btn.textContent = 'تم النسخ ✓';
      setTimeout(function () { btn.textContent = old; }, 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(done, function () { fallback(value, done); });
    } else {
      fallback(value, done);
    }
  });

  function fallback(value, done) {
    var ta = document.createElement('textarea');
    ta.value = value;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { /* ignore */ }
    document.body.removeChild(ta);
  }

  /* ---------- progress state during a scan ---------- */
  function initProgress() {
    var form = $('#scanForm');
    var overlay = $('#progress');
    if (!form || !overlay) return;

    var fill = $('#barfill');
    var steps = $$('.step', overlay);
    var timers = [];

    form.addEventListener('submit', function () {
      if (!form.checkValidity()) return;          // المتصفح هيظهر رسالة الحقل
      overlay.classList.add('is-on');
      overlay.setAttribute('aria-hidden', 'false');
      document.body.style.overflow = 'hidden';

      if (reduce) {
        fill.style.width = '100%';
        return;
      }

      var progress = 0;
      var stepIndex = 0;
      steps.forEach(function (s, i) { s.classList.toggle('is-active', i === 0); });

      timers.push(setInterval(function () {
        // تقدّم تدريجي بيقف عند 92% لحد ما السيرفر يرد
        progress += progress < 55 ? 7 : progress < 80 ? 3.2 : 1.1;
        if (progress > 92) progress = 92;
        fill.style.width = progress + '%';
        var next = Math.min(steps.length - 1, Math.floor(progress / 24));
        if (next !== stepIndex) {
          steps[stepIndex].classList.remove('is-active');
          steps[stepIndex].classList.add('is-done');
          stepIndex = next;
          steps[stepIndex].classList.add('is-active');
        }
      }, 380));
    });

    window.addEventListener('pageshow', function () {
      timers.forEach(clearInterval);
      overlay.classList.remove('is-on');
      overlay.setAttribute('aria-hidden', 'true');
      document.body.style.overflow = '';
    });
  }

  function boot() {
    reveal();
    animateScore();
    animateMeters();
    initProgress();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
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
        "mark_svg": MARK_SVG,
        "mark_large_svg": MARK_SVG,
        "year": datetime.now().year,
        "page_class": "is-report" if kwargs.get("results") else "is-home",
    }
    ctx.update(kwargs)
    return render_template_string(HTML_TEMPLATE, **ctx)


@app.route("/", methods=["GET"])
def home():
    return _render()


@app.route("/healthz", methods=["GET"])
def healthz():
    return "ok", 200


@app.route("/ui.css", methods=["GET"])
def ui_css():
    return Response(UI_CSS, mimetype="text/css",
                    headers={"Cache-Control": "public, max-age=3600"})


@app.route("/ui.js", methods=["GET"])
def ui_js():
    return Response(UI_JS, mimetype="application/javascript",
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
    if not request.form.get("authorized"):
        return _render(form_url=raw, error="لازم تأكد الأول إنك مالك الموقع ده أو عندك تصريح خطي بفحصه، قبل أي فحص.")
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

        # --- التغطية الموسّعة: DNS، كوكيز، مسارات، تقنيات، سمعة
        deadline = time.monotonic() + SCAN_BUDGET
        dns_items = check_dns(results_host(target), deadline)
        cookie_items = check_cookies(fetched["headers"])
        path_items = check_paths(fetched["final_url"], deadline)
        tech_items = fingerprint_tech(fetched["headers"], source["text"] if source else "")
        try:
            rep_ips = _resolve(urlsplit(fetched["final_url"]).hostname,
                               urlsplit(fetched["final_url"]).port or 443)
        except ScanError:
            rep_ips = []
        rep_items = check_reputation(rep_ips, deadline)
        breach_items = check_breach_domain(results_host(fetched["final_url"]))
        method_items = check_methods(fetched["final_url"], deadline)
        mixed_items = check_mixed_content(source["text"] if source else "", fetched["final_url"])
        robots_items = check_robots(fetched["final_url"], deadline)
        cache_items = check_caching(fetched["headers"])
        extra2_items = method_items + mixed_items + robots_items + cache_items

        ssl_result.setdefault("name", "SSL / TLS")

        # ترقيم كل النتائج بالترتيب اللي بتظهر بيه في الصفحة
        numbered = (headers + [ssl_result, redirect_check] + dns_items + cookie_items
                    + path_items + tech_items + rep_items + extra2_items + breach_items)
        for item in numbered:
            specific = IMPACT.get(item.get("name") or "") if item.get("status") != "pass" else None
            item["impact"] = specific or _impact_default(item)
        for idx, item in enumerate(numbered, start=1):
            item["n"] = idx

        extra_sections = [
            {"num": "04", "title": "سجلات DNS", "items": dns_items},
            {"num": "05", "title": "الكوكيز", "items": cookie_items},
            {"num": "06", "title": "المسارات المكشوفة", "items": path_items},
            {"num": "07", "title": "تقنيات الموقع", "items": tech_items},
            {"num": "08", "title": "السمعة", "items": rep_items},
            {"num": "09", "title": "فحوصات إضافية", "items": extra2_items},
            {"num": "10", "title": "تسريبات معروفة", "items": breach_items},
        ]

        all_checks = numbered
        for item in all_checks:
            item["label"] = STATUS_LABELS.get(item["status"], "ناقص")
        counts = {
            "pass": sum(1 for c in all_checks if c["status"] == "pass"),
            "warn": sum(1 for c in all_checks if c["status"] == "warn"),
            "fail": sum(1 for c in all_checks if c["status"] == "fail"),
        }
        total = len(all_checks)
        fail_txt = _ar_count(counts["fail"], "ثغرة واحدة", "ثغرتين", "ثغرات", "ثغرة")
        warn_txt = _ar_count(counts["warn"], "تحذير واحد", "تحذيرين", "تحذيرات", "تحذير")
        if counts["fail"] == 0 and counts["warn"] == 0:
            verdict = "النتيجة: كل الفحوصات سليمة (%d من %d) — مفيش حاجة ناقصة." % (counts["pass"], total)
        elif counts["fail"] == 0:
            verdict = "النتيجة: مفيش ثغرات ناقصة، بس فيه %s من إجمالي %d فحص." % (warn_txt, total)
        elif counts["warn"] == 0:
            verdict = "النتيجة: فيه %s من إجمالي %d فحص." % (fail_txt, total)
        else:
            verdict = "النتيجة: فيه %s و%s من إجمالي %d فحص." % (fail_txt, warn_txt, total)

        passed = counts["pass"]
        score = int(round(100.0 * passed / total)) if total else 0
        bars = {k: (100.0 * v / total if total else 0.0) for k, v in counts.items()}
        tone = "pass" if score >= 80 else ("warn" if score >= 50 else "fail")
        ring_offset = round(326.7 * (1 - score / 100.0), 1)

        server_info = None
        if fetched["headers"].get("server"):
            server_info = "سيرفر الموقع بيعرّف نفسه كـ: %s" % fetched["headers"]["server"]

        results = {
            "host": urlsplit(target).hostname or target,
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
            "bars": bars,
            "tone": tone,
            "ring_offset": ring_offset,
            "verdict": verdict,
            "server_info": server_info,
            "extra_sections": extra_sections,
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
