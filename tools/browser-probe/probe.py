#!/usr/bin/env python3
"""브라우저 점검기. 대상 URL을 실제 Chromium으로 열고, HTTP 응답 헤더만 봐서는
보이지 않는 것들을 기록해 findings json 으로 내보낸다.

TestWeave 본체(Java)는 브라우저를 띄우지 않고 이 파일을 읽어 점검 결과로 흡수한다.
그렇게 나눈 이유는 두 가지다. 매일 도는 스캔에 브라우저 런타임을 얹고 싶지 않았고,
회귀 판정과 수용 등록부와 리포트는 이미 본체에 있어서 다시 만들 이유가 없었다.

왜 브라우저 층이 따로 필요한가
    2026-09-17에 개인 블로그에서 겪은 일이다. 시리즈 페이지 18개와 목록 페이지들이
    전부 canonical을 홈으로 찍고 있었고, 그 결과 글 40편으로 가는 발견 경로가 통째로
    끊겨 있었다. 응답 헤더는 전부 정상이었고 소스도 한 줄짜리 컴포넌트 호출이라
    멀쩡해 보였다. 결함은 렌더된 HTML에만 있었다. 헤더만 보는 스캐너로는 영원히
    못 잡는 층이 따로 있다.

사용:
    python probe.py --targets targets.local.txt --out reports/browser-findings.json
    python probe.py --targets targets.local.txt --allow-private   (자기 환경에서만)
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from urllib.parse import unquote, urlparse, urljoin

TIMEOUT_MS = 20000
SETTLE_MS = 1500  # 로드 후 뒤늦게 터지는 스크립트 오류를 잡을 여유


# ---------------------------------------------------------------- 대상 검증

# 본체 SsrfGuard.isBlockedAddress 와 같은 선이다. 한쪽을 고치면 다른 쪽도 고치고
# test_probe.py 와 SsrfGuardTest 를 같이 돌린다.
#
# ipaddress.is_private 를 쓰지 않는 이유: 파이썬은 문서용 대역(192.0.2.0/24 등)과
# 0.0.0.0/8 까지 private 로 본다. 본체와 판정이 갈리면 같은 대상이 HEADER 에서는 돌고
# BROWSER 에서는 막히는 날이 생긴다. 그래서 대역을 직접 적는다.
_ALWAYS_BLOCKED_V6 = [ipaddress.ip_network("fd00:ec2::254/128")]  # AWS IMDS IPv6
_PRIVATE_V4 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 공유 주소(CGNAT)
]
_PRIVATE_V6 = [
    ipaddress.ip_network("fc00::/7"),        # 고유 로컬
    ipaddress.ip_network("fec0::/10"),       # 옛 site-local. Java isSiteLocalAddress 가 본다
]
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_6TO4 = ipaddress.ip_network("2002::/16")


def embedded_ipv4(ip):
    """IPv6 안에 실린 IPv4. 없으면 None. 본체 SsrfGuard.embeddedIpv4 와 같은 경우를 본다.

    64:ff9b::a9fe:a9fe 는 NAT64 망에서 169.254.169.254 로 나간다. 겉만 보면 공개 주소다.
    """
    if ip.version != 6:
        return None
    if ip.ipv4_mapped is not None:                    # ::ffff:a.b.c.d
        return ip.ipv4_mapped
    if ip in _NAT64:
        return ipaddress.IPv4Address(ip.packed[12:16])
    if ip in _6TO4:
        return ipaddress.IPv4Address(ip.packed[2:6])
    b = ip.packed
    if b[:12] == bytes(12) and b[12:15] != bytes(3):  # ::a.b.c.d (::, ::1 제외)
        return ipaddress.IPv4Address(b[12:16])
    return None


def block_reason(addr: str, allow_private: bool):
    """점검 대상으로 쓸 수 없는 주소면 사유를, 쓸 수 있으면 None을 돌려준다.

    스캐너에 URL 목록을 먹이는 구조라, 목록에 들어온 주소가 곧 이 프로세스가 여는
    주소다. 헤드리스 브라우저는 시키면 클라우드 메타데이터도 그대로 가져온다.
    TestWeave 본체의 SsrfGuard와 같은 선을 여기서도 지킨다.

    allow_private를 켜면 사설 대역과 루프백이 열린다. 그러나 링크로컬(169.254/16,
    fe80::/10)은 켜도 막는다. 거기에 인스턴스 자격증명이 있고 내부 자산 점검과는
    아무 상관이 없다. 완화 스위치를 만들 때는 열어도 끝까지 닫혀 있어야 하는 것을
    먼저 정해야 한다.
    """
    ip = ipaddress.ip_address(addr.split("%", 1)[0])  # fe80::1%eth0 의 영역 표기는 뗀다
    inner = embedded_ipv4(ip)
    if inner is not None:
        why = block_reason(str(inner), allow_private)
        return None if why is None else "%s (IPv6 에 실린 %s)" % (why, inner)
    if ip.is_unspecified:
        return "와일드카드 주소"
    if ip.is_link_local:
        return "링크로컬(클라우드 메타데이터)"
    if ip.is_multicast:
        return "멀티캐스트"
    if ip.version == 6 and any(ip in n for n in _ALWAYS_BLOCKED_V6):
        return "클라우드 메타데이터(IPv6)"
    if allow_private:
        return None
    if ip.is_loopback:
        return "루프백"
    nets = _PRIVATE_V4 if ip.version == 4 else _PRIVATE_V6
    if any(ip in n for n in nets):
        return "사설 대역"
    return None


def _default_resolver(host):
    return sorted({i[4][0] for i in socket.getaddrinfo(host, None)})


def host_block_reason(host: str, allow_private: bool, resolver=_default_resolver):
    """호스트 이름 또는 IP 리터럴을 풀어서 하나라도 막을 주소면 사유를 돌려준다.

    이름을 못 풀면 막는다. 브라우저는 다른 리졸버로 풀 수도 있어서, 못 푼 이름을
    통과시키면 검증 없이 나가는 요청이 된다. resolver 는 테스트에서 바꿔 끼운다.
    """
    if not host:
        return "호스트 없음"
    h = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(h.split("%", 1)[0])
        addrs = [h]
    except ValueError:
        try:
            addrs = resolver(h)
        except (OSError, UnicodeError) as e:
            return "이름을 풀 수 없음: %s (%s)" % (h, e)
    if not addrs:
        return "이름을 풀 수 없음: %s" % h
    for addr in addrs:
        reason = block_reason(addr, allow_private)
        if reason:
            return "%s -> %s (%s)" % (h, addr, reason)
    return None


# 브라우저가 네트워크로 나가는 스킴. data:, blob:, about: 은 네트워크를 타지 않는다.
_NETWORK_SCHEMES = ("http", "https", "ws", "wss")


def url_block_reason(url: str, allow_private: bool, resolver=_default_resolver):
    """하위 자원과 리다이렉트 대상에 쓰는 판정. 네트워크를 안 타는 스킴은 None."""
    u = urlparse(url)
    if u.scheme not in _NETWORK_SCHEMES:
        return None
    return host_block_reason(u.hostname or "", allow_private, resolver)


class ProbeBlocked(ValueError):
    """정책에 막힌 주소. 결과에는 "SSRF 차단" FAIL 로 남긴다(본체와 같은 규칙명)."""


def resolve_and_check(raw_url: str, allow_private: bool, resolver=_default_resolver) -> str:
    """최초 대상 URL을 검증해서 돌려준다. 막아야 하면 예외."""
    u = urlparse(raw_url)
    if u.scheme not in ("http", "https"):
        raise ValueError("http(s)만 점검합니다: %s" % (u.scheme or "(없음)"))
    if not u.hostname:
        raise ValueError("호스트가 없습니다: %s" % redact_text(raw_url))
    if u.username is not None or u.password is not None:
        raise ProbeBlocked("URL에 자격증명(userinfo)이 들어 있습니다. 대상 URL에는 넣지 않습니다")
    reason = host_block_reason(u.hostname, allow_private, resolver)
    if reason:
        raise ProbeBlocked("차단: %s" % reason)
    return raw_url


# 본체 UrlRedactor 와 같은 규칙이다. 결과 파일의 키를 두 쪽이 같은 모양으로 만들어야
# 본체가 찾는다. 바꿀 때는 src/test/resources/policy-vectors/url-redaction.tsv 에 행을 더하고
# UrlRedactorTest 와 test_probe.py 를 같이 돌린다.
#
# 두 층을 따로 본다. 글자 그대로의 층(? & # ; 와 =)은 값이 다음 & # 까지라 값 안의 %26 도
# 같이 지운다. 인코딩된 층(%3F %26 %23 와 %3D)은 다른 파라미터 값 안에 실린 URL 이라 값이 다음
# %26 %23 까지다. 이름은 퍼센트 인코딩을 풀어 비교한다(%74oken 도 token).
# IGNORECASE 와 \s 를 쓰지 않는다. 파이썬은 유니코드 기준이라 Java 와 결과가 갈린다(ſig, NBSP).
_REDACT_NAMES = {"token", "key", "secret", "password", "sig", "signature", "access_token", "api_key"}
_NAME = r"(?:[A-Za-z0-9_.\-]|%(?!3[DdFf]|2[36])[0-9A-Fa-f]{2})+"  # 이름 안에 인코딩된 구분자는 없다
_STOP = "&#\t\n\x0b\f\r \"'<>"
_PARAM = re.compile(
    r"(?P<pa>[?&#;])(?P<na>" + _NAME + r")=(?P<va>[^" + _STOP + r"]*)"
    r"|(?P<pb>%3[Ff]|%26|%23)(?P<nb>" + _NAME + r")(?P<eb>%3[Dd])(?P<vb>(?:(?!%26|%23)[^" + _STOP + r"])*)"
)
_USERINFO = re.compile(r"(?P<s>[A-Za-z][A-Za-z0-9+.\-]*://)[^/?#@" + _STOP + r"]+@")
REDACT_MASK = "REDACTED"


def _decode_name(name):
    n = name
    for _ in range(3):
        if "%" not in n:
            break
        n = unquote(n, errors="replace")
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in n)


def _redact_params(text):
    def repl(m):
        literal = m.group("pa") is not None
        prefix = m.group("pa") if literal else m.group("pb")
        name = m.group("na") if literal else m.group("nb")
        eq = "=" if literal else m.group("eb")
        value = m.group("va") if literal else m.group("vb")
        if _decode_name(name) in _REDACT_NAMES:
            out = REDACT_MASK if value else ""
        else:
            out = _redact_params(value) if literal else value  # 값 안에 실린 URL 을 다시 훑는다
        return prefix + name + eq + out
    return _PARAM.sub(repl, text)


def redact_text(text):
    """문자열 안 URL 의 토큰류 질의 값과 userinfo 를 가린다. 로그, 결과 파일, 오류 문장에 쓴다."""
    if not text:
        return text
    return _redact_params(_USERINFO.sub(lambda m: m.group("s") + REDACT_MASK + "@", str(text)))


# ---------------------------------------------------------------- 점검

class ProbeLoadError(Exception):
    """페이지를 열지 못했다. 결과에는 "페이지 로드" FAIL 로 남기고 실행 실패로 센다."""

def ok(rule, detail=""):
    # detail 에는 요청 URL, 오류 문장, canonical 주소가 들어간다. 결과 파일은 아티팩트로
    # 나가므로 만들 때 한 번 가린다. 규칙마다 가리게 두면 하나는 꼭 빠진다.
    return {"rule": rule, "status": "PASS", "detail": redact_text(detail)}


def bad(rule, detail):
    return {"rule": rule, "status": "FAIL", "detail": redact_text(detail)}


# 본체 CheckOutcome.RULE_SSRF_BLOCKED 와 같은 이름이다. 본체는 이 규칙의 FAIL 을
# "재지 못했다"로 보고 매 회차 스캔 오류로 센다.
RULE_SSRF_BLOCKED = "SSRF 차단"
RULE_INTERNAL_REQUESTS = "내부 주소 요청 없음"


class HostPolicy:
    """요청마다 호스트를 판정한다. 같은 호스트는 한 번만 푼다(페이지 하나에 요청이 수십 개다).

    남는 위험: 여기서 푼 주소와 브라우저가 연결할 때 푼 주소가 다를 수 있다(DNS 리바인딩).
    본체 SafeHttpFetcher 와 같은 한계다. 연결 시점 주소를 고정하려면 프록시를 따로 둬야 한다.
    """

    def __init__(self, allow_private, resolver=_default_resolver):
        self.allow_private = allow_private
        self.resolver = resolver
        self._cache = {}

    def reason(self, url):
        u = urlparse(url)
        if u.scheme not in _NETWORK_SCHEMES:
            return None
        host = (u.hostname or "").lower()
        if host not in self._cache:
            self._cache[host] = host_block_reason(host, self.allow_private, self.resolver)
        return self._cache[host]

    def chain_reason(self, request):
        """요청과 그 앞의 리다이렉트 홉 전부를 본다. 막을 홉이 있으면 (url, 사유)."""
        r = request
        while r is not None:
            why = self.reason(r.url)
            if why:
                return r.url, why
            r = r.redirected_from
        return None


def trim(s, n=300):
    """detail은 리포트 표의 한 칸에 들어간다. 길면 표가 안 읽힌다."""
    one = " ".join(str(s).split())
    return one if len(one) <= n else one[: n - 3] + "..."


# 문서에서 한 번에 긁어온다. 항목마다 왕복하면 느리고, 그 사이 DOM이 바뀔 수 있다.
_DOC_JS = """() => {
  const pick = sel => document.querySelector(sel);
  const canonical = pick('link[rel="canonical"]');
  const robots = pick('meta[name="robots"]');
  const cspMeta = pick('meta[http-equiv="Content-Security-Policy" i]');
  return {
    // .href 는 <base href> 까지 반영해 브라우저가 실제로 푼 절대 주소다. getAttribute 로 읽어
    // location 기준으로 다시 풀면 <base> 가 있는 문서에서 엉뚱한 주소와 비교하게 된다.
    canonical: canonical ? (canonical.href || canonical.getAttribute('href')) : null,
    robots: robots ? robots.getAttribute('content') : null,
    cspMeta: cspMeta ? cspMeta.getAttribute('content') : null,
    title: (document.title || '').trim(),
    href: location.href,
    descriptionCount: document.querySelectorAll('meta[name="description"]').length,
  };
}"""


def _is_main_frame_navigation(req, page):
    """점검 중인 페이지의 최상위 문서 이동인가. iframe 이나 팝업 이동은 대상 전체의 차단으로 올리지 않는다."""
    try:
        return page is not None and req.is_navigation_request() and req.frame == page.main_frame
    except Exception:
        return False


def probe_one(browser, raw_url: str, allow_private: bool):
    url = resolve_and_check(raw_url, allow_private)
    parsed = urlparse(url)
    policy = HostPolicy(allow_private)

    # 서비스 워커를 막는다. 서비스 워커가 가로챈 요청은 context.route 를 거치지 않는다.
    context = browser.new_context(ignore_https_errors=False, service_workers="block")
    try:
        return _probe_in_context(context, url, parsed, policy)
    finally:
        # 어디서 예외가 나도 닫는다. 대상 루프는 다음 대상으로 넘어가므로 안 닫으면 쌓인다
        context.close()


def _probe_in_context(context, url, parsed, policy):
    """한 대상을 연다. context 를 닫는 일은 부르는 쪽(probe_one)이 한다."""
    console_errors, page_errors = [], []
    failed_requests, insecure_requests = [], []
    external_scripts = set()
    blocked = []          # (url, 사유) 정책으로 끊은 요청
    blocked_urls = set()
    leaked = []           # 끊기 전에 나간 요청. 라우팅이 못 본 경로가 있다는 뜻이다
    nav_blocked = []      # 최상위 문서 이동이 막힌 경우
    old_playwright = []
    page = None

    def block(req_url, why, req):
        blocked.append((req_url, why))
        blocked_urls.add(req.url)
        if _is_main_frame_navigation(req, page):
            nav_blocked.append((req_url, why))

    def on_route(route):
        """모든 요청을 나가기 전에 판정한다. 하위 자원, iframe, fetch, 리다이렉트 홉 전부.

        route 는 리다이렉트를 따라가지 않는다. 첫 요청만 보고 3xx 의 Location 은 브라우저가
        그냥 따라간다. 그래서 요청을 직접 보내되 리다이렉트를 따르지 않게 하고(max_redirects=0),
        3xx 면 Location 을 여기서 먼저 판정한다. 넘긴 3xx 를 브라우저가 따라갈 때 그 요청이 다시
        이 함수로 들어오는지는 판마다 보장이 없어서, 들어온다고 기대지 않는다.
        """
        req = route.request
        why = policy.reason(req.url)
        if why:
            block(req.url, why, req)
            route.abort("blockedbyclient")
            return
        try:
            resp = route.fetch(max_redirects=0, timeout=TIMEOUT_MS)
        except TypeError:
            # max_redirects 가 없는 옛 Playwright. 리다이렉트 홉을 미리 못 보므로 내보내지 않는다
            old_playwright.append(req.url)
            route.abort("failed")
            return
        except Exception:
            route.abort("failed")
            return
        if 300 <= resp.status < 400:
            location = resp.headers.get("location")
            if location:
                nxt = urljoin(req.url, location)
                why = policy.reason(nxt)
                if why:
                    block(nxt, why, req)
                    route.abort("blockedbyclient")
                    return
        route.fulfill(response=resp)

    def on_ws_route(ws):
        """웹소켓은 route 로 안 잡힌다. route_web_socket 이 있는 판(1.48+)에서는 붙기 전에 판정한다."""
        why = policy.reason(ws.url)
        if why:
            blocked.append((ws.url, why))
            ws.close()
            return
        ws.connect_to_server()

    def on_console(msg):
        if msg.type == "error":
            console_errors.append(msg.text)

    def on_request(req):
        # 사후 검사. 라우팅을 거쳤으면 여기서 걸릴 일이 없다. 걸리면 라우팅이 못 본 경로다
        hit = policy.chain_reason(req)
        if hit and hit[0] not in blocked_urls:
            leaked.append(hit)
        target = urlparse(req.url)
        # https 문서가 http 하위 자원을 부르면 그 자원은 평문으로 오간다.
        # 브라우저가 막기도 하지만 통과시키는 종류가 있어 직접 본다.
        if parsed.scheme == "https" and target.scheme == "http":
            insecure_requests.append(req.url)
        if req.resource_type == "script" and target.netloc and target.netloc != parsed.netloc:
            external_scripts.add("%s://%s" % (target.scheme, target.netloc))

    def on_request_failed(req):
        if req.url in blocked_urls:
            return  # 정책으로 끊은 요청은 아래 "내부 주소 요청 없음" 규칙이 따로 센다
        why = req.failure or ""
        failed_requests.append("%s %s (%s)" % (req.method, req.url, why))

    context.route("**/*", on_route)
    ws_routed = hasattr(context, "route_web_socket")
    if ws_routed:
        context.route_web_socket(re.compile(r".*"), on_ws_route)
    page = context.new_page()
    if not ws_routed:
        # 옛 판. 막지는 못하고 열린 뒤에 기록만 한다
        page.on("websocket", lambda ws: leaked.append((ws.url, policy.reason(ws.url)))
                if policy.reason(ws.url) else None)
    page.on("console", on_console)
    page.on("pageerror", lambda e: page_errors.append(str(e)))
    page.on("request", on_request)
    page.on("requestfailed", on_request_failed)

    outcomes = []
    try:
        response = page.goto(url, wait_until="domcontentloaded", timeout=TIMEOUT_MS)
        page.wait_for_timeout(SETTLE_MS)
    except Exception as e:
        if old_playwright:
            raise ProbeLoadError("Playwright 1.31 이상이 필요합니다 (route.fetch max_redirects). "
                                 "리다이렉트 홉을 검사하지 못하는 판으로는 요청을 내보내지 않습니다")
        if nav_blocked:
            # 리다이렉트가 막힌 주소로 데려가려 했다. 로드 실패가 아니라 정책 차단이다
            nav_url, why = nav_blocked[0]
            raise ProbeBlocked("문서 이동 차단: %s (%s)" % (redact_text(nav_url), why))
        # 여기서 빈 목록을 돌려주면 규칙이 통째로 사라진 모양이 되어 본체가 소멸(MISSING)로
        # 잡는다. 그 판정 자체는 맞지만, 왜 못 쟀는지를 같이 남기는 편이 조치가 빠르다.
        # 결과 행은 남기되 예외로 올려 보내 실행 실패로도 센다. 행만 남기면 종료 코드가 0 이라
        # 이 점검기를 부르는 쪽은 "전부 돌았다"로 읽는다.
        raise ProbeLoadError(trim(e))

    if nav_blocked:
        # 로드는 끝났지만 그 뒤 스크립트나 meta refresh 가 막을 주소로 옮기려 했다
        nav_url, why = nav_blocked[0]
        raise ProbeBlocked("문서 이동 차단: %s (%s)" % (redact_text(nav_url), why))

    # 이동이 끝난 자리를 본다. 리다이렉트 체인 중 하나라도, 또는 마지막 주소가 막을 호스트면
    # 그 문서의 내용(제목, canonical)을 결과에 쓰지 않는다. 메타데이터 응답이 결과 파일로 새는 길이다.
    final_hit = policy.chain_reason(response.request) if response else None
    if not final_hit:
        why = policy.reason(page.url)
        final_hit = (page.url, why) if why else None
    if final_hit:
        raise ProbeBlocked("문서 이동 차단: %s (%s)" % (redact_text(final_hit[0]), final_hit[1]))

    status = response.status if response else 0
    outcomes.append(
        ok("페이지 로드", "HTTP %d" % status)
        if 200 <= status < 400
        else bad("페이지 로드", "HTTP %d" % status)
    )

    doc = page.evaluate(_DOC_JS)

    # canonical 자기참조. 이 규칙이 있었다면 블로그 사고를 하루 만에 잡았다.
    if not doc["canonical"]:
        outcomes.append(bad("canonical 자기참조", "canonical 태그 없음"))
    else:
        try:
            here = urlparse(doc["href"])
            can = urlparse(urljoin(doc["href"], doc["canonical"]))
        except ValueError as e:
            # 대괄호가 안 닫힌 IPv6 같은 값은 urlparse 가 예외를 낸다. 결함이지 점검기 오류가 아니다
            can = None
            outcomes.append(bad("canonical 자기참조", "canonical 주소를 읽지 못함: %s (%s)"
                                % (trim(doc["canonical"], 150), e)))
        if can is not None:
            same = (
                (can.scheme, can.netloc) == (here.scheme, here.netloc)
                and can.path.rstrip("/") == here.path.rstrip("/")
            )
            outcomes.append(
                ok("canonical 자기참조", can.geturl())
                if same
                else bad("canonical 자기참조", "%s 를 가리킴 (자기 주소가 아님)" % can.geturl())
            )

    robots = doc["robots"] or ""
    outcomes.append(
        bad("색인 차단 태그 없음", "meta robots: %s" % robots)
        if "noindex" in robots.lower()
        else ok("색인 차단 태그 없음")
    )

    outcomes.append(
        ok("제목 존재", trim(doc["title"], 120))
        if doc["title"]
        else bad("제목 존재", "title이 비어 있음")
    )

    # 같은 이름의 메타가 둘이면 어느 쪽이 쓰일지 읽는 쪽마다 달라진다.
    # 블로그에서 실제로 2개였고, 둘째는 50편이 전부 같은 사이트 설명이었다.
    n_desc = doc["descriptionCount"]
    outcomes.append(
        ok("description 중복 없음")
        if n_desc <= 1
        else bad("description 중복 없음", "%d개 존재" % n_desc)
    )

    # 헤더 스캔으로는 안 보이는 값이다. 헤더에 CSP가 없어도 여기 있으면 브라우저는 적용한다.
    outcomes.append(
        ok("meta CSP", trim(doc["cspMeta"], 200))
        if doc["cspMeta"]
        else ok("meta CSP", "없음 (헤더 CSP는 HEADER 모듈이 본다)")
    )

    js_errors = page_errors + console_errors
    outcomes.append(
        ok("스크립트 오류 없음")
        if not js_errors
        else bad("스크립트 오류 없음", "%d건: %s" % (len(js_errors), trim(js_errors[0], 200)))
    )

    outcomes.append(
        ok("하위 자원 로드 실패 없음")
        if not failed_requests
        else bad(
            "하위 자원 로드 실패 없음",
            "%d건: %s" % (len(failed_requests), trim(failed_requests[0], 200)),
        )
    )

    outcomes.append(
        ok("혼합 콘텐츠 없음")
        if not insecure_requests
        else bad(
            "혼합 콘텐츠 없음",
            "%d건: %s" % (len(insecure_requests), trim(insecure_requests[0])),
        )
    )

    # 외부 스크립트는 그 자체로 결함이 아니다. 다만 그 출처가 침해되면 이 페이지도 같이
    # 침해된다. 목록을 규칙 값으로 고정해 두면 새 출처가 붙는 날 회귀로 잡힌다.
    origins = sorted(external_scripts)
    outcomes.append(ok("외부 스크립트 출처", ", ".join(origins) if origins else "없음"))

    # 공개 페이지가 사설, 루프백, 링크로컬 주소를 부른다. 끊었으니 새지는 않았지만 페이지가
    # 내부 주소를 알고 있다는 뜻이고, 사내에서 열면 그 요청은 실제로 나간다.
    hits = blocked + leaked
    outcomes.append(
        ok(RULE_INTERNAL_REQUESTS)
        if not hits
        else bad(
            RULE_INTERNAL_REQUESTS,
            "%d건%s: %s (%s)" % (
                len(hits),
                " (차단 전 %d건 나감)" % len(leaked) if leaked else "",
                trim(hits[0][0], 200), hits[0][1]),
        )
    )

    return outcomes


# ---------------------------------------------------------------- 실행

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_PROBE_ERROR = 3


def read_targets(path):
    with open(path, encoding="utf-8") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]


def main() -> int:
    ap = argparse.ArgumentParser(description="TestWeave 브라우저 점검기")
    ap.add_argument("--targets", required=True, help="대상 목록 파일 (한 줄에 URL 하나)")
    ap.add_argument("--out", default="reports/browser-findings.json")
    ap.add_argument(
        "--allow-private",
        action="store_true",
        help="사설 대역과 루프백 허용. 링크로컬은 이 옵션과 무관하게 계속 막힌다",
    )
    args = ap.parse_args()

    if not os.path.exists(args.targets):
        print("대상 목록이 없습니다: %s" % args.targets, file=sys.stderr)
        return EXIT_USAGE

    targets = read_targets(args.targets)
    if not targets:
        # 대상 0건으로 조용히 성공하면 "이상 없음" 보고가 나간다. 그게 제일 나쁘다.
        print("대상이 0건입니다: %s" % args.targets, file=sys.stderr)
        return EXIT_USAGE

    if args.allow_private:
        print(
            "[경고] --allow-private 로 실행합니다. 사설 대역과 루프백이 열립니다. "
            "링크로컬(169.254/16, fe80::/10)은 이 옵션과 무관하게 계속 막힙니다.",
            file=sys.stderr,
        )

    from playwright.sync_api import sync_playwright

    findings = {}
    failed = 0
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            for url in targets:
                # 결과 파일 키도 가린다. 본체 BrowserCheck 는 원래 주소로 못 찾으면 가린 주소로 찾는다
                key = redact_text(url)
                if key in findings:
                    # 토큰만 다른 두 대상은 가린 키가 같다. 한쪽 결과를 다른 쪽 것으로 읽히게 두지 않고
                    # 둘 다 점검 실행 실패로 남긴다. 본체는 이 행을 스캔 오류로 센다.
                    findings[key] = [bad("점검 실행", "토큰 값만 다른 대상이 둘 이상이라 결과를 구분할 수 "
                                         "없습니다. 대상 목록에서 하나로 줄이십시오")]
                    failed += 1
                    print("점검: %s ... 실패 (토큰만 다른 대상 중복)" % key)
                    continue
                print("점검: %s ... " % key, end="", flush=True)
                try:
                    outcomes = probe_one(browser, url, args.allow_private)
                    findings[key] = outcomes
                    n_bad = sum(1 for o in outcomes if o["status"] == "FAIL")
                    print("규칙 %d / 미충족 %d" % (len(outcomes), n_bad))
                except ProbeBlocked as e:
                    findings[key] = [bad(RULE_SSRF_BLOCKED, trim(e))]
                    failed += 1
                    print("차단 (%s)" % trim(redact_text(e), 120))
                except ProbeLoadError as e:
                    findings[key] = [bad("페이지 로드", str(e))]
                    failed += 1
                    print("실패 (페이지 로드: %s)" % trim(redact_text(e), 120))
                except Exception as e:
                    # 대상 하나가 죽어도 나머지는 계속한다. 다만 결과에 반드시 남긴다.
                    findings[key] = [bad("점검 실행", trim(e))]
                    failed += 1
                    print("실패 (%s)" % trim(redact_text(e), 120))
        finally:
            browser.close()

    out = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "probe": "browser-probe/0.1",
        "targets": findings,
    }
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)

    print("\n결과: %s (대상 %d, 점검 실패 %d)" % (out_path, len(targets), failed))
    return EXIT_PROBE_ERROR if failed else EXIT_OK


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
