"""probe.py 의 순수 함수 검사. Playwright 없이 돈다.

    python -m unittest discover -s tools/browser-probe -p "test_*.py"

주소 판정표와 URL 가리기 표는 본체 테스트와 같은 파일(src/test/resources/policy-vectors)을 읽는다.
본체 SsrfGuard, UrlRedactor 와 판정이 갈리면 여기서 먼저 깨진다.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe  # noqa: E402  Playwright 는 main() 안에서만 불러서 여기서는 필요 없다

VECTORS = os.path.join(HERE, "..", "..", "src", "test", "resources", "policy-vectors")


def read_table(name):
    rows = []
    with open(os.path.join(VECTORS, name), encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            rows.append(line.split("\t"))
    return rows


def fake_resolver(table):
    """이름 -> 주소 목록. 없는 이름은 OSError (getaddrinfo 와 같은 모양)."""
    def resolve(host):
        if host not in table:
            raise OSError("no such host")
        return table[host]
    return resolve


class FakeRequest:
    def __init__(self, url, redirected_from=None):
        self.url = url
        self.redirected_from = redirected_from


class AddressPolicyTest(unittest.TestCase):

    def test_matches_shared_table_with_java(self):
        rows = read_table("address-policy.tsv")
        self.assertGreaterEqual(len(rows), 20)
        for addr, default_blocked, relaxed_blocked in rows:
            with self.subTest(addr=addr):
                self.assertEqual(default_blocked == "true", probe.block_reason(addr, False) is not None)
                self.assertEqual(relaxed_blocked == "true", probe.block_reason(addr, True) is not None)

    def test_zone_id_is_ignored(self):
        self.assertIsNotNone(probe.block_reason("fe80::1%eth0", True))


class HostPolicyTest(unittest.TestCase):

    def setUp(self):
        self.resolve = fake_resolver({
            "public.example": ["192.0.2.10"],
            "internal.example": ["10.0.0.5"],
            "mixed.example": ["192.0.2.10", "127.0.0.1"],   # 하나라도 내부면 차단
            "metadata.example": ["169.254.169.254"],
            "empty.example": [],
        })

    def test_host_resolution(self):
        r = self.resolve
        self.assertIsNone(probe.host_block_reason("public.example", False, r))
        self.assertIsNotNone(probe.host_block_reason("internal.example", False, r))
        self.assertIsNone(probe.host_block_reason("internal.example", True, r))
        self.assertIsNotNone(probe.host_block_reason("mixed.example", False, r))
        self.assertIsNotNone(probe.host_block_reason("metadata.example", True, r))
        # 못 푸는 이름은 막는다. 브라우저가 다른 리졸버로 풀면 검증 없이 나간다
        self.assertIsNotNone(probe.host_block_reason("unknown.example", False, r))
        self.assertIsNotNone(probe.host_block_reason("empty.example", False, r))
        self.assertIsNotNone(probe.host_block_reason("", False, r))

    def test_ip_literals_skip_resolver(self):
        def boom(_):
            raise AssertionError("IP 리터럴은 이름 풀이를 안 한다")
        self.assertIsNotNone(probe.host_block_reason("[::1]", False, boom))
        self.assertIsNone(probe.host_block_reason("198.51.100.7", False, boom))

    def test_url_schemes(self):
        r = self.resolve
        self.assertIsNotNone(probe.url_block_reason("http://internal.example/x", False, r))
        self.assertIsNotNone(probe.url_block_reason("wss://metadata.example/s", True, r))
        self.assertIsNotNone(probe.url_block_reason("http://[fd00:ec2::254]/latest", True, r))
        self.assertIsNone(probe.url_block_reason("https://public.example/a.js", False, r))
        # 네트워크를 안 타는 스킴은 판정 대상이 아니다
        for u in ("data:text/plain,hi", "blob:https://public.example/1", "about:blank"):
            self.assertIsNone(probe.url_block_reason(u, False, r), u)

    def test_redirect_chain_is_checked_hop_by_hop(self):
        policy = probe.HostPolicy(False, self.resolve)
        first = FakeRequest("https://public.example/start")
        hop = FakeRequest("http://metadata.example/latest/meta-data/", first)
        final = FakeRequest("https://public.example/end", hop)
        hit = policy.chain_reason(final)
        self.assertIsNotNone(hit)
        self.assertEqual("http://metadata.example/latest/meta-data/", hit[0])
        self.assertIsNone(policy.chain_reason(first))

    def test_policy_caches_per_host(self):
        calls = []

        def counting(host):
            calls.append(host)
            return ["192.0.2.10"]
        policy = probe.HostPolicy(False, counting)
        for path in ("/a", "/b", "/c.js"):
            self.assertIsNone(policy.reason("https://Public.Example" + path))
        self.assertEqual(["public.example"], calls)

    def test_initial_target_checks(self):
        r = self.resolve
        self.assertEqual("https://public.example/", probe.resolve_and_check("https://public.example/", False, r))
        with self.assertRaises(probe.ProbeBlocked):
            probe.resolve_and_check("https://internal.example/", False, r)
        with self.assertRaises(probe.ProbeBlocked):
            probe.resolve_and_check("https://user:pw@public.example/", False, r)
        with self.assertRaises(ValueError):
            probe.resolve_and_check("ftp://public.example/", False, r)


class RedactionTest(unittest.TestCase):

    def test_matches_shared_table_with_java(self):
        rows = read_table("url-redaction.tsv")
        self.assertGreaterEqual(len(rows), 10)
        for src, want in rows:
            with self.subTest(src=src):
                self.assertEqual(want, probe.redact_text(src))

    def test_outcome_rows_are_redacted(self):
        row = probe.bad("하위 자원 로드 실패 없음", "GET https://example.com/a.js?api_key=s3cr3t (net::ERR_FAILED)")
        self.assertNotIn("s3cr3t", row["detail"])
        self.assertIn("api_key=REDACTED", row["detail"])
        self.assertEqual("", probe.ok("제목 존재")["detail"])

    def test_ssrf_rule_name_matches_java(self):
        # 본체 CheckOutcome.RULE_SSRF_BLOCKED. 이 이름이어야 본체가 스캔 오류로 센다
        self.assertEqual("SSRF 차단", probe.RULE_SSRF_BLOCKED)


# ---------------------------------------------------------------- 가짜 브라우저
# Playwright 를 깔지 않고 _probe_in_context 의 차단 흐름을 돌린다. 실제 브라우저 동작을 흉내 낸 것이라
# 판정 로직(언제 막고 무엇을 남기나)만 확인한다. Playwright API 자체의 동작은 확인하지 못한다.

class FakeResponse:
    def __init__(self, status, headers=None, request=None):
        self.status = status
        self.headers = headers or {}
        self.request = request


class FakeFrame:
    pass


class FakeReq:
    def __init__(self, url, frame, navigation=True, redirected_from=None):
        self.url = url
        self.frame = frame
        self._nav = navigation
        self.redirected_from = redirected_from
        self.resource_type = "document" if navigation else "script"
        self.method = "GET"
        self.failure = "net::ERR_BLOCKED_BY_CLIENT"

    def is_navigation_request(self):
        return self._nav


class FakeRoute:
    def __init__(self, request, server):
        self.request = request
        self.server = server
        self.outcome = None
        self.fetched = []

    def fetch(self, max_redirects=None, timeout=None):
        self.server.hits.append(self.request.url)
        status, headers = self.server.pages.get(self.request.url, (200, {}))
        return FakeResponse(status, headers)

    def fulfill(self, response):
        self.outcome = ("fulfill", response)

    def abort(self, code="failed"):
        self.outcome = ("abort", code)

    def continue_(self):
        self.outcome = ("continue", None)


class FakePage:
    def __init__(self, context):
        self.context = context
        self.main_frame = FakeFrame()
        self.url = "about:blank"
        self.handlers = {}
        self.after_load = []   # 로드 뒤 일어나는 이동(스크립트, meta refresh)

    def on(self, event, fn):
        self.handlers.setdefault(event, []).append(fn)

    def _emit(self, event, arg):
        for fn in self.handlers.get(event, []):
            fn(arg)

    def _navigate(self, url):
        prev = None
        for _ in range(10):
            req = FakeReq(url, self.main_frame, True, prev)
            self._emit("request", req)
            if prev is not None:
                # 나쁜 경우를 흉내 낸다: 넘겨준 3xx 를 따라간 다음 홉은 route 를 다시 거치지 않고 바로 나간다
                server = self.context.server
                server.hits.append(url)
                status, headers = server.pages.get(url, (200, {}))
                resp = FakeResponse(status, headers, req)
                if 300 <= status < 400 and "location" in headers:
                    prev, url = req, headers["location"]
                    continue
                self.url = url
                return resp
            route = FakeRoute(req, self.context.server)
            self.context.handler(route)
            kind, resp = route.outcome
            if kind == "abort":
                self._emit("requestfailed", req)
                raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT at " + url)
            resp.request = req
            if 300 <= resp.status < 400 and "location" in resp.headers:
                prev, url = req, resp.headers["location"]
                continue
            self.url = url
            return resp
        raise RuntimeError("too many redirects")

    def goto(self, url, wait_until=None, timeout=None):
        return self._navigate(url)

    def wait_for_timeout(self, ms):
        for nxt in self.after_load:
            try:
                self._navigate(nxt)
            except RuntimeError:
                pass   # 로드 뒤 이동이 막혀도 goto 는 이미 돌아왔다

    def evaluate(self, js):
        return {"canonical": self.url, "robots": None, "cspMeta": None, "title": "t",
                "href": self.url, "descriptionCount": 1}


class FakeContext:
    def __init__(self, server):
        self.server = server
        self.handler = None
        self.page = None

    def route(self, pattern, handler):
        self.handler = handler

    def route_web_socket(self, pattern, handler):
        self.ws_handler = handler

    def new_page(self):
        self.page = FakePage(self)
        return self.page


class FakeServer:
    def __init__(self, pages):
        self.pages = pages
        self.hits = []


def run_fake(pages, start, after_load=None, server=None):
    server = server or FakeServer(pages)
    ctx = FakeContext(server)
    orig = ctx.new_page

    def new_page():
        pg = orig()
        pg.after_load = after_load or []
        return pg
    ctx.new_page = new_page
    policy = probe.HostPolicy(False, fake_resolver({
        "public.example": ["192.0.2.10"],
        "other.example": ["198.51.100.7"],
    }))
    from urllib.parse import urlparse
    return server, probe._probe_in_context(ctx, start, urlparse(start), policy)


class FakeBrowserFlowTest(unittest.TestCase):

    def test_redirect_to_metadata_is_blocked_before_it_goes_out(self):
        pages = {"https://public.example/": (302, {"location": "http://169.254.169.254/latest/meta-data/"})}
        with self.assertRaises(probe.ProbeBlocked) as cm:
            run_fake(pages, "https://public.example/")
        self.assertIn("169.254.169.254", str(cm.exception))

    def test_metadata_never_fetched(self):
        pages = {"https://public.example/": (302, {"location": "http://169.254.169.254/x"})}
        server = FakeServer(pages)
        try:
            run_fake(pages, "https://public.example/", server=server)
        except probe.ProbeBlocked:
            pass
        self.assertEqual(["https://public.example/"], server.hits)  # 첫 요청만 나갔다

    def test_public_redirect_chain_is_followed(self):
        pages = {"https://public.example/": (301, {"location": "https://other.example/home"})}
        _, outcomes = run_fake(pages, "https://public.example/")
        rules = {o["rule"]: o["status"] for o in outcomes}
        self.assertEqual("PASS", rules["페이지 로드"])
        self.assertEqual("PASS", rules[probe.RULE_INTERNAL_REQUESTS])

    def test_late_navigation_to_internal_host_is_reported(self):
        # 로드는 정상으로 끝났는데 settle 동안 내부 주소로 이동하려 했다
        with self.assertRaises(probe.ProbeBlocked):
            run_fake({}, "https://public.example/", after_load=["http://10.0.0.5/admin"])


if __name__ == "__main__":
    unittest.main()
