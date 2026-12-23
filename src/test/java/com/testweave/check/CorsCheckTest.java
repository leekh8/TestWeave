package com.testweave.check;

import com.testweave.domain.SecurityTarget;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CORS 반사 판정. 네트워크 없이 transport 를 바꿔 끼운다. */
class CorsCheckTest {

    private static final String TARGET = "https://93.184.216.34/";

    private static HttpHeaders headers(Map<String, List<String>> h) {
        return HttpHeaders.of(h, (a, b) -> true);
    }

    /** 받은 Origin 을 기록하고, 응답 헤더는 Origin 별로 정한 값을 돌려준다. */
    private static class OriginEcho implements SafeHttpFetcher.Transport {
        final List<String> seenOrigins = new ArrayList<>();
        final java.util.function.Function<String, Map<String, List<String>>> responder;

        OriginEcho(java.util.function.Function<String, Map<String, List<String>>> responder) {
            this.responder = responder;
        }

        @Override
        public SafeHttpFetcher.Response send(String url) {
            return send(url, Map.of());
        }

        @Override
        public SafeHttpFetcher.Response send(String url, Map<String, String> requestHeaders) {
            String origin = requestHeaders.get("Origin");
            seenOrigins.add(origin);
            return new SafeHttpFetcher.Response(200, headers(responder.apply(origin)), Optional.empty());
        }
    }

    private static List<CheckOutcome> run(OriginEcho transport) {
        return new CorsCheck(new SafeHttpFetcher(transport))
                .run(new SecurityTarget("t", TARGET, "CORS"));
    }

    private static CheckOutcome byRule(List<CheckOutcome> os, String rule) {
        return os.stream().filter(o -> o.rule().equals(rule)).findFirst().orElseThrow(() ->
                new AssertionError(rule + " 없음: " + os));
    }

    @Test
    void reflectingOriginWithCredentials_fails() {
        OriginEcho t = new OriginEcho(origin -> Map.of(
                "Access-Control-Allow-Origin", List.of(origin),
                "Access-Control-Allow-Credentials", List.of("true")));
        List<CheckOutcome> os = run(t);
        assertEquals(List.of(CorsCheck.PROBE_ORIGIN, "null"), t.seenOrigins, "Origin 두 가지를 실제로 보내야 한다");
        assertEquals("FAIL", byRule(os, CorsCheck.RULE_ARBITRARY).status());
        assertEquals("FAIL", byRule(os, CorsCheck.RULE_NULL).status());
    }

    @Test
    void reflectingWithoutCredentials_passesWithNote() {
        List<CheckOutcome> os = run(new OriginEcho(origin -> Map.of(
                "Access-Control-Allow-Origin", List.of(origin))));
        CheckOutcome o = byRule(os, CorsCheck.RULE_ARBITRARY);
        assertEquals("PASS", o.status());
        assertTrue(o.detail().contains("허용"), o.detail());
    }

    @Test
    void wildcardWithCredentials_passesBecauseBrowsersRejectIt() {
        List<CheckOutcome> os = run(new OriginEcho(origin -> Map.of(
                "Access-Control-Allow-Origin", List.of("*"),
                "Access-Control-Allow-Credentials", List.of("true"))));
        assertTrue(os.stream().allMatch(o -> o.status().equals("PASS")), os.toString());
    }

    @Test
    void onlyNullAllowed_failsNullRuleOnly() {
        List<CheckOutcome> os = run(new OriginEcho(origin -> {
            Map<String, List<String>> h = new HashMap<>();
            h.put("Access-Control-Allow-Credentials", List.of("true"));
            if ("null".equals(origin)) {
                h.put("Access-Control-Allow-Origin", List.of("null"));
            }
            return h;
        }));
        assertEquals("PASS", byRule(os, CorsCheck.RULE_ARBITRARY).status());
        assertEquals("FAIL", byRule(os, CorsCheck.RULE_NULL).status());
    }

    @Test
    void duplicateAllowOriginHeaders_areNotReflection() {
        HttpHeaders h = headers(Map.of(
                "Access-Control-Allow-Origin", List.of(CorsCheck.PROBE_ORIGIN, "https://a.example"),
                "Access-Control-Allow-Credentials", List.of("true")));
        assertEquals("PASS", CorsCheck.originOutcome("r", CorsCheck.PROBE_ORIGIN, h).status());
    }

    @Test
    void credentialsHeaderMustBeExactlyOneLowercaseTrue() {
        Map<String, List<String>> base = Map.of("Access-Control-Allow-Origin", List.of(CorsCheck.PROBE_ORIGIN));
        for (List<String> acac : List.of(List.of("TRUE"), List.of("true", "true"), List.of("true", "false"))) {
            Map<String, List<String>> h = new HashMap<>(base);
            h.put("Access-Control-Allow-Credentials", acac);
            assertEquals("PASS", CorsCheck.originOutcome("r", CorsCheck.PROBE_ORIGIN, headers(h)).status(),
                    "브라우저가 거부하는 값: " + acac);
        }
    }

    @Test
    void firstRequestFailure_stillRunsNullProbe() {
        SafeHttpFetcher.Transport t = new SafeHttpFetcher.Transport() {
            @Override
            public SafeHttpFetcher.Response send(String url) {
                throw new UnsupportedOperationException();
            }

            @Override
            public SafeHttpFetcher.Response send(String url, Map<String, String> rh) throws java.io.IOException {
                if (!"null".equals(rh.get("Origin"))) {
                    throw new java.io.IOException("connection reset");
                }
                return new SafeHttpFetcher.Response(200, headers(Map.of(
                        "Access-Control-Allow-Origin", List.of("null"),
                        "Access-Control-Allow-Credentials", List.of("true"))), Optional.empty());
            }
        };
        List<CheckOutcome> os = new CorsCheck(new SafeHttpFetcher(t)).run(new SecurityTarget("t", TARGET, "CORS"));
        assertEquals("FAIL", byRule(os, CorsCheck.RULE_NULL).status());
        assertEquals("FAIL", byRule(os, CheckOutcome.RULE_HTTP_CONNECT).status());
        assertEquals(2, os.size(), os.toString());
    }

    @Test
    void redirectToPrivateAddress_isBlockedWithOriginHeader() {
        OriginEcho t = new OriginEcho(origin -> Map.of()) {
            @Override
            public SafeHttpFetcher.Response send(String url, Map<String, String> rh) {
                seenOrigins.add(rh.get("Origin"));
                return new SafeHttpFetcher.Response(302, headers(Map.of()), Optional.of("http://169.254.169.254/"));
            }
        };
        List<CheckOutcome> os = new CorsCheck(new SafeHttpFetcher(t)).run(new SecurityTarget("t", TARGET, "CORS"));
        assertEquals(CheckOutcome.RULE_SSRF_BLOCKED, os.get(0).rule(), os.toString());
        assertEquals(1, t.seenOrigins.size(), "메타데이터 주소로는 요청을 보내지 않아야 한다");
    }

    @Test
    void redirectedResponse_namesFinalUrl() {
        CheckOutcome o = CorsCheck.originOutcome("r", "null", headers(Map.of(
                "Access-Control-Allow-Origin", List.of("null"),
                "Access-Control-Allow-Credentials", List.of("true"))),
                "https://93.184.216.34/api", TARGET);
        assertTrue(o.detail().contains("https://93.184.216.34/api"), o.detail());
    }

    @Test
    void noCorsHeaders_passes() {
        List<CheckOutcome> os = run(new OriginEcho(origin -> Map.of()));
        assertEquals(2, os.size(), os.toString());
        assertTrue(os.stream().allMatch(o -> o.status().equals("PASS")), os.toString());
    }

    @Test
    void privateTarget_isBlockedBeforeAnyRequest() {
        OriginEcho t = new OriginEcho(origin -> Map.of());
        List<CheckOutcome> os = new CorsCheck(new SafeHttpFetcher(t))
                .run(new SecurityTarget("t", "http://127.0.0.1:8080/", "CORS"));
        assertEquals(CheckOutcome.RULE_SSRF_BLOCKED, os.get(0).rule());
        assertTrue(t.seenOrigins.isEmpty(), "차단 대상에는 요청을 보내지 않아야 한다");
    }

    @Test
    void fetcherRejectsHeaderInjection() {
        SafeHttpFetcher f = new SafeHttpFetcher(new OriginEcho(origin -> Map.of()));
        for (String bad : List.of("https://a.example\r\nX-Evil: 1", "a\rb", "a\nb")) {
            assertThrows(IllegalArgumentException.class, () -> f.fetch(TARGET, Map.of("Origin", bad)), bad);
        }
    }

    @Test
    void fetcherRejectsHeadersOutsideAllowlist() {
        SafeHttpFetcher f = new SafeHttpFetcher(new OriginEcho(origin -> Map.of()));
        for (String name : List.of("Authorization", "Cookie", "Origin\r\nX-Evil")) {
            assertThrows(IllegalArgumentException.class, () -> f.fetch(TARGET, Map.of(name, "x")), name);
        }
    }

    @Test
    void jdkHttpClientAcceptsOriginHeader() {
        // JDK HttpClient 는 일부 헤더(Host 등)를 막는다. Origin 이 막히면 운영에서만 실패한다
        assertDoesNotThrow(() -> HttpRequest.newBuilder(URI.create(TARGET))
                .header("Origin", CorsCheck.PROBE_ORIGIN).GET().build());
    }
}
