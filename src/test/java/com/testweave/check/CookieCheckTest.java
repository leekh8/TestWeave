package com.testweave.check;

import org.junit.jupiter.api.Test;

import com.testweave.domain.SecurityTarget;

import java.net.http.HttpHeaders;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Set-Cookie 속성 파싱 검증 — 부분문자열 오탐 회귀 방지. 네트워크 불필요. */
class CookieCheckTest {

    @Test
    void valueContainingSecureWord_isNotFalsePositive() {
        // 값에 "secure"/"httponly" 문자열이 들어있지만 실제 속성은 없음
        Set<String> attrs = CookieCheck.attributesOf("sid=SecureRandomHttpOnlyValue123; Path=/");
        assertFalse(attrs.contains("secure"), "값 속 'secure'를 속성으로 오판하면 안 됨");
        assertFalse(attrs.contains("httponly"));
        assertFalse(attrs.contains("samesite"));
    }

    @Test
    void allFlagsPresent() {
        Set<String> attrs = CookieCheck.attributesOf("sid=abc; Secure; HttpOnly; SameSite=Strict; Path=/");
        assertTrue(attrs.contains("secure"));
        assertTrue(attrs.contains("httponly"));
        assertTrue(attrs.contains("samesite"));
    }

    @Test
    void caseInsensitive() {
        Set<String> attrs = CookieCheck.attributesOf("sid=abc; SECURE; httpOnly");
        assertTrue(attrs.contains("secure"));
        assertTrue(attrs.contains("httponly"));
    }

    @Test
    void noAttributes() {
        assertTrue(CookieCheck.attributesOf("sid=value").isEmpty());
    }

    @Test
    void sameSiteValue_extractsValue() {
        assertEquals("strict", CookieCheck.sameSiteValue("sid=abc; SameSite=Strict"));
        assertEquals("none", CookieCheck.sameSiteValue("sid=abc; Secure; SameSite=None"));
        assertNull(CookieCheck.sameSiteValue("sid=abc; Secure"));
    }

    @Test
    void sameSiteNone_withoutSecure_fails() {
        // SameSite=None 은 Secure 없이는 취약 → FAIL
        assertEquals("FAIL", CookieCheck.sameSiteOutcome("sid", "none", false).status());
        // Secure 동반이면 PASS
        assertEquals("PASS", CookieCheck.sameSiteOutcome("sid", "none", true).status());
    }

    @Test
    void sameSite_missingFails_strictPasses() {
        assertEquals("FAIL", CookieCheck.sameSiteOutcome("sid", null, true).status());
        assertEquals("PASS", CookieCheck.sameSiteOutcome("sid", "strict", false).status());
        assertEquals("PASS", CookieCheck.sameSiteOutcome("sid", "lax", false).status());
    }

    @Test
    void sameSite_lastValueWins_andUnknownValueFails() {
        // 브라우저는 마지막 속성을 쓴다. 첫 것을 읽으면 Secure 없는 None 이 Lax 로 통과했다
        String last = CookieCheck.sameSiteValue("sid=1; HttpOnly; SameSite=Lax; SameSite=None");
        assertEquals("none", last);
        assertEquals("FAIL", CookieCheck.sameSiteOutcome("sid", last, false).status());
        assertEquals("FAIL", CookieCheck.sameSiteOutcome("sid", "bogus", true).status());
    }

    private static CookieCheck checkWithHops(Map<String, SafeHttpFetcher.Response> byUrl) {
        return new CookieCheck(new SafeHttpFetcher(byUrl::get));
    }

    private static SafeHttpFetcher.Response resp(int status, String location, String... cookies) {
        Map<String, List<String>> h = cookies.length == 0 ? Map.of() : Map.of("Set-Cookie", List.of(cookies));
        return new SafeHttpFetcher.Response(status, HttpHeaders.of(h, (a, b) -> true),
                Optional.ofNullable(location));
    }

    @Test
    void cookieSetOnRedirectHop_isChecked() {
        // 302 에 세션 쿠키를 싣고 최종 200 에는 쿠키가 없는 흔한 로그인 흐름
        CookieCheck check = checkWithHops(Map.of(
                "https://93.184.216.34/", resp(302, "https://93.184.216.34/home", "sid=1; Path=/"),
                "https://93.184.216.34/home", resp(200, null)));
        List<CheckOutcome> os = check.run(new SecurityTarget("t", "https://93.184.216.34/", "COOKIE"));
        assertTrue(os.stream().anyMatch(o -> o.rule().equals("쿠키 sid Secure 플래그") && o.status().equals("FAIL")),
                os.toString());
        assertFalse(os.stream().anyMatch(o -> o.rule().startsWith("쿠키 미설정")), os.toString());
    }

    @Test
    void sameNameCookiesOnDifferentPaths_getDistinctRules() {
        CookieCheck check = checkWithHops(Map.of("https://93.184.216.34/", resp(200, null,
                "sid=1; Path=/admin; HttpOnly; SameSite=Strict",
                "sid=2; Path=/; Secure; HttpOnly; SameSite=Strict")));
        List<String> rules = check.run(new SecurityTarget("t", "https://93.184.216.34/", "COOKIE"))
                .stream().map(CheckOutcome::rule).toList();
        assertTrue(rules.contains("쿠키 sid(path=/admin) Secure 플래그"), rules.toString());
        assertTrue(rules.contains("쿠키 sid(path=/) Secure 플래그"), rules.toString());
        assertEquals(rules.size(), new java.util.HashSet<>(rules).size(), "규칙 키가 겹치면 안 된다");
    }

    @Test
    void sameCookieResetOnLaterHop_lastWriteWins() {
        CookieCheck check = checkWithHops(Map.of(
                "https://93.184.216.34/", resp(302, "/next", "sid=1; Path=/"),
                "https://93.184.216.34/next", resp(200, null, "sid=2; Path=/; Secure; HttpOnly; SameSite=Lax")));
        List<CheckOutcome> os = check.run(new SecurityTarget("t", "https://93.184.216.34/", "COOKIE"));
        assertEquals(3, os.size(), os.toString());
        assertTrue(os.stream().allMatch(o -> o.status().equals("PASS")), os.toString());
    }

    @Test
    void prefix_noPrefixMakesNoRule() {
        assertNull(CookieCheck.prefixOutcome("sid", "sid=1; Secure", true, true));
    }

    @Test
    void prefix_secureRequiresSecure() {
        assertEquals("FAIL", CookieCheck.prefixOutcome("__Secure-id", "__Secure-id=1; Path=/", false, true).status());
        assertEquals("PASS", CookieCheck.prefixOutcome("__Secure-id", "__Secure-id=1; Secure; Domain=example.com", true, true).status());
    }

    @Test
    void prefix_hostRequiresRootPathAndNoDomain() {
        assertEquals("PASS", CookieCheck.prefixOutcome("__Host-sid", "__Host-sid=1; Secure; Path=/", true, true).status());
        CheckOutcome noPath = CookieCheck.prefixOutcome("__Host-sid", "__Host-sid=1; Secure", true, true);
        assertEquals("FAIL", noPath.status());
        assertTrue(noPath.detail().contains("Path=/"), noPath.detail());
        assertEquals("FAIL", CookieCheck.prefixOutcome("__Host-sid", "__Host-sid=1; Secure; Path=/app", true, true).status());
        CheckOutcome withDomain = CookieCheck.prefixOutcome("__Host-sid",
                "__Host-sid=1; Secure; Path=/; Domain=example.com", true, true);
        assertEquals("FAIL", withDomain.status());
        assertTrue(withDomain.detail().contains("Domain"), withDomain.detail());
    }

    @Test
    void prefix_cookieFromPlainHttpHopFails() {
        CheckOutcome o = CookieCheck.prefixOutcome("__Host-sid", "__Host-sid=1; Secure; Path=/", true, false);
        assertEquals("FAIL", o.status());
        assertTrue(o.detail().contains("https"), o.detail());
    }

    @Test
    void prefixRule_usesSchemeOfHopThatSetTheCookie() {
        // http 홉이 쿠키를 싣고 https 로 넘기는 흐름. 최종 URL 이 https 여도 쿠키는 평문으로 왔다
        CookieCheck check = checkWithHops(Map.of(
                "http://93.184.216.34/", resp(302, "https://93.184.216.34/",
                        "__Secure-sid=1; Secure; HttpOnly; SameSite=Lax"),
                "https://93.184.216.34/", resp(200, null)));
        List<CheckOutcome> os = check.run(new SecurityTarget("t", "http://93.184.216.34/", "COOKIE"));
        assertTrue(os.stream().anyMatch(o -> o.rule().equals("쿠키 __Secure-sid 접두사 규칙")
                && o.status().equals("FAIL")), os.toString());
    }

    @Test
    void prefix_isCaseInsensitiveLikeBrowsers() {
        assertEquals("FAIL", CookieCheck.prefixOutcome("__HOST-sid", "__HOST-sid=1; Path=/", false, true).status());
    }

    @Test
    void prefixRule_appearsInRunOnlyForPrefixedCookies() {
        CookieCheck check = checkWithHops(Map.of("https://93.184.216.34/", resp(200, null,
                "__Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/app",
                "theme=dark; Secure; HttpOnly; SameSite=Lax")));
        List<CheckOutcome> os = check.run(new SecurityTarget("t", "https://93.184.216.34/", "COOKIE"));
        assertEquals(7, os.size(), os.toString());
        assertTrue(os.stream().anyMatch(o -> o.rule().equals("쿠키 __Host-sid 접두사 규칙")
                && o.status().equals("FAIL")), os.toString());
        assertFalse(os.stream().anyMatch(o -> o.rule().equals("쿠키 theme 접두사 규칙")), os.toString());
    }
}
