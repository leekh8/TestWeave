package com.testweave.check;

import org.junit.jupiter.api.Test;

import com.testweave.domain.SecurityTarget;

import java.net.http.HttpHeaders;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** HSTS max-age 값 검증 + 존재하지만-약한 헤더 검증 — 취약 설정 통과 회귀 방지. */
class HeaderCheckTest {

    @Test
    void maxAgeZero_isDisabled() {
        assertFalse(HeaderCheck.hstsEnabled("max-age=0"));
        assertFalse(HeaderCheck.hstsEnabled("max-age=0; includeSubDomains"));
    }

    @Test
    void positiveMaxAge_isEnabled() {
        assertTrue(HeaderCheck.hstsEnabled("max-age=31536000"));
        assertTrue(HeaderCheck.hstsEnabled("max-age=31536000; includeSubDomains; preload"));
        assertTrue(HeaderCheck.hstsEnabled("max-age = 63072000"));  // 공백 허용
    }

    @Test
    void missingMaxAge_notEnabled() {
        assertFalse(HeaderCheck.hstsEnabled("includeSubDomains"));
        assertFalse(HeaderCheck.hstsEnabled(""));
    }

    @Test
    void shortMaxAge_isTooWeak() {
        // 1년 미만은 실효성이 없어 비활성으로 본다(존재만으로 PASS 금지)
        assertFalse(HeaderCheck.hstsEnabled("max-age=1"));
        assertFalse(HeaderCheck.hstsEnabled("max-age=86400"));           // 1일
        assertTrue(HeaderCheck.hstsEnabled("max-age=31536000"));         // 정확히 1년
    }

    @Test
    void xFrameOptions_weakValuesFail() {
        assertNull(HeaderCheck.headerWeakness("X-Frame-Options", "DENY"));
        assertNull(HeaderCheck.headerWeakness("X-Frame-Options", "sameorigin"));
        assertNotNull(HeaderCheck.headerWeakness("X-Frame-Options", "ALLOWALL"));
        assertNotNull(HeaderCheck.headerWeakness("X-Frame-Options", "ALLOW-FROM https://x"));
    }

    @Test
    void csp_wildcardAndUnsafeInlineFail() {
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "default-src 'self'"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "default-src 'self' 'unsafe-inline'"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "default-src *"));
    }

    @Test
    void xContentTypeOptions_mustBeNosniff() {
        assertNull(HeaderCheck.headerWeakness("X-Content-Type-Options", "nosniff"));
        assertNotNull(HeaderCheck.headerWeakness("X-Content-Type-Options", "sniff"));
    }

    @Test
    void referrerPolicy_unknownTokenFails() {
        assertNull(HeaderCheck.headerWeakness("Referrer-Policy", "no-referrer"));
        assertNull(HeaderCheck.headerWeakness("Referrer-Policy", "strict-origin-when-cross-origin"));
        assertNull(HeaderCheck.headerWeakness("Referrer-Policy", "no-referrer, strict-origin")); // 목록 중 유효
        assertNotNull(HeaderCheck.headerWeakness("Referrer-Policy", "banana"));
    }

    @Test
    void hsts_parsesDirectivesNotSubstrings() {
        assertFalse(HeaderCheck.hstsEnabled("x-max-age=31536000"), "다른 디렉티브 이름");
        assertFalse(HeaderCheck.hstsEnabled("max-age=31536000junk"), "숫자 뒤 쓰레기");
        assertFalse(HeaderCheck.hstsEnabled("max-age=0000000000000000000"), "앞자리 0 은 크기가 아니다");
        assertFalse(HeaderCheck.hstsEnabled("max-age=31536000; max-age=31536000"), "중복 디렉티브는 무효");
        assertTrue(HeaderCheck.hstsEnabled("max-age=\"31536000\"; includeSubDomains"), "따옴표 값 허용");
        assertTrue(HeaderCheck.hstsEnabled("MAX-AGE=31536000"));
    }

    @Test
    void csp_tokenizesSources() {
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", ""), "빈 CSP");
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "unknown-directive value"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "default-src\t*"), "탭으로 띄운 와일드카드");
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "default-src 'self'; script-src *"));
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "default-src https://unsafe-inline.example"), "호스트 이름 속 문자열은 토큰이 아니다");
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "frame-ancestors 'none'"),
                "스크립트 제한이 없는 CSP");
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'self'; object-src 'none'"));
    }

    /** 리다이렉트 없이 200 과 주어진 헤더를 돌려준다. 최종 URL 은 대상 URL 그대로다. */
    private static HeaderCheck checkReturning(Map<String, List<String>> headers) {
        return new HeaderCheck(new SafeHttpFetcher(url -> new SafeHttpFetcher.Response(200,
                HttpHeaders.of(headers, (a, b) -> true), Optional.empty())));
    }

    private static final Map<String, List<String>> STRONG = Map.of(
            "Strict-Transport-Security", List.of("max-age=31536000"),
            "Content-Security-Policy", List.of("default-src 'self'"),
            "X-Frame-Options", List.of("DENY"),
            "X-Content-Type-Options", List.of("nosniff"),
            "Referrer-Policy", List.of("no-referrer"));

    private static String statusOf(List<CheckOutcome> os, String rule) {
        return os.stream().filter(o -> o.rule().equals(rule)).findFirst().orElseThrow().status();
    }

    @Test
    void hsts_onPlainHttpResponse_fails() {
        List<CheckOutcome> os = checkReturning(STRONG)
                .run(new SecurityTarget("t", "http://93.184.216.34/", "HEADER"));
        assertEquals("FAIL", statusOf(os, "HSTS 적용"), "평문 응답의 HSTS 는 브라우저가 무시한다");
        List<CheckOutcome> tls = checkReturning(STRONG)
                .run(new SecurityTarget("t", "https://93.184.216.34/", "HEADER"));
        assertEquals("PASS", statusOf(tls, "HSTS 적용"));
    }

    @Test
    void conflictingFrameOptions_fails() {
        Map<String, List<String>> h = new java.util.HashMap<>(STRONG);
        h.put("X-Frame-Options", List.of("DENY", "SAMEORIGIN"));
        List<CheckOutcome> os = checkReturning(h)
                .run(new SecurityTarget("t", "https://93.184.216.34/", "HEADER"));
        assertEquals("FAIL", statusOf(os, "클릭재킹 방어(X-Frame-Options)"));
    }

    @Test
    void referrerPolicy_lastRecognizedTokenWins() {
        // 브라우저는 알아듣는 마지막 토큰을 쓴다. 앞의 no-referrer 는 효력이 없다
        assertNotNull(HeaderCheck.headerWeakness("Referrer-Policy", "no-referrer, unsafe-url"));
        assertNotNull(HeaderCheck.headerWeakness("Referrer-Policy", "unsafe-url"));
        // 모르는 토큰은 건너뛰고 그 앞의 유효 토큰이 적용된다(새 정책을 쓰면서 옛 브라우저용 대체값을 앞에 두는 방식)
        assertNull(HeaderCheck.headerWeakness("Referrer-Policy", "strict-origin, future-policy"));
        assertNull(HeaderCheck.headerWeakness("Referrer-Policy", "unsafe-url, no-referrer"));
    }

    @Test
    void referrerPolicy_multipleHeadersAreOneList() {
        Map<String, List<String>> h = new java.util.HashMap<>(STRONG);
        h.put("Referrer-Policy", List.of("no-referrer", "unsafe-url"));
        List<CheckOutcome> os = checkReturning(h)
                .run(new SecurityTarget("t", "https://93.184.216.34/", "HEADER"));
        assertEquals("FAIL", statusOf(os, "Referrer-Policy 적용"));
    }

    @Test
    void csp_unsafeInlineIgnoredWhenNonceOrHashPresent() {
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "script-src 'self' 'nonce-r4nd0m' 'unsafe-inline'"));
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'sha256-abc=' 'unsafe-inline'"));
        // nonce 가 다른 디렉티브에 있으면 무시되지 않는다
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "script-src 'nonce-r4nd0m'; style-src 'unsafe-inline'"));
    }

    @Test
    void csp_schemeOnlyScriptSourcesAreWildcards() {
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'self' https:"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "default-src data:"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src https://*"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src https://*:443/js/"));
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src https://*.example.com"));
        // img-src 의 https: 는 스크립트 실행과 무관하다
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "default-src 'self'; img-src https: data:"));
    }

    @Test
    void csp_strictDynamicWithNonceIgnoresHostSources() {
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "script-src 'nonce-r4nd0m' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'"));
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'strict-dynamic' https:"));
        // strict-dynamic 은 스크립트 디렉티브에서만 의미가 있다
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "script-src 'self'; style-src 'strict-dynamic' 'unsafe-inline'"));
    }

    @Test
    void csp_scriptSrcElemIsChecked() {
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'self'; script-src-elem https:"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "script-src 'nonce-abc' 'strict-dynamic'; script-src-elem *"));
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'self'; script-src-elem 'self'"));
    }

    @Test
    void csp_malformedNonceDoesNotNeutralizeUnsafeInline() {
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'unsafe-inline' 'nonce-'"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'unsafe-inline' 'sha256-!!!'"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'unsafe-inline' 'nonce-abc"));
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src 'unsafe-inline' 'nonce-QWxh_-+/=='"));
    }

    @Test
    void csp_defaultSrcStrictDynamicDoesNotCoverStyles() {
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "default-src 'strict-dynamic' 'unsafe-inline'; script-src 'self'"));
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy",
                "default-src 'strict-dynamic' 'unsafe-inline'; style-src 'self'"));
    }

    @Test
    void csp_multiplePoliciesAreAllEnforced() {
        // 하나라도 강하면 브라우저가 그 정책으로 막는다
        assertNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src https:, script-src 'self'"));
        assertNotNull(HeaderCheck.headerWeakness("Content-Security-Policy", "script-src https:, frame-ancestors 'none'"));
        Map<String, List<String>> h = new java.util.HashMap<>(STRONG);
        h.put("Content-Security-Policy", List.of("script-src https:", "default-src 'self'"));
        List<CheckOutcome> os = checkReturning(h)
                .run(new SecurityTarget("t", "https://93.184.216.34/", "HEADER"));
        assertEquals("PASS", statusOf(os, "CSP 적용"));
    }
}
