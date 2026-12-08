package com.testweave.check;

import java.util.Set;

/** 규칙 하나에 대한 점검 결과(불변). 각 SecurityCheck가 여러 개를 반환한다. */
public record CheckOutcome(String rule, String status, String detail) {

    /**
     * detail 은 DB, 리포트, SARIF 로 그대로 나간다. 예외 메시지와 리다이렉트 주소가 섞여
     * 들어오므로 만들 때 한 번 가린다. 점검 모듈마다 가리게 두면 하나는 꼭 빠진다.
     */
    public CheckOutcome {
        detail = UrlRedactor.redact(detail);
    }

    /** HTTP 요청 자체가 실패했다. */
    public static final String RULE_HTTP_CONNECT = "HTTP 연결";
    /** TLS 연결이나 핸드셰이크가 실패했다. */
    public static final String RULE_TLS_CONNECT = "TLS 연결";
    /** 대상이 스캔 정책(SsrfGuard)에 막혔다. */
    public static final String RULE_SSRF_BLOCKED = "SSRF 차단";

    /**
     * 측정 실패를 뜻하는 규칙. 이 규칙의 FAIL 은 "설정이 약하다"가 아니라 "재지 못했다"다.
     *
     * <p>따로 두는 이유: 대상이 이틀 연속 죽으면 둘째 날은 연결 실패 FAIL 이 SAME 으로 찍히고
     * 소멸(MISSING)도 0 이라, 회귀만 보는 게이트가 초록불을 켠다. 이 규칙들은 판정 이력과
     * 무관하게 매 회차 스캔 오류로 센다. BROWSER 쪽 이름은 {@link BrowserCheck} 와
     * 점검기(probe.py)의 "점검 실행"이다.
     */
    public static final Set<String> MEASUREMENT_FAILURE_RULES = Set.of(
            RULE_HTTP_CONNECT, RULE_TLS_CONNECT, RULE_SSRF_BLOCKED,
            "브라우저 점검 결과", "브라우저 점검 시각", "브라우저 점검 대상", "점검 실행");

    public static CheckOutcome pass(String rule) {
        return new CheckOutcome(rule, "PASS", "");
    }

    public static CheckOutcome pass(String rule, String detail) {
        return new CheckOutcome(rule, "PASS", detail);
    }

    public static CheckOutcome fail(String rule, String detail) {
        return new CheckOutcome(rule, "FAIL", detail);
    }
}
