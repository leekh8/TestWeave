package com.testweave.check;

import com.testweave.report.TargetReport;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 토큰류 질의 값 가리기. 표는 src/test/resources/policy-vectors/url-redaction.tsv 에 있고
 * tools/browser-probe/test_probe.py 도 같은 파일을 읽는다. 브라우저 결과 파일의 키를 두 쪽이
 * 같은 모양으로 만들어야 해서, 한쪽 패턴만 고치면 둘 중 하나가 깨진다.
 */
class UrlRedactorTest {

    @Test
    void redactsSharedTable() throws Exception {
        List<String[]> rows = PolicyVectors.read("url-redaction.tsv");
        assertTrue(rows.size() >= 10, "표가 비었다");
        for (String[] c : rows) {
            assertEquals(c[1], UrlRedactor.redact(c[0]), c[0]);
        }
    }

    @Test
    void nullAndEmptyPassThrough() {
        assertNull(UrlRedactor.redact(null));
        assertEquals("", UrlRedactor.redact(""));
    }

    @Test
    void outcomeDetailAndReportUrlAreRedactedAtConstruction() {
        CheckOutcome o = CheckOutcome.fail(CheckOutcome.RULE_HTTP_CONNECT,
                "https://example.com/?token=abc 요청 실패: redirect to https://example.org/?sig=zz");
        assertFalse(o.detail().contains("abc"), o.detail());
        assertFalse(o.detail().contains("zz"), o.detail());

        TargetReport r = new TargetReport("t", "https://example.com/?api_key=abc", List.of(),
                "java.io.IOException: https://example.com/?api_key=abc");
        assertEquals("https://example.com/?api_key=REDACTED", r.url());

        // 형식이 틀린 URL 은 hostOf 가 URL 을 그대로 이름으로 쓴다. 이름도 가려야 한다
        TargetReport named = new TargetReport("https://u:pw@example.com/?token=t", "x", List.of(), null);
        assertEquals("https://REDACTED@example.com/?token=REDACTED", named.name());

        com.testweave.scan.Acceptance a = new com.testweave.scan.Acceptance(java.time.LocalDate.of(2099, 1, 1),
                "벤더 문의 https://example.com/case?sig=abc", com.testweave.scan.Acceptance.State.ACTIVE, 10);
        assertFalse(a.reason().contains("abc"), a.reason());
        assertFalse(r.error().contains("abc"), r.error());
    }
}
