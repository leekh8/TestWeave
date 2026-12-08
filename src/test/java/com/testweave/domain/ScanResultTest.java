package com.testweave.domain;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** detail 은 원격 응답 값을 담는다. 컬럼 길이를 넘으면 INSERT 가 실패해 스캔 전체가 롤백됐다. */
class ScanResultTest {

    @Test
    void longDetailIsClippedToColumnLength() {
        String csp = "default-src 'self' 'unsafe-inline' " + "https://cdn.example ".repeat(60);
        ScanResult r = new ScanResult(null, "HEADER", "CSP 적용", "FAIL", csp);
        assertEquals(ScanResult.DETAIL_MAX, r.getDetail().length());
        assertTrue(r.getDetail().endsWith("..."));
        r.setDetail(csp);
        assertEquals(ScanResult.DETAIL_MAX, r.getDetail().length());
        assertEquals("짧다", new ScanResult(null, "H", "r", "FAIL", "짧다").getDetail());
    }
}
