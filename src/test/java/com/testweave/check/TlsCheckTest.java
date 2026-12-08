package com.testweave.check;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** TLS 프로토콜 버전 판정 — TLS 1.0/1.1이 PASS로 통과하는 회귀 방지. 네트워크 불필요. */
class TlsCheckTest {

    @Test
    void modernVersions_areSecure() {
        assertTrue(TlsCheck.isSecureProtocol("TLSv1.2"));
        assertTrue(TlsCheck.isSecureProtocol("TLSv1.3"));
    }

    @Test
    void legacyVersions_areInsecure() {
        assertFalse(TlsCheck.isSecureProtocol("TLSv1"));
        assertFalse(TlsCheck.isSecureProtocol("TLSv1.1"));
        assertFalse(TlsCheck.isSecureProtocol("SSLv3"));
        assertFalse(TlsCheck.isSecureProtocol(null));
    }

    @Test
    void expiry_comparesInstantsNotCalendarDates() {
        // 23:55 에 스캔, 14일 뒤 00:05 만료 = 실제 13일 10분 남음. 날짜로 자르면 14일로 통과했다
        Instant now = Instant.parse("2026-12-08T23:55:00Z");
        assertEquals("FAIL", TlsCheck.expiryOutcome(now, Instant.parse("2026-12-22T00:05:00Z")).status());
        assertEquals("PASS", TlsCheck.expiryOutcome(now, Instant.parse("2026-12-22T23:55:00Z")).status());
        assertEquals("인증서 만료", TlsCheck.expiryOutcome(now, now).rule());
    }

    @Test
    void ipLiteral_getsNoSni_andBracketsAreStripped() {
        // IPv6 리터럴을 SNIHostName 에 넣으면 핸드셰이크 전에 예외가 났다
        assertEquals("::1", TlsCheck.hostForConnect("[::1]"));
        assertEquals("example.com", TlsCheck.hostForConnect("example.com"));
        assertTrue(TlsCheck.isIpLiteral("::1"));
        assertTrue(TlsCheck.isIpLiteral("93.184.216.34"));
        assertFalse(TlsCheck.isIpLiteral("example.com"));
        assertThrows(IllegalArgumentException.class, () -> new javax.net.ssl.SNIHostName("[::1]"));
    }
}
