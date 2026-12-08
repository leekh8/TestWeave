package com.testweave.check;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SSRF 가드 — 내부/사설/메타데이터 대상 차단 검증. 리터럴 IP만 사용해 DNS/네트워크 불필요. */
class SsrfGuardTest {

    @Test
    void blocksLoopbackAndPrivateAndMetadata() {
        assertNotNull(SsrfGuard.blockReason("http://127.0.0.1/"), "루프백 차단");
        assertNotNull(SsrfGuard.blockReason("http://169.254.169.254/latest/meta-data/"), "메타데이터 차단");
        assertNotNull(SsrfGuard.blockReason("http://10.0.0.5"), "10/8 차단");
        assertNotNull(SsrfGuard.blockReason("http://192.168.1.1"), "192.168/16 차단");
        assertNotNull(SsrfGuard.blockReason("http://172.16.0.1"), "172.16/12 차단");
    }

    @Test
    void blocksBadScheme() {
        assertNotNull(SsrfGuard.blockReason("ftp://example.com"));
        assertNotNull(SsrfGuard.blockReason("file:///etc/passwd"));
    }

    @Test
    void allowsPublicAddresses() {
        // 공개 IP는 리터럴이라 DNS 없이 통과해야 한다
        assertNull(SsrfGuard.blockReason("http://8.8.8.8"));
        assertNull(SsrfGuard.blockReason("https://1.1.1.1"));
    }

    @Test
    void isBlockedAddress_classifiesRanges() throws UnknownHostException {
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("127.0.0.1")));
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("169.254.169.254")));
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("10.1.2.3")));
        assertFalse(SsrfGuard.isBlockedAddress(InetAddress.getByName("8.8.8.8")));
    }

    @Test
    void blocksIpv6UniqueLocalByDefault_allowsWhenPrivateAllowed() throws UnknownHostException {
        // Java isSiteLocalAddress 는 옛 fec0::/10 만 본다. fc00::/7 은 직접 막아야 한다
        InetAddress ula = InetAddress.getByName("fd12:3456:789a::1");
        assertTrue(SsrfGuard.isBlockedAddress(ula, false));
        assertFalse(SsrfGuard.isBlockedAddress(ula, true));
        assertNotNull(SsrfGuard.blockReason("http://[fd12:3456:789a::1]/"));
    }

    @Test
    void blocksAwsIpv6MetadataEvenWhenPrivateAllowed() throws UnknownHostException {
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("fd00:ec2::254"), true));
        assertNotNull(SsrfGuard.blockReason("http://[fd00:ec2::254]/latest/meta-data/", true));
    }

    @Test
    void blocksIpv4EmbeddedInIpv6() throws UnknownHostException {
        // NAT64 로 메타데이터: 사설 허용과 무관하게 막혀야 한다
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("64:ff9b::a9fe:a9fe"), true));
        // NAT64, 6to4, IPv4 호환 형식의 루프백, 사설
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("64:ff9b::7f00:1")));
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("2002:a00:1::")));
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("::7f00:1")));
        // IPv4 매핑은 Java 가 Inet4Address 로 바꾼다. 그래도 막히는지 고정
        assertNotNull(SsrfGuard.blockReason("http://[::ffff:127.0.0.1]/"));
        // 안에 실린 IPv4 가 공개면 통과
        assertFalse(SsrfGuard.isBlockedAddress(InetAddress.getByName("64:ff9b::808:808")));
    }

    @Test
    void blocksSharedAddressSpace() throws UnknownHostException {
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("100.64.0.1")));
        assertTrue(SsrfGuard.isBlockedAddress(InetAddress.getByName("100.127.255.254")));
        assertFalse(SsrfGuard.isBlockedAddress(InetAddress.getByName("100.128.0.1")));
    }

    @Test
    void rejectsUserInfoWithoutEchoingIt() {
        String reason = SsrfGuard.blockReason("https://admin:s3cret@8.8.8.8/");
        assertNotNull(reason);
        assertFalse(reason.contains("s3cret"), reason);
    }
}
