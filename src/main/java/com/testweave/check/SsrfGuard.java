package com.testweave.check;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;

/**
 * SSRF 방어 — 스캔 대상 URL이 내부/사설/링크로컬 주소로 해석되면 차단한다.
 *
 * 스캐너는 사용자가 준 임의 URL을 fetch하므로, 가드가 없으면 {@code http://127.0.0.1},
 * 사설망({@code 10/8·172.16/12·192.168/16}), 클라우드 메타데이터({@code 169.254.169.254})를
 * 찔러보게 만들 수 있다. HTTP 검사 모듈은 {@link SafeHttpFetcher}를 통해 fetch하며,
 * 이 fetcher가 최초 대상과 모든 리다이렉트 홉을 {@link #blockReason(String)}로 검증한다.
 *
 * <p>잔여 위험: DNS 리바인딩(검증 시점과 연결 시점의 IP 불일치)은 남는다 — {@link SafeHttpFetcher} 참고.
 */
public final class SsrfGuard {

    private SsrfGuard() {
    }

    /**
     * 사설 대역을 허용한 상태로 차단 사유를 반환. 허용되면 null.
     *
     * <p>사내 자산을 점검하려면 사설 대역을 열어야 하는데, 여는 순간 이 스캐너는
     * 내부망에 요청을 대신 쏴 주는 프록시가 된다. 그래서 두 가지는 열어도 남긴다.
     * <ul>
     *   <li>링크로컬(169.254/16)은 <b>항상</b> 막는다. 클라우드 메타데이터 엔드포인트가
     *       여기 있고, 그건 내부 자산 점검과 아무 상관이 없으면서 자격증명을 흘린다.</li>
     *   <li>와일드카드와 멀티캐스트도 항상 막는다. 점검 대상이 될 수 없는 주소다.</li>
     * </ul>
     * 완화는 공개 CI에서 켜면 안 된다. 자기 자산을 아는 사람이 손으로 켜는 스위치다.
     */
    public static String blockReason(String url, boolean allowPrivate) {
        return blockReasonInternal(url, allowPrivate);
    }

    /** 차단 사유를 반환. 허용되면 null. 기본은 사설 대역 전면 차단이다. */
    public static String blockReason(String url) {
        return blockReasonInternal(url, false);
    }

    private static String blockReasonInternal(String url, boolean allowPrivate) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            return "잘못된 URL: " + url;
        }
        if (uri.getRawUserInfo() != null) {
            // 자격증명이 든 URL은 DB, 리포트, 로그에 그대로 남는다. URL 자체를 사유에 넣지 않는다.
            return "URL에 자격증명(userinfo)이 들어 있다. 대상 URL에는 넣지 않는다";
        }
        String scheme = uri.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            return "허용되지 않는 스킴: " + scheme;
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return "호스트 없음: " + url;
        }
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            return "DNS 해석 실패: " + host;
        }
        // 한 호스트가 여러 주소로 해석될 수 있으므로 모두 검사(하나라도 내부면 차단)
        for (InetAddress addr : addresses) {
            if (isBlockedAddress(addr, allowPrivate)) {
                return "내부/사설 대상 차단: " + host + " → " + addr.getHostAddress();
            }
        }
        return null;
    }

    /** 루프백, 사설, 링크로컬, 와일드카드, 멀티캐스트 주소를 내부로 간주해 차단. */
    static boolean isBlockedAddress(InetAddress addr) {
        return isBlockedAddress(addr, false);
    }

    static boolean isBlockedAddress(InetAddress addr, boolean allowPrivate) {
        // IPv6 안에 IPv4를 실어 나르는 형식은 안의 IPv4로 다시 판정한다.
        // 64:ff9b::a9fe:a9fe 는 NAT64 망에서 169.254.169.254 로 나간다. 겉의 IPv6만 보면
        // 공개 주소로 보여서 메타데이터 차단을 그대로 우회한다.
        InetAddress embedded = embeddedIpv4(addr);
        if (embedded != null) {
            return isBlockedAddress(embedded, allowPrivate);
        }
        // 완화해도 뚫리지 않는 것들. 링크로컬에 클라우드 메타데이터(169.254.169.254)가 있다.
        if (addr.isAnyLocalAddress()          // 0.0.0.0, ::
                || addr.isLinkLocalAddress()  // 169.254.0.0/16, fe80::
                || addr.isMulticastAddress()
                || isIpv6Metadata(addr)) {    // fd00:ec2::254 (AWS IMDS IPv6)
            return true;
        }
        if (allowPrivate) {
            return false;
        }
        return addr.isLoopbackAddress()       // 127.0.0.0/8, ::1
                || addr.isSiteLocalAddress()  // 10/8, 172.16/12, 192.168/16, fec0::
                || isUniqueLocal(addr)        // fc00::/7. isSiteLocalAddress 는 옛 fec0::/10 만 본다
                || isSharedAddressSpace(addr); // 100.64/10 (CGNAT). 공개 인터넷 주소가 아니다
    }

    /** IPv6 고유 로컬 주소(fc00::/7). IPv6 의 사설 대역이다. */
    static boolean isUniqueLocal(InetAddress addr) {
        if (!(addr instanceof Inet6Address)) {
            return false;
        }
        return (addr.getAddress()[0] & 0xfe) == 0xfc;
    }

    /** RFC 6598 공유 주소 공간 100.64.0.0/10. */
    private static boolean isSharedAddressSpace(InetAddress addr) {
        if (!(addr instanceof Inet4Address)) {
            return false;
        }
        byte[] b = addr.getAddress();
        return (b[0] & 0xff) == 100 && (b[1] & 0xc0) == 64;
    }

    /** AWS 인스턴스 메타데이터의 IPv6 주소. 고유 로컬 대역이라 사설 허용 시 열리므로 따로 막는다. */
    private static boolean isIpv6Metadata(InetAddress addr) {
        if (!(addr instanceof Inet6Address)) {
            return false;
        }
        byte[] b = addr.getAddress();
        byte[] imds = {(byte) 0xfd, 0x00, 0x0e, (byte) 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54};
        return java.util.Arrays.equals(b, imds);
    }

    /**
     * IPv6 주소에 실린 IPv4 를 꺼낸다. 없으면 null.
     * <ul>
     *   <li>NAT64 잘 알려진 접두사 64:ff9b::/96</li>
     *   <li>6to4 2002::/16 (2..5 바이트)</li>
     *   <li>IPv4 호환 ::a.b.c.d (::, ::1 은 제외)</li>
     * </ul>
     * IPv4 매핑(::ffff:a.b.c.d)은 Java 가 파싱 단계에서 이미 Inet4Address 로 바꾼다.
     */
    static InetAddress embeddedIpv4(InetAddress addr) {
        if (!(addr instanceof Inet6Address)) {
            return null;
        }
        byte[] b = addr.getAddress();
        try {
            if ((b[0] & 0xff) == 0x00 && (b[1] & 0xff) == 0x64 && (b[2] & 0xff) == 0xff && (b[3] & 0xff) == 0x9b
                    && allZero(b, 4, 12)) {
                return InetAddress.getByAddress(java.util.Arrays.copyOfRange(b, 12, 16));
            }
            if ((b[0] & 0xff) == 0x20 && (b[1] & 0xff) == 0x02) {
                return InetAddress.getByAddress(java.util.Arrays.copyOfRange(b, 2, 6));
            }
            if (allZero(b, 0, 12) && !allZero(b, 12, 15)) {
                return InetAddress.getByAddress(java.util.Arrays.copyOfRange(b, 12, 16));
            }
        } catch (UnknownHostException e) {
            return null;  // 4바이트 배열이면 일어나지 않는다
        }
        return null;
    }

    private static boolean allZero(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) {
            if (b[i] != 0) {
                return false;
            }
        }
        return true;
    }
}
