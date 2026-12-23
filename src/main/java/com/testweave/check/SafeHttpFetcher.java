package com.testweave.check;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * SSRF-안전 HTTP fetch.
 *
 * <p>{@link HttpClient}의 자동 리다이렉트({@code Redirect.NORMAL})는 공개 대상이 302로
 * 내부 주소(예: 클라우드 메타데이터 {@code 169.254.169.254})로 튀어도 그대로 따라간다.
 * {@link SsrfGuard}는 '최초 대상'만 검증하므로 리다이렉트 기반 SSRF를 막지 못했다.
 * 이 fetcher는 리다이렉트를 끄고 수동으로 추적하되, <b>매 홉의 목적지를 fetch 전에
 * {@link SsrfGuard}로 다시 검증</b>한다.
 *
 * <p>잔여 위험: DNS 리바인딩(가드 검증 시점과 실제 연결 시점의 IP가 달라질 수 있음)은
 * {@code HttpClient}가 연결 IP 고정을 노출하지 않아 남는다 — 후속 과제.
 */
@Component
public class SafeHttpFetcher {

    static final int MAX_REDIRECTS = 5;

    /** 점검 모듈이 붙일 수 있는 요청 헤더. 자격증명 성격의 헤더는 넣지 않는다. */
    static final java.util.Set<String> ALLOWED_REQUEST_HEADERS = java.util.Set.of("Origin");
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);

    /** 한 홉의 응답(상태·헤더·Location). HttpClient를 테스트에서 대체할 수 있게 하는 seam. */
    record Response(int status, HttpHeaders headers, Optional<String> location) {
    }

    interface Transport {
        Response send(String url) throws IOException, InterruptedException;

        /** 요청 헤더를 붙여 보낸다. 헤더가 필요 없는 테스트 transport 는 구현하지 않아도 된다. */
        default Response send(String url, Map<String, String> requestHeaders)
                throws IOException, InterruptedException {
            return send(url);
        }
    }

    private final Transport transport;
    private final ScanPolicy policy;

    // 생성자가 셋(운영용, 테스트 seam 둘)이라 어느 것으로 주입할지 명시해야 한다.
    // 안 붙이면 스프링이 기본 생성자를 찾다가 기동에 실패한다.
    @Autowired
    public SafeHttpFetcher(ScanPolicy policy) {
        this.transport = realTransport();
        this.policy = policy;
    }

    /** 테스트용. 네트워크 없이 리다이렉트 추적과 차단 로직을 검증하기 위한 주입 생성자. */
    SafeHttpFetcher(Transport transport) {
        this(transport, new ScanPolicy());
    }

    SafeHttpFetcher(Transport transport, ScanPolicy policy) {
        this.transport = transport;
        this.policy = policy;
    }

    /**
     * fetch 결과.
     *
     * @param finalUrl   리다이렉트를 다 따라간 뒤의 URL. HSTS 는 https 응답에서만 효력이 있어
     *                   어느 스킴에서 받은 헤더인지 알아야 한다.
     * @param headers    최종 응답의 헤더
     * @param setCookies 모든 홉의 Set-Cookie. 로그인이나 세션 발급은 302 응답에 쿠키를 싣는
     *                   경우가 흔해서, 최종 응답만 보면 그 쿠키가 통째로 안 보인다.
     * @param setCookieUrls setCookies 와 같은 순서로, 그 쿠키를 보낸 홉의 URL. 브라우저는 평문 http
     *                   응답이 보낸 Secure 쿠키를 저장하지 않아서 어느 스킴에서 왔는지 알아야 한다.
     */
    public record Fetched(String finalUrl, HttpHeaders headers, List<String> setCookies,
                          List<String> setCookieUrls) {
    }

    /** 리다이렉트를 SsrfGuard로 검증하며 따라간 최종 응답의 헤더. */
    public HttpHeaders fetchHeaders(String url)
            throws IOException, InterruptedException, SsrfBlockedException {
        return fetch(url).headers();
    }

    /** 리다이렉트를 SsrfGuard로 검증하며 따라간다. 홉마다 Set-Cookie 를 모은다. */
    public Fetched fetch(String url)
            throws IOException, InterruptedException, SsrfBlockedException {
        return fetch(url, Map.of());
    }

    /**
     * 요청 헤더를 붙여 fetch 한다. 헤더는 모든 홉에 같이 보낸다.
     *
     * <p>허용하는 헤더는 {@link #ALLOWED_REQUEST_HEADERS} 뿐이다. 모든 홉에 같은 헤더를 보내므로
     * {@code Authorization}, {@code Cookie} 같은 값을 넘기면 다른 출처로 리다이렉트될 때 그대로 샌다.
     * 값에 줄바꿈이 있으면 거부한다(헤더 주입). 호출부가 상수만 넘기더라도 경계에서 막는다.
     */
    public Fetched fetch(String url, Map<String, String> requestHeaders)
            throws IOException, InterruptedException, SsrfBlockedException {
        for (Map.Entry<String, String> h : requestHeaders.entrySet()) {
            if (!ALLOWED_REQUEST_HEADERS.contains(h.getKey())) {
                throw new IllegalArgumentException("허용하지 않는 요청 헤더: " + h.getKey());
            }
            if (hasLineBreak(h.getValue())) {
                throw new IllegalArgumentException("요청 헤더에 줄바꿈: " + h.getKey());
            }
        }
        String current = url;
        List<String> cookies = new ArrayList<>();
        List<String> cookieUrls = new ArrayList<>();
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            String block = SsrfGuard.blockReason(current, policy.allowPrivate());
            if (block != null) {
                throw new SsrfBlockedException(block);
            }
            Response res = requestHeaders.isEmpty()
                    ? transport.send(current) : transport.send(current, requestHeaders);
            for (String c : res.headers().allValues("Set-Cookie")) {
                cookies.add(c);
                cookieUrls.add(current);
            }
            if (res.status() >= 300 && res.status() < 400 && res.location().isPresent()) {
                // Location은 상대 경로일 수 있으므로 현재 URI 기준으로 절대화 →
                // 다음 루프에서 SsrfGuard로 재검증한다.
                current = URI.create(current).resolve(res.location().get()).toString();
                continue;
            }
            return new Fetched(current, res.headers(), List.copyOf(cookies), List.copyOf(cookieUrls));
        }
        throw new SsrfBlockedException("리다이렉트 횟수 초과(" + MAX_REDIRECTS + ")");
    }

    private static boolean hasLineBreak(String s) {
        return s == null || s.indexOf('\r') >= 0 || s.indexOf('\n') >= 0;
    }

    private static Transport realTransport() {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER) // 수동 추적 — 각 홉을 가드로 검증
                .build();
        return new Transport() {
            @Override
            public Response send(String url) throws IOException, InterruptedException {
                return send(url, Map.of());
            }

            @Override
            public Response send(String url, Map<String, String> requestHeaders)
                    throws IOException, InterruptedException {
                HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                        .timeout(REQUEST_TIMEOUT)
                        .GET();
                requestHeaders.forEach(b::header);
                HttpResponse<Void> res = client.send(b.build(), HttpResponse.BodyHandlers.discarding());
                return new Response(res.statusCode(), res.headers(),
                        res.headers().firstValue("Location"));
            }
        };
    }
}
