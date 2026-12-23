package com.testweave.check;

import com.testweave.domain.SecurityTarget;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Set-Cookie 응답의 보안 플래그(Secure/HttpOnly/SameSite)를 점검한다. */
@Component
public class CookieCheck implements SecurityCheck {

    private final SafeHttpFetcher fetcher;

    public CookieCheck(SafeHttpFetcher fetcher) {
        this.fetcher = fetcher;
    }

    @Override
    public String type() {
        return "COOKIE";
    }

    @Override
    public List<CheckOutcome> run(SecurityTarget target) {
        List<CheckOutcome> outcomes = new ArrayList<>();
        try {
            // fetcher가 최초 대상과 모든 리다이렉트 홉을 SsrfGuard로 검증한다.
            // 쿠키는 모든 홉에서 모은다. 세션 쿠키를 302 응답에 싣는 경우가 흔하다.
            SafeHttpFetcher.Fetched fetched = fetcher.fetch(target.getUrl());
            List<Integer> kept = latestIndexPerIdentity(fetched.setCookies());
            List<String> cookies = kept.stream().map(fetched.setCookies()::get).toList();
            if (cookies.isEmpty()) {
                outcomes.add(CheckOutcome.pass("쿠키 미설정(점검 불필요)"));
                return outcomes;
            }
            Map<String, Long> nameCount = cookies.stream()
                    .collect(Collectors.groupingBy(CookieCheck::nameOf, Collectors.counting()));
            for (int idx : kept) {
                String cookie = fetched.setCookies().get(idx);
                boolean fromHttps = fetched.setCookieUrls().get(idx).regionMatches(true, 0, "https:", 0, 6);
                String name = nameOf(cookie);
                // 이름이 같은 쿠키가 경로나 도메인만 달리해 여럿이면 규칙 키가 겹쳐 회귀 판정이
                // 서로의 값을 비교하게 된다. 그때만 경로와 도메인을 이름에 붙인다.
                // 이름이 하나뿐이면 예전 규칙명 그대로라 기존 baseline 과 이어진다.
                String label = nameCount.get(name) > 1 ? name + identitySuffix(cookie) : name;
                Set<String> attrs = attributesOf(cookie);
                boolean secure = attrs.contains("secure");
                outcomes.add(flag(label, "Secure", secure));
                outcomes.add(flag(label, "HttpOnly", attrs.contains("httponly")));
                outcomes.add(sameSiteOutcome(label, sameSiteValue(cookie), secure));
                CheckOutcome prefix = prefixOutcome(label, cookie, secure, fromHttps);
                if (prefix != null) {
                    outcomes.add(prefix);
                }
            }
        } catch (SsrfBlockedException e) {
            outcomes.add(CheckOutcome.fail(CheckOutcome.RULE_SSRF_BLOCKED, e.getMessage()));
        } catch (Exception ex) {
            outcomes.add(CheckOutcome.fail(CheckOutcome.RULE_HTTP_CONNECT, target.getUrl() + " 요청 실패: " + ex.getMessage()));
        }
        return outcomes;
    }

    /**
     * Set-Cookie = "name=value; Attr1; Attr2=val" 의 속성 이름 집합(소문자)을 반환.
     * name=value(첫 세그먼트)는 제외한다. 부분문자열 매칭(cookie.contains("secure"))은
     * 값에 "secure"가 들어간 세션 쿠키를 Secure 있는 것으로 오판(false PASS)하므로 토큰 파싱.
     */
    static Set<String> attributesOf(String setCookie) {
        String[] parts = setCookie.split(";");
        Set<String> attrs = new HashSet<>();
        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim();
            if (attr.isEmpty()) {
                continue;
            }
            int eq = attr.indexOf('=');
            attrs.add((eq >= 0 ? attr.substring(0, eq) : attr).trim().toLowerCase());
        }
        return attrs;
    }

    private CheckOutcome flag(String cookie, String attr, boolean present) {
        String rule = "쿠키 " + cookie + " " + attr + " 플래그";
        return present ? CheckOutcome.pass(rule) : CheckOutcome.fail(rule, attr + " 누락");
    }

    /**
     * SameSite 속성 값(소문자)을 반환. 없으면 null.
     * 같은 속성이 여러 번 나오면 브라우저는 마지막 것을 쓴다(RFC 6265 5.3 절). 첫 것을 읽으면
     * {@code SameSite=Lax; SameSite=None} 이 Lax 로 통과한다.
     */
    static String sameSiteValue(String setCookie) {
        String[] parts = setCookie.split(";");
        String last = null;
        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim();
            int eq = attr.indexOf('=');
            if (eq > 0 && attr.substring(0, eq).trim().equalsIgnoreCase("samesite")) {
                last = attr.substring(eq + 1).trim().toLowerCase(Locale.ROOT);
            }
        }
        return last;
    }

    static String nameOf(String setCookie) {
        return setCookie.split(";", 2)[0].split("=", 2)[0].trim();
    }

    /** 속성 값(마지막 것). 없으면 빈 문자열. */
    private static String attributeValue(String setCookie, String attrName) {
        String[] parts = setCookie.split(";");
        String last = "";
        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim();
            int eq = attr.indexOf('=');
            if (eq > 0 && attr.substring(0, eq).trim().equalsIgnoreCase(attrName)) {
                last = attr.substring(eq + 1).trim();
            }
        }
        return last;
    }

    /** 브라우저가 같은 쿠키로 보는 기준(이름, 도메인, 경로). */
    private static String identityOf(String setCookie) {
        return nameOf(setCookie) + "|" + attributeValue(setCookie, "domain").toLowerCase(Locale.ROOT)
                + "|" + attributeValue(setCookie, "path");
    }

    private static String identitySuffix(String setCookie) {
        String domain = attributeValue(setCookie, "domain");
        String path = attributeValue(setCookie, "path");
        StringBuilder sb = new StringBuilder("(");
        if (!domain.isEmpty()) {
            sb.append("domain=").append(domain.toLowerCase(Locale.ROOT)).append(", ");
        }
        sb.append("path=").append(path.isEmpty() ? "기본" : path).append(")");
        return sb.toString();
    }

    /**
     * 같은 쿠키(이름, 도메인, 경로)가 여러 홉에서 다시 설정되면 브라우저에 남는 것은 마지막 것이다.
     * 첫 등장 순서는 유지하고 값만 마지막 것으로 둔다.
     */
    static List<String> latestPerIdentity(List<String> setCookies) {
        return latestIndexPerIdentity(setCookies).stream().map(setCookies::get).toList();
    }

    /** {@link #latestPerIdentity} 와 같되 원래 목록의 위치를 돌려준다. 그 쿠키를 보낸 홉을 찾는 데 쓴다. */
    static List<Integer> latestIndexPerIdentity(List<String> setCookies) {
        Map<String, Integer> byIdentity = new LinkedHashMap<>();
        for (int i = 0; i < setCookies.size(); i++) {
            byIdentity.put(identityOf(setCookies.get(i)), i);
        }
        return new ArrayList<>(byIdentity.values());
    }

    /**
     * SameSite 판정. 누락이면 FAIL. SameSite=None은 반드시 Secure와 함께여야 하며,
     * Secure 없는 None은 최신 브라우저가 거부하거나 CSRF에 취약하므로 FAIL.
     */
    static CheckOutcome sameSiteOutcome(String cookie, String sameSite, boolean secure) {
        String rule = "쿠키 " + cookie + " SameSite 플래그";
        if (sameSite == null) {
            return CheckOutcome.fail(rule, "SameSite 누락");
        }
        if (!VALID_SAMESITE.contains(sameSite)) {
            // 모르는 값은 브라우저가 무시한다. 누락과 같다.
            return CheckOutcome.fail(rule, "유효하지 않은 SameSite 값: " + sameSite);
        }
        if (sameSite.equals("none") && !secure) {
            return CheckOutcome.fail(rule, "SameSite=None 인데 Secure 없음");
        }
        return CheckOutcome.pass(rule);
    }

    /**
     * 쿠키 이름 접두사 규칙. 접두사가 없으면 null(규칙을 만들지 않는다).
     *
     * <p>{@code __Secure-} 는 Secure 필수, {@code __Host-} 는 Secure, {@code Path=/}, Domain 없음이
     * 필수다(RFC 6265bis 4.1.3). 어기면 브라우저가 쿠키를 <b>저장하지 않는다.</b> 서버 쪽에서는
     * 오류가 안 나고 로그인만 조용히 풀리거나, 접두사로 기대한 보호(하위 도메인이 덮어쓰지 못함)가
     * 사라진 다른 이름의 쿠키로 대체된 것을 모른다. 접두사 비교는 브라우저처럼 대소문자를 가리지 않는다.
     *
     * <p>두 접두사 모두 https 응답이 보낸 쿠키여야 한다. 평문 http 응답이 보낸 Secure 쿠키는
     * 브라우저가 버린다.
     *
     * <p>접두사가 없는 쿠키에는 규칙을 만들지 않는다. 만들면 기존 대상마다 규칙이 새로 생겨
     * 첫 회차에 NEW 가 쏟아진다.
     */
    static CheckOutcome prefixOutcome(String label, String setCookie, boolean secure, boolean fromHttps) {
        String lower = nameOf(setCookie).toLowerCase(Locale.ROOT);
        boolean host = lower.startsWith("__host-");
        if (!host && !lower.startsWith("__secure-")) {
            return null;
        }
        String rule = "쿠키 " + label + " 접두사 규칙";
        List<String> problems = new ArrayList<>();
        if (!secure) {
            problems.add("Secure 없음");
        }
        if (!fromHttps) {
            problems.add("https 가 아닌 응답이 보냄");
        }
        if (host) {
            String path = attributeValue(setCookie, "path");
            if (!path.equals("/")) {
                problems.add("Path=/ 아님(" + (path.isEmpty() ? "없음" : path) + ")");
            }
            if (!attributeValue(setCookie, "domain").isEmpty()) {
                problems.add("Domain 지정됨");
            }
        }
        if (problems.isEmpty()) {
            return CheckOutcome.pass(rule);
        }
        return CheckOutcome.fail(rule, (host ? "__Host-" : "__Secure-")
                + " 요건 위반, 브라우저가 저장하지 않는다: " + String.join(", ", problems));
    }

    private static final Set<String> VALID_SAMESITE = Set.of("strict", "lax", "none");
}
