package com.testweave.check;

import com.testweave.domain.SecurityTarget;
import org.springframework.stereotype.Component;

import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.Set;

/** 보안 응답 헤더 존재 여부를 점검한다. */
@Component
public class HeaderCheck implements SecurityCheck {

    // 필수 보안 헤더 → 사람이 읽는 규칙명
    private static final Map<String, String> REQUIRED = new LinkedHashMap<>();
    static {
        REQUIRED.put("Strict-Transport-Security", "HSTS 적용");
        REQUIRED.put("Content-Security-Policy", "CSP 적용");
        REQUIRED.put("X-Frame-Options", "클릭재킹 방어(X-Frame-Options)");
        REQUIRED.put("X-Content-Type-Options", "MIME 스니핑 방어(X-Content-Type-Options)");
        REQUIRED.put("Referrer-Policy", "Referrer-Policy 적용");
    }

    private final SafeHttpFetcher fetcher;

    public HeaderCheck(SafeHttpFetcher fetcher) {
        this.fetcher = fetcher;
    }

    @Override
    public String type() {
        return "HEADER";
    }

    @Override
    public List<CheckOutcome> run(SecurityTarget target) {
        List<CheckOutcome> outcomes = new ArrayList<>();
        try {
            // fetcher가 최초 대상과 모든 리다이렉트 홉을 SsrfGuard로 검증한다
            SafeHttpFetcher.Fetched fetched = fetcher.fetch(target.getUrl());
            HttpHeaders headers = fetched.headers();
            boolean https = fetched.finalUrl().regionMatches(true, 0, "https:", 0, 6);
            for (Map.Entry<String, String> e : REQUIRED.entrySet()) {
                String headerName = e.getKey();
                String rule = e.getValue();
                List<String> values = headers.allValues(headerName);
                if (values.isEmpty()) {
                    outcomes.add(CheckOutcome.fail(rule, headerName + " 헤더 없음"));
                    continue;
                }
                if (headerName.equals("Strict-Transport-Security") && !https) {
                    // 브라우저는 평문 응답의 HSTS 를 무시한다. 헤더가 있어도 효력이 없다.
                    outcomes.add(CheckOutcome.fail(rule, "https 가 아닌 응답의 HSTS 는 효력이 없다: "
                            + fetched.finalUrl()));
                    continue;
                }
                if (headerName.equals("X-Frame-Options") && values.stream()
                        .map(v -> v.trim().toLowerCase(Locale.ROOT)).distinct().count() > 1) {
                    // 값이 다른 헤더가 둘이면 브라우저마다 해석이 갈린다.
                    outcomes.add(CheckOutcome.fail(rule, "값이 다른 헤더가 여럿: " + values));
                    continue;
                }
                // 존재만으로 PASS 하지 않고 값의 강도까지 검증
                String weakness = headerWeakness(headerName, values.get(0));
                outcomes.add(weakness == null
                        ? CheckOutcome.pass(rule)
                        : CheckOutcome.fail(rule, weakness));
            }
        } catch (SsrfBlockedException e) {
            outcomes.add(CheckOutcome.fail(CheckOutcome.RULE_SSRF_BLOCKED, e.getMessage()));
        } catch (Exception ex) {
            outcomes.add(CheckOutcome.fail(CheckOutcome.RULE_HTTP_CONNECT,
                    target.getUrl() + " 요청 실패: " + ex.getMessage()));
        }
        return outcomes;
    }

    private static final long MIN_HSTS_MAX_AGE = 31536000L; // 1년(초) — 권장 최소

    // 유효한 Referrer-Policy 토큰(소문자)
    private static final Set<String> REFERRER_TOKENS = Set.of(
            "no-referrer", "no-referrer-when-downgrade", "origin",
            "origin-when-cross-origin", "same-origin", "strict-origin",
            "strict-origin-when-cross-origin", "unsafe-url");

    /**
     * 헤더가 '존재하지만 약한' 경우의 사유를 반환(정상이면 null).
     * 단순 존재만으로 PASS 하면 CSP 'unsafe-inline', X-Frame-Options 'ALLOWALL',
     * HSTS 'max-age=1' 같은 무력한 설정이 통과한다.
     */
    static String headerWeakness(String headerName, String rawValue) {
        String v = rawValue == null ? "" : rawValue.trim();
        String lower = v.toLowerCase();
        switch (headerName) {
            case "Strict-Transport-Security":
                return hstsEnabled(v) ? null : "max-age 부족(1년 미만 또는 비활성): " + v;
            case "X-Frame-Options":
                return (lower.equals("deny") || lower.equals("sameorigin"))
                        ? null : "약한 값(DENY/SAMEORIGIN 필요): " + v;
            case "X-Content-Type-Options":
                return lower.equals("nosniff") ? null : "nosniff 아님: " + v;
            case "Content-Security-Policy":
                return cspWeakness(v);
            case "Referrer-Policy":
                for (String tok : lower.split(",")) {
                    if (REFERRER_TOKENS.contains(tok.trim())) return null;
                }
                return "유효한 정책 토큰 없음: " + v;
            default:
                return null;
        }
    }

    /**
     * HSTS가 실효하려면 max-age 디렉티브가 정확히 하나 있고 권장 최소(1년) 이상이어야 한다.
     *
     * <p>디렉티브를 {@code ;} 로 나눠 이름이 정확히 max-age 인 것만 본다. 부분 문자열로 찾으면
     * {@code x-max-age=31536000} 이 통과하고, 숫자 앞부분만 읽으면 {@code max-age=31536000junk}
     * 가 통과한다. 값은 RFC 6797 대로 따옴표로 감쌀 수 있다.
     */
    static boolean hstsEnabled(String value) {
        String found = null;
        for (String directive : value.split(";")) {
            int eq = directive.indexOf('=');
            String name = (eq >= 0 ? directive.substring(0, eq) : directive).trim();
            if (!name.equalsIgnoreCase("max-age")) {
                continue;
            }
            if (found != null || eq < 0) {
                return false;  // 중복 디렉티브나 값 없는 max-age 는 무효(RFC 6797 6.1)
            }
            found = directive.substring(eq + 1).trim();
        }
        if (found == null) {
            return false;
        }
        if (found.length() >= 2 && found.startsWith("\"") && found.endsWith("\"")) {
            found = found.substring(1, found.length() - 1);
        }
        if (found.isEmpty() || !found.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return false;
        }
        String digits = found.replaceFirst("^0+(?=.)", "");  // 앞자리 0 은 크기가 아니다
        if (digits.length() > 18) {
            return true;  // 매우 큰 값 → parseLong 오버플로 회피 겸 확실히 충분
        }
        return Long.parseLong(digits) >= MIN_HSTS_MAX_AGE;
    }

    /**
     * CSP 값의 약점. 정상이면 null.
     *
     * <p>디렉티브와 소스 토큰을 나눠서 본다. 부분 문자열로 보면 {@code https://unsafe-inline.example}
     * 같은 호스트가 걸리고, 탭으로 띄운 {@code default-src\t*} 는 빠진다.
     * 스크립트를 제한하는 디렉티브(default-src 또는 script-src)가 없으면 XSS 완화가 없으므로
     * 미충족으로 본다. frame-ancestors 만 있는 CSP 는 클릭재킹만 막는다.
     */
    static String cspWeakness(String value) {
        Map<String, List<String>> directives = new LinkedHashMap<>();
        for (String part : value.split(";")) {
            String[] tokens = part.trim().split("\\s+");
            if (tokens.length == 0 || tokens[0].isEmpty()) {
                continue;
            }
            String name = tokens[0].toLowerCase(Locale.ROOT);
            List<String> sources = new ArrayList<>();
            for (int i = 1; i < tokens.length; i++) {
                sources.add(tokens[i].toLowerCase(Locale.ROOT));
            }
            directives.putIfAbsent(name, sources);  // 같은 디렉티브가 또 나오면 브라우저는 첫 것만 쓴다
        }
        for (List<String> sources : directives.values()) {
            if (sources.contains("'unsafe-inline'")) {
                return "unsafe-inline 포함: " + value;
            }
        }
        List<String> script = directives.containsKey("script-src")
                ? directives.get("script-src") : directives.get("default-src");
        if (script == null) {
            return "스크립트를 제한하는 디렉티브(default-src, script-src)가 없음: " + value;
        }
        if (script.contains("*")) {
            return "와일드카드 스크립트 출처: " + value;
        }
        return null;
    }
}
