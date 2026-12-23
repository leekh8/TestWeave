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
                // 존재만으로 PASS 하지 않고 값의 강도까지 검증.
                // Referrer-Policy 는 헤더가 여럿이면 쉼표로 이어 붙인 한 목록으로 해석된다.
                // CSP 는 헤더 하나하나가 별개 정책이고 브라우저가 전부 적용한다(쉼표도 정책 구분자).
                boolean joined = headerName.equals("Referrer-Policy")
                        || headerName.equals("Content-Security-Policy");
                String value = joined ? String.join(",", values) : values.get(0);
                String weakness = headerWeakness(headerName, value);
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
        String lower = v.toLowerCase(Locale.ROOT);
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
                return referrerWeakness(lower, v);
            default:
                return null;
        }
    }

    /**
     * Referrer-Policy 약점. 정상이면 null.
     *
     * <p>브라우저는 쉼표 목록에서 <b>알아듣는 마지막 토큰</b>을 쓴다(W3C Referrer Policy 8.1).
     * 유효한 토큰이 하나라도 있으면 통과시키던 예전 방식은 {@code no-referrer, unsafe-url} 을
     * 통과시켰는데 실제 적용 값은 unsafe-url 이다. unsafe-url 은 쿼리까지 담긴 전체 URL 을
     * 평문 http 출처를 포함한 모든 곳으로 보내서, URL 에 든 토큰이 밖으로 샌다.
     */
    static String referrerWeakness(String lower, String raw) {
        String effective = null;
        for (String tok : lower.split(",")) {
            String t = tok.trim();
            if (REFERRER_TOKENS.contains(t)) {
                effective = t;
            }
        }
        if (effective == null) {
            return "유효한 정책 토큰 없음: " + raw;
        }
        if (effective.equals("unsafe-url")) {
            return "unsafe-url 은 쿼리를 포함한 전체 URL 을 모든 출처로 보낸다: " + raw;
        }
        return null;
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
     *
     * <p>브라우저 해석(CSP Level 3)을 따른다.
     * <ul>
     *   <li>같은 디렉티브에 nonce 나 해시가 있으면 {@code 'unsafe-inline'} 은 무시된다. 구형
     *       브라우저용으로 함께 적는 흔한 설정이라 FAIL 로 보면 오탐이다.</li>
     *   <li>스킴만 적은 출처({@code https:}, {@code http:}, {@code data:})와 {@code https://*} 는
     *       {@code *} 처럼 아무 호스트나 허용한다. 공격자도 https 호스트를 가질 수 있다.</li>
     *   <li>스크립트 디렉티브에 {@code 'strict-dynamic'} 이 있으면 호스트, 스킴 출처와
     *       {@code 'unsafe-inline'} 이 무시된다. nonce 나 해시가 없으면 스크립트가 아예 안 뜰 뿐
     *       약해지지는 않는다.</li>
     * </ul>
     */
    static String cspWeakness(String value) {
        // 정책이 여럿이면 브라우저는 모두를 동시에 적용한다. 하나라도 강하면 그 정책이 이미
        // 막으므로 전체도 강하다. 전부 약할 때만 첫 약점을 낸다.
        String first = null;
        for (String policy : value.split(",")) {
            String w = singlePolicyWeakness(policy, value);
            if (w == null) {
                return null;
            }
            if (first == null) {
                first = w;
            }
        }
        return first;
    }

    private static String singlePolicyWeakness(String policy, String value) {
        Map<String, List<String>> directives = new LinkedHashMap<>();
        for (String part : policy.split(";")) {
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
        for (Map.Entry<String, List<String>> d : directives.entrySet()) {
            List<String> sources = d.getValue();
            // strict-dynamic 은 스크립트에만 효력이 있다. default-src 는 style-src 가 없으면
            // 스타일에도 쓰이므로 그때는 default-src 의 unsafe-inline 이 스타일에 그대로 남는다.
            boolean scriptDirective = d.getKey().startsWith("script-src")
                    || (d.getKey().equals("default-src") && directives.containsKey("style-src"));
            boolean neutralized = hasNonceOrHash(sources)
                    || (scriptDirective && sources.contains("'strict-dynamic'"));
            if (sources.contains("'unsafe-inline'") && !neutralized) {
                return "unsafe-inline 포함: " + value;
            }
        }
        List<String> script = directives.containsKey("script-src")
                ? directives.get("script-src") : directives.get("default-src");
        if (script == null) {
            return "스크립트를 제한하는 디렉티브(default-src, script-src)가 없음: " + value;
        }
        // <script src> 는 script-src-elem 이 있으면 그것을 쓴다. script-src 만 보면
        // script-src 'self'; script-src-elem https: 가 통과한다.
        List<List<String>> scriptLists = new ArrayList<>();
        scriptLists.add(script);
        if (directives.containsKey("script-src-elem")) {
            scriptLists.add(directives.get("script-src-elem"));
        }
        for (List<String> list : scriptLists) {
            if (list.contains("'strict-dynamic'")) {
                continue;  // 호스트, 스킴 출처를 브라우저가 무시한다
            }
            for (String src : list) {
                if (isUnrestrictedSource(src)) {
                    return "와일드카드 스크립트 출처(" + src + "): " + value;
                }
            }
        }
        return null;
    }

    /** 문법에 맞는 nonce, 해시 출처(CSP3 2.3.1). 소문자로 들어온다. {@code 'nonce-'} 처럼 값이 없으면 브라우저가 무시한다. */
    private static final java.util.regex.Pattern NONCE_OR_HASH =
            java.util.regex.Pattern.compile("'(nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'");

    private static boolean hasNonceOrHash(List<String> sources) {
        for (String s : sources) {
            if (NONCE_OR_HASH.matcher(s).matches()) {
                return true;
            }
        }
        return false;
    }

    /** 호스트를 제한하지 않는 출처. 토큰은 소문자로 들어온다. */
    static boolean isUnrestrictedSource(String src) {
        if (src.equals("*") || src.equals("http:") || src.equals("https:") || src.equals("data:")) {
            return true;
        }
        int sep = src.indexOf("://");
        if (sep > 0) {
            String rest = src.substring(sep + 3);
            int end = rest.length();
            for (char c : new char[] {':', '/'}) {
                int i = rest.indexOf(c);
                if (i >= 0 && i < end) {
                    end = i;
                }
            }
            return rest.substring(0, end).equals("*");  // https://* , https://*:443
        }
        return false;
    }
}
