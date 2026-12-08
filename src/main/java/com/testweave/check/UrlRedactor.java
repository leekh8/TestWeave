package com.testweave.check;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * URL 질의 문자열과 조각(fragment)에 든 토큰류 값을 가린다.
 *
 * <p>대상 URL, 오류 메시지, 리다이렉트 주소는 콘솔, HTML 리포트, summary, SARIF, baseline DB 에
 * 그대로 남는다. 리포트와 SARIF 는 공개 저장소의 아티팩트와 Security 탭으로 나간다.
 * {@code ?token=...} 이 붙은 주소를 한 번 넣으면 그 값이 전부에 복사된다.
 *
 * <p>URL 하나만이 아니라 임의 문자열 안에 박힌 URL 도 가린다. 예외 메시지에 URL 이 섞여
 * 나오기 때문이다. 파싱하지 않고 패턴으로 찾는 이유도 같다. 문자열 전체가 URL 이 아니면
 * {@link java.net.URI} 로는 못 읽는다.
 *
 * <p>가리는 이름(ASCII 대소문자 무시): token, key, secret, password, sig, signature, access_token,
 * api_key. 이름은 퍼센트 인코딩을 풀어서 비교한다({@code %74oken} 도 token 이다). 이름이 정확히
 * 같을 때만 가린다. {@code monkey=} 나 {@code keyword=} 는 남긴다.
 *
 * <p>두 층을 따로 본다.
 * <ul>
 *   <li>글자 그대로의 층: 구분자 {@code ? & # ;}, {@code =}. 값은 다음 글자 그대로의 {@code & #} 까지다.
 *       값 안의 {@code %26} 은 값의 일부라 같이 지운다. {@code ;} 를 구분자에 넣은 이유는 HTML
 *       이스케이프된 {@code &amp;token=} 에서 이름 바로 앞 글자가 {@code ;} 이기 때문이다.</li>
 *   <li>인코딩된 층: 다른 URL 의 파라미터 값 안에 실린 URL({@code ?next=...%3Ftoken%3D...}).
 *       구분자 {@code %3F %26 %23}, {@code %3D}. 값은 다음 {@code %26 %23} 까지다. 가리지 않는
 *       파라미터의 값은 이 층으로 다시 훑는다.</li>
 * </ul>
 * 또 {@code scheme://user:pw@host} 의 userinfo 를 가린다.
 *
 * <p>대소문자 비교와 공백 판정을 ASCII 로 고정한다. 파이썬 정규식은 유니코드 기준이라 그대로 두면
 * {@code ſig} 나 줄바꿈 없는 공백에서 두 쪽 결과가 갈린다.
 *
 * <p>같은 규칙이 {@code tools/browser-probe/probe.py} 의 {@code redact_text} 에 있다.
 * 브라우저 결과 파일의 키를 두 쪽이 같은 모양으로 만들어야 하므로 둘을 같이 고친다. 공통 표는
 * {@code src/test/resources/policy-vectors/url-redaction.tsv}.
 */
public final class UrlRedactor {

    public static final String MASK = "REDACTED";

    private static final java.util.Set<String> NAMES = java.util.Set.of(
            "token", "key", "secret", "password", "sig", "signature", "access_token", "api_key");

    // 이름 안에 인코딩된 구분자(%3D %3F %26 %23)는 없다. 넣으면 "token%3Dabc%26x" 가 통째로 이름이 된다
    private static final String NAME = "(?:[A-Za-z0-9_.\\-]|%(?!3[DdFf]|2[36])[0-9A-Fa-f]{2})+";
    private static final String STOP = "&#\\t\\n\\x0B\\f\\r \"'<>";

    private static final Pattern PARAM = Pattern.compile(
            "(?<pa>[?&#;])(?<na>" + NAME + ")=(?<va>[^" + STOP + "]*)"
                    + "|(?<pb>%3[Ff]|%26|%23)(?<nb>" + NAME + ")(?<eb>%3[Dd])(?<vb>(?:(?!%26|%23)[^" + STOP + "])*)");

    private static final Pattern USERINFO = Pattern.compile("(?<s>[A-Za-z][A-Za-z0-9+.\\-]*://)[^/?#@" + STOP + "]+@");

    private UrlRedactor() {
    }

    /** 문자열 안의 토큰류 질의 값과 userinfo 를 {@link #MASK} 로 바꾼다. null 은 null. */
    public static String redact(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        return params(USERINFO.matcher(text).replaceAll("${s}" + MASK + "@"));
    }

    private static String params(String text) {
        Matcher m = PARAM.matcher(text);
        StringBuilder sb = new StringBuilder(text.length());
        while (m.find()) {
            boolean literal = m.group("pa") != null;
            String prefix = literal ? m.group("pa") : m.group("pb");
            String name = literal ? m.group("na") : m.group("nb");
            String eq = literal ? "=" : m.group("eb");
            String value = literal ? m.group("va") : m.group("vb");
            String out;
            if (NAMES.contains(decodeName(name))) {
                out = value.isEmpty() ? "" : MASK;
            } else {
                out = literal ? params(value) : value;  // 값 안에 실린 URL 을 다시 훑는다
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(prefix + name + eq + out));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** 퍼센트 인코딩을 세 번까지 풀고 ASCII 소문자로. 이중 인코딩({@code %2574oken})도 잡는다. */
    static String decodeName(String name) {
        String n = name;
        for (int i = 0; i < 3 && n.indexOf('%') >= 0; i++) {
            n = percentDecode(n);
        }
        StringBuilder sb = new StringBuilder(n.length());
        for (char c : n.toCharArray()) {
            sb.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
        }
        return sb.toString();
    }

    private static String percentDecode(String s) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()
                    && Character.digit(s.charAt(i + 1), 16) >= 0 && Character.digit(s.charAt(i + 2), 16) >= 0) {
                out.write(Character.digit(s.charAt(i + 1), 16) * 16 + Character.digit(s.charAt(i + 2), 16));
                i += 2;
            } else {
                byte[] b = String.valueOf(c).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                out.write(b, 0, b.length);
            }
        }
        return out.toString(java.nio.charset.StandardCharsets.UTF_8);
    }
}
