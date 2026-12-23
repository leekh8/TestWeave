package com.testweave.check;

import com.testweave.domain.SecurityTarget;
import org.springframework.stereotype.Component;

import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * CORS 설정이 남의 출처에 자격증명 포함 응답을 내주는지 점검한다.
 *
 * <p>요청에 {@code Origin} 을 바꿔 두 번 보낸다.
 * <ol>
 *   <li>존재하지 않는 출처({@value #PROBE_ORIGIN}): 서버가 받은 Origin 을 그대로
 *       {@code Access-Control-Allow-Origin} 에 되돌려 주는지(반사)</li>
 *   <li>{@code null}: 샌드박스 iframe, data: 문서가 보내는 값. 허용 목록에 {@code null} 을
 *       넣어 둔 설정은 공격자 페이지에서도 쉽게 만들 수 있다</li>
 * </ol>
 *
 * <p>FAIL 은 반사와 {@code Access-Control-Allow-Credentials: true} 가 함께 있을 때만이다. 이때
 * 공격자 페이지가 로그인한 사용자의 쿠키로 응답을 읽을 수 있다. 자격증명 없이 반사만 하는 것은
 * {@code *} 와 같은 효과라 PASS 로 두고 detail 에 적는다. 나중 배포에서 자격증명 허용이 붙으면
 * PASS 에서 FAIL 로 바뀌어 회귀로 잡힌다. {@code *} 와 자격증명 조합은 브라우저가 거부하므로 PASS.
 *
 * <p>요청은 GET 하나씩이고 본문을 읽지 않는다. 리다이렉트는 {@link SafeHttpFetcher} 가 매 홉
 * SSRF 검증을 하며 따라간다.
 */
@Component
public class CorsCheck implements SecurityCheck {

    /** .invalid 는 해석되지 않도록 예약된 최상위 도메인(RFC 2606). 실제 누구의 출처도 아니다. */
    static final String PROBE_ORIGIN = "https://testweave-cors-probe.invalid";

    static final String RULE_ARBITRARY = "CORS 임의 출처 허용";
    static final String RULE_NULL = "CORS null 출처 허용";

    private final SafeHttpFetcher fetcher;

    public CorsCheck(SafeHttpFetcher fetcher) {
        this.fetcher = fetcher;
    }

    @Override
    public String type() {
        return "CORS";
    }

    @Override
    public List<CheckOutcome> run(SecurityTarget target) {
        List<CheckOutcome> outcomes = new ArrayList<>();
        // 두 요청은 따로 실패할 수 있다. 첫 요청이 끊겼다고 둘째를 건너뛰면 null 출처 회귀를 놓친다.
        // 실패 행은 규칙 키가 겹치지 않게 하나만 남긴다.
        CheckOutcome failure = null;
        String[][] probes = {{RULE_ARBITRARY, PROBE_ORIGIN}, {RULE_NULL, "null"}};
        for (String[] probe : probes) {
            try {
                SafeHttpFetcher.Fetched f = fetcher.fetch(target.getUrl(), Map.of("Origin", probe[1]));
                outcomes.add(originOutcome(probe[0], probe[1], f.headers(), f.finalUrl(), target.getUrl()));
            } catch (SsrfBlockedException e) {
                // 정책 차단은 Origin 과 무관하다. 다음 요청도 같은 이유로 막힌다
                outcomes.add(CheckOutcome.fail(CheckOutcome.RULE_SSRF_BLOCKED, e.getMessage()));
                return outcomes;
            } catch (Exception ex) {
                if (failure == null) {
                    failure = CheckOutcome.fail(CheckOutcome.RULE_HTTP_CONNECT,
                            target.getUrl() + " 요청 실패: " + ex.getMessage());
                }
            }
        }
        if (failure != null) {
            outcomes.add(failure);
        }
        return outcomes;
    }

    /**
     * 보낸 Origin 이 허용됐는지 판정.
     *
     * <p>Fetch 표준의 CORS 검사를 따른다. {@code Access-Control-Allow-Origin} 은 정확히 하나이고
     * 요청 Origin 과 글자 그대로 같아야 하며, 자격증명 허용은 {@code Access-Control-Allow-Credentials}
     * 가 정확히 하나이고 값이 소문자 {@code true} 일 때만이다({@code TRUE}, 두 줄은 브라우저가 거부).
     *
     * <p>리다이렉트됐으면 최종 URL 을 detail 에 적는다. 판정은 최종 응답 기준이다. 브라우저는
     * 중간 홉에서도 CORS 검사를 하고 교차 출처 리다이렉트 뒤에는 Origin 을 null 로 바꾸므로,
     * 이 경우 FAIL 은 대상 URL 이 아니라 최종 URL 의 설정을 가리킨다.
     */
    static CheckOutcome originOutcome(String rule, String sentOrigin, HttpHeaders headers) {
        return originOutcome(rule, sentOrigin, headers, null, null);
    }

    static CheckOutcome originOutcome(String rule, String sentOrigin, HttpHeaders headers,
                                      String finalUrl, String targetUrl) {
        List<String> acao = headers.allValues("Access-Control-Allow-Origin");
        boolean reflected = acao.size() == 1 && acao.get(0).trim().equals(sentOrigin);
        List<String> acac = headers.allValues("Access-Control-Allow-Credentials");
        boolean credentials = acac.size() == 1 && acac.get(0).trim().equals("true");
        String where = finalUrl != null && !finalUrl.equals(targetUrl) ? " (리다이렉트 뒤 " + finalUrl + ")" : "";
        if (reflected && credentials) {
            return CheckOutcome.fail(rule, "Origin " + sentOrigin
                    + " 을 허용하고 자격증명도 허용한다. 다른 사이트가 로그인한 사용자의 응답을 읽을 수 있다" + where);
        }
        if (reflected) {
            return CheckOutcome.pass(rule, "Origin " + sentOrigin + " 을 허용한다(자격증명은 허용 안 함)" + where);
        }
        return CheckOutcome.pass(rule);
    }
}
