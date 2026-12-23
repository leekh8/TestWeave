package com.testweave.check;

import com.testweave.domain.SecurityTarget;
import org.springframework.stereotype.Component;

import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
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
        try {
            HttpHeaders arbitrary = fetcher.fetch(target.getUrl(), Map.of("Origin", PROBE_ORIGIN)).headers();
            outcomes.add(originOutcome(RULE_ARBITRARY, PROBE_ORIGIN, arbitrary));
            HttpHeaders nullOrigin = fetcher.fetch(target.getUrl(), Map.of("Origin", "null")).headers();
            outcomes.add(originOutcome(RULE_NULL, "null", nullOrigin));
        } catch (SsrfBlockedException e) {
            outcomes.add(CheckOutcome.fail(CheckOutcome.RULE_SSRF_BLOCKED, e.getMessage()));
        } catch (Exception ex) {
            outcomes.add(CheckOutcome.fail(CheckOutcome.RULE_HTTP_CONNECT,
                    target.getUrl() + " 요청 실패: " + ex.getMessage()));
        }
        return outcomes;
    }

    /**
     * 보낸 Origin 이 허용됐는지 판정.
     *
     * <p>브라우저는 {@code Access-Control-Allow-Origin} 이 정확히 하나이고 요청 Origin 과 글자 그대로
     * 같을 때만 허용한다. 헤더가 둘 이상이면 CORS 가 실패하므로 반사로 보지 않는다.
     */
    static CheckOutcome originOutcome(String rule, String sentOrigin, HttpHeaders headers) {
        List<String> acao = headers.allValues("Access-Control-Allow-Origin");
        boolean reflected = acao.size() == 1 && acao.get(0).trim().equals(sentOrigin);
        boolean credentials = headers.allValues("Access-Control-Allow-Credentials").stream()
                .anyMatch(v -> v.trim().toLowerCase(Locale.ROOT).equals("true"));
        if (reflected && credentials) {
            return CheckOutcome.fail(rule, "Origin " + sentOrigin
                    + " 을 허용하고 자격증명도 허용한다. 다른 사이트가 로그인한 사용자의 응답을 읽을 수 있다");
        }
        if (reflected) {
            return CheckOutcome.pass(rule, "Origin " + sentOrigin + " 을 허용한다(자격증명은 허용 안 함)");
        }
        return CheckOutcome.pass(rule);
    }
}
