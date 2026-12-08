package com.testweave.config;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;

import java.util.Set;

/**
 * API 인증. 대상 등록·스캔 같은 쓰기 API와 H2 콘솔이 무인증으로 노출되면
 * 누구나 임의 대상을 스캔시키거나(스캐너 남용) 콘솔에서 임의 SQL을 실행할 수 있다.
 * 모든 요청을 HTTP Basic으로 보호한다.
 *
 * <p>자격증명: {@code spring.security.user.name}/{@code password}를 설정하지 않으면
 * Spring Boot가 기동 시 강한 임의 비밀번호를 생성해 로그에 출력한다(하드코딩 비밀번호 없음).
 * 안정적 운영 자격은 환경변수로 주입한다.
 *
 * <p>{@code ci} 프로파일은 웹 서버 없이 스캔만 하고 종료하므로 필터체인이 불필요 —
 * {@code @Profile("!ci")}로 제외한다.
 */
@Configuration
@Profile("!ci")
public class SecurityConfig {

    /**
     * H2 콘솔 경로. {@code PathRequest.toH2Console()} 을 쓰지 않는 이유: 그 매처는 요청마다
     * H2ConsoleProperties 빈을 찾는데, 콘솔이 꺼진 기본 프로파일에는 그 빈이 없다. 그래서 모든
     * 요청이 NoSuchBeanDefinitionException 으로 죽고 API 가 한 건도 응답하지 못했다.
     * 경로 문자열 매처는 빈이 필요 없다.
     */
    @Value("${spring.h2.console.path:/h2-console}")
    private String h2ConsolePath;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        AntPathRequestMatcher h2Console = AntPathRequestMatcher.antMatcher(h2ConsolePath + "/**");
        http
                // CSRF 는 브라우저가 보낸 쓰기 요청에만 건다.
                //
                // 예전에는 "상태 없는 REST 라 CSRF 벡터가 없다"며 통째로 껐다. 그런데 Basic 인증은
                // 브라우저가 자격을 기억했다가 다른 사이트의 폼 POST 에도 붙여 보낸다. 그러면 외부
                // 페이지 하나로 /api/targets/{id}/scan 을 눌러 이 서버가 스캔을 돌고 baseline 을 쓴다.
                // curl 같은 API 클라이언트는 Origin 과 Sec-Fetch-* 를 안 보내므로 지금처럼 쓴다.
                // H2 콘솔(dev 전용)은 자체 폼이라 제외한다.
                .csrf(csrf -> csrf
                        .requireCsrfProtectionMatcher(SecurityConfig::browserOriginatedWrite)
                        .ignoringRequestMatchers(h2Console))
                // H2 콘솔도 예외 없이 인증을 요구한다(콘솔은 dev 프로파일에서만 켜진다)
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults())
                // H2 콘솔은 자기 프레임 안에서 렌더링 — 동일 출처 프레임 허용
                .headers(h -> h.frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin));
        return http.build();
    }

    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");

    /** 브라우저가 보낸 상태 변경 요청인가. 브라우저는 교차 출처 POST 에 Origin 을, 최근 판은 Sec-Fetch-* 를 붙인다. */
    static boolean browserOriginatedWrite(HttpServletRequest req) {
        if (SAFE_METHODS.contains(req.getMethod())) {
            return false;
        }
        return req.getHeader("Origin") != null
                || req.getHeader("Sec-Fetch-Site") != null
                || req.getHeader("Sec-Fetch-Mode") != null;
    }
}
