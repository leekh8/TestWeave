package com.testweave;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * HTTP 경계 검증. 컨텍스트 기동만 보던 테스트로는 인증, CSRF, 입력 검증이 풀려도 초록불이었다.
 * 스캔은 부르지 않는다(외부 네트워크 불필요). 대상 등록과 조회만 쓴다.
 */
@SpringBootTest(properties = {
        "spring.security.user.name=tester",
        "spring.security.user.password=test-only-password"
})
@AutoConfigureMockMvc
class SecurityBoundaryTest {

    @Autowired
    MockMvc mvc;

    private static final String AUTH = "Basic " + Base64.getEncoder()
            .encodeToString("tester:test-only-password".getBytes(StandardCharsets.UTF_8));

    private static String body(String url, String checkTypes) {
        return "{\"name\":\"t\",\"url\":\"" + url + "\",\"checkTypes\":\"" + checkTypes + "\"}";
    }

    @Test
    void 인증_없으면_401() throws Exception {
        mvc.perform(get("/api/targets")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/targets").contentType(MediaType.APPLICATION_JSON)
                .content(body("https://example.com", "HEADER"))).andExpect(status().isUnauthorized());
    }

    @Test
    void API_클라이언트는_토큰_없이_등록한다() throws Exception {
        mvc.perform(post("/api/targets").header("Authorization", AUTH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("https://example.com", "header, tls")))
                .andExpect(status().isOk());
    }

    @Test
    void 브라우저가_보낸_교차_출처_쓰기는_403() throws Exception {
        // Basic 자격을 기억한 브라우저가 다른 사이트의 폼으로 보낸 요청 모양
        mvc.perform(post("/api/targets/1/scan").header("Authorization", AUTH)
                        .header("Origin", "https://attacker.example"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/targets").header("Authorization", AUTH)
                        .header("Sec-Fetch-Site", "cross-site")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content("x=1"))
                .andExpect(status().isForbidden());
    }

    @Test
    void 모르는_점검_모듈은_400() throws Exception {
        mvc.perform(post("/api/targets").header("Authorization", AUTH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("https://example.com", "HEADER,TSL")))
                .andExpect(status().isBadRequest());
    }

    @Test
    void 자격증명이_든_URL은_400() throws Exception {
        mvc.perform(post("/api/targets").header("Authorization", AUTH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("https://user:pw@example.com", "HEADER")))
                .andExpect(status().isBadRequest());
    }

    @Test
    void 기본_프로파일에서_H2_콘솔은_없다() throws Exception {
        mvc.perform(get("/h2-console").header("Authorization", AUTH))
                .andExpect(status().isNotFound());
    }
}
