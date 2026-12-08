package com.testweave;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** dev 프로파일의 H2 콘솔 경로는 인증 뒤에만 열린다. 콘솔 경로 매처가 요청마다 터지지 않는지도 본다. */
@SpringBootTest(properties = {
        "spring.security.user.name=tester",
        "spring.security.user.password=test-only-password"
})
@ActiveProfiles("dev")
@AutoConfigureMockMvc
class H2ConsoleDevProfileTest {

    @Autowired
    MockMvc mvc;

    @Test
    void 인증_없으면_401_인증하면_열린다() throws Exception {
        mvc.perform(get("/h2-console/")).andExpect(status().isUnauthorized());
        String auth = "Basic " + Base64.getEncoder()
                .encodeToString("tester:test-only-password".getBytes(StandardCharsets.UTF_8));
        int code = mvc.perform(get("/h2-console/").header("Authorization", auth))
                .andReturn().getResponse().getStatus();
        // MockMvc 는 DispatcherServlet 만 태우고 H2 콘솔 서블릿까지는 안 간다. 그래서 404 가 정상이고,
        // 여기서 보는 것은 보안 필터를 통과했는가(401, 403, 5xx 가 아닌가)다.
        assertTrue(code != 401 && code != 403 && code < 500, "콘솔 응답 " + code);
    }
}
