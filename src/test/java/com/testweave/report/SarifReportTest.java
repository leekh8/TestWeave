package com.testweave.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.testweave.scan.Acceptance;
import com.testweave.scan.Regression;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SARIF 모양 검증. 직렬화한 JSON 을 다시 읽어서 본다. Map 을 바로 보면 직렬화에서 빠지는 값을 못 잡는다.
 *
 * <p>필수 항목: version, $schema, runs[].tool.driver.name, runs[].tool.driver.rules,
 * results[].ruleId, results[].level, results[].message.text, results[].locations.
 */
class SarifReportTest {

    private final ObjectMapper mapper = new ObjectMapper();

    private JsonNode sarif(List<TargetReport> reports) throws Exception {
        return mapper.readTree(mapper.writeValueAsString(SarifReport.build(reports, "test")));
    }

    private List<TargetReport> sample() {
        Acceptance active = new Acceptance(LocalDate.of(2099, 1, 1), "벤더 패치 대기", Acceptance.State.ACTIVE, 30);
        Acceptance expired = new Acceptance(LocalDate.of(2020, 1, 1), "옛 사유", Acceptance.State.EXPIRED, -5);
        return List.of(
                new TargetReport("site", "https://example.com/?token=abc123", List.of(
                        new Regression("HEADER", "HSTS 적용", "PASS", "FAIL", "REGRESSION")
                                .withDetail("max-age=0 redirect https://example.org/?sig=zz"),
                        new Regression("HEADER", "CSP 적용", "FAIL", "FAIL", "SAME"),
                        new Regression("COOKIE", "Secure 속성", "FAIL", "FAIL", "SAME").withAcceptance(active),
                        new Regression("TLS", "인증서 만료", "FAIL", "FAIL", "SAME").withAcceptance(expired),
                        new Regression("TLS", "HTTPS 사용", "PASS", "PASS", "SAME"),
                        new Regression("HEADER", "X-Frame-Options", "FAIL", "PASS", "FIXED"),
                        new Regression("HEADER", "Referrer-Policy", "PASS", "MISSING", "MISSING")
                ), null),
                new TargetReport("down", "https://example.net/", List.of(),
                        "java.net.ConnectException: https://example.net/?key=k1"));
    }

    @Test
    void hasRequiredTopLevelAndToolFields() throws Exception {
        JsonNode root = sarif(sample());
        assertEquals("2.1.0", root.path("version").asText());
        assertTrue(root.path("$schema").asText().contains("sarif-2.1.0"));
        JsonNode run = root.path("runs").get(0);
        assertEquals("TestWeave", run.path("tool").path("driver").path("name").asText());
        assertTrue(run.path("tool").path("driver").path("rules").isArray());
    }

    @Test
    void includesOnlyFailAndRegressionRows_withRequiredResultFields() throws Exception {
        JsonNode run = sarif(sample()).path("runs").get(0);
        JsonNode results = run.path("results");
        // REGRESSION 1 + 상시 FAIL 1 + 수용 1 + 수용 만료 1. PASS, FIXED, MISSING 은 빠진다
        assertEquals(4, results.size(), results.toPrettyString());

        Set<String> ruleIds = new HashSet<>();
        for (JsonNode r : run.path("tool").path("driver").path("rules")) {
            assertFalse(r.path("id").asText().isEmpty());
            ruleIds.add(r.path("id").asText());
        }
        for (JsonNode r : results) {
            assertTrue(ruleIds.contains(r.path("ruleId").asText()), "ruleId 가 rules 에 있어야 한다: " + r);
            assertTrue(Set.of("error", "warning", "note").contains(r.path("level").asText()), r.toString());
            assertFalse(r.path("message").path("text").asText().isBlank(), r.toString());
            JsonNode loc = r.path("locations");
            assertTrue(loc.isArray() && loc.size() == 1, r.toString());
            // 물리 위치는 저장소 상대 경로. https URL 을 넣으면 업로드 액션의 file: 기준과 스킴이 어긋난다
            String uri = loc.get(0).path("physicalLocation").path("artifactLocation").path("uri").asText();
            assertEquals(SarifReport.DEFAULT_ARTIFACT_URI, uri);
            assertFalse(uri.contains("://"), uri);
            assertEquals("https://example.com/?token=REDACTED",
                    loc.get(0).path("logicalLocations").get(0).path("fullyQualifiedName").asText());
            assertTrue(r.path("message").path("text").asText().contains("https://example.com/?token=REDACTED"));
            assertEquals(1, loc.get(0).path("physicalLocation").path("region").path("startLine").asInt());
            assertFalse(r.path("partialFingerprints").path("primaryLocationLineHash").asText().isEmpty());
        }
    }

    @Test
    void levelsFollowVerdictAndAcceptance() throws Exception {
        JsonNode results = sarif(sample()).path("runs").get(0).path("results");
        List<String> seen = new ArrayList<>();
        for (JsonNode r : results) {
            seen.add(r.path("ruleId").asText() + "=" + r.path("level").asText()
                    + (r.has("suppressions") ? "+suppressed" : ""));
        }
        assertTrue(seen.contains("HEADER/HSTS 적용=error"), seen.toString());
        assertTrue(seen.contains("HEADER/CSP 적용=warning"), seen.toString());
        assertTrue(seen.contains("COOKIE/Secure 속성=note+suppressed"), seen.toString());
        assertTrue(seen.contains("TLS/인증서 만료=error"), seen.toString());
    }

    @Test
    void noSecretsLeakAnywhere_andScanErrorsBecomeNotifications() throws Exception {
        JsonNode root = sarif(sample());
        String text = root.toString();
        assertFalse(text.contains("abc123"), text);
        assertFalse(text.contains("sig=zz"), text);
        assertFalse(text.contains("k1"), text);
        JsonNode inv = root.path("runs").get(0).path("invocations").get(0);
        assertFalse(inv.path("executionSuccessful").asBoolean(true));
        assertEquals(1, inv.path("toolExecutionNotifications").size());
    }

    @Test
    void fingerprintIsStableAcrossRuns() throws Exception {
        String a = sarif(sample()).path("runs").get(0).path("results").get(0)
                .path("partialFingerprints").path("primaryLocationLineHash").asText();
        String b = sarif(sample()).path("runs").get(0).path("results").get(0)
                .path("partialFingerprints").path("primaryLocationLineHash").asText();
        assertEquals(a, b);
    }

    @Test
    void sameRuleOnDifferentTargetsGetsDifferentFingerprints() throws Exception {
        // 물리 위치가 모두 같은 파일이라 지문이 URL 을 안 담으면 대상끼리 한 경고로 합쳐진다
        JsonNode results = sarif(List.of(
                new TargetReport("a", "https://example.com/", List.of(
                        new Regression("HEADER", "HSTS 적용", "PASS", "FAIL", "REGRESSION")), null),
                new TargetReport("b", "https://example.org/", List.of(
                        new Regression("HEADER", "HSTS 적용", "PASS", "FAIL", "REGRESSION")), null)))
                .path("runs").get(0).path("results");
        assertEquals(2, results.size());
        assertFalse(results.get(0).path("partialFingerprints").path("primaryLocationLineHash").asText()
                .equals(results.get(1).path("partialFingerprints").path("primaryLocationLineHash").asText()));
    }

    @Test
    void cleanRunIsValidAndEmpty() throws Exception {
        JsonNode run = sarif(List.of(new TargetReport("ok", "https://example.com/", List.of(
                new Regression("TLS", "HTTPS 사용", "PASS", "PASS", "SAME")), null))).path("runs").get(0);
        assertEquals(0, run.path("results").size());
        assertTrue(run.path("tool").path("driver").path("rules").isArray());
        assertTrue(run.path("invocations").get(0).path("executionSuccessful").asBoolean());
    }
}
