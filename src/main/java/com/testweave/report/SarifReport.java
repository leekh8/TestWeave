package com.testweave.report;

import com.testweave.check.UrlRedactor;
import com.testweave.scan.Regression;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 스캔 결과를 SARIF 2.1.0 으로 만든다. GitHub Actions 에서
 * {@code github/codeql-action/upload-sarif} 로 올리면 저장소 Security 탭에 경고로 뜬다.
 *
 * <p>무엇을 넣나. 현재 상태가 FAIL 인 행과 판정이 REGRESSION 인 행이다. PASS, SAME 은 안 넣는다.
 * 소멸(MISSING)은 설정 결함이 아니라 "재지 못했다"라서 Security 탭이 아니라 게이트가 본다.
 * 스캔 자체가 예외로 죽은 대상은 결과가 아니라 실행 알림({@code toolExecutionNotifications})으로 넣는다.
 *
 * <p>심각도(level). 회귀와 수용 만료는 error, 그 밖의 미충족은 warning, 기한 내 수용은 note 에
 * SARIF {@code suppressions} 를 붙인다. 수용은 판정을 바꾸지 않고 조치만 미루는 것이라 결과에서
 * 빼지 않고 억제 표시만 한다.
 *
 * <p>위치. 이 스캐너가 보는 것은 저장소 파일이 아니라 운영 중인 URL 이다. 그런데 GitHub 는
 * {@code physicalLocation} 이 저장소 파일이기를 기대하고, 업로드 액션은 결과 URI 를 체크아웃
 * 경로({@code file:})에 맞춰 다룬다. https URL 을 넣으면 스킴이 어긋나 업로드가 거부될 수 있다.
 * 그래서 물리 위치에는 저장소 상대 경로(기본: 이 스캔을 돌리는 워크플로 파일)를 넣고, 대상 URL 은
 * 메시지와 {@code logicalLocations} 에 둔다. 지문({@code partialFingerprints})은 URL, 모듈, 규칙으로
 * 직접 만든다. 물리 위치가 모든 결과에 같으므로, 지문이 없으면 업로드 액션이 같은 파일 같은 줄로
 * 지문을 만들어 대상끼리 섞인다. 지문이 매번 같아야 회차마다 경고가 새로 열리고 닫히지 않는다.
 */
public final class SarifReport {

    public static final String VERSION = "2.1.0";
    public static final String SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    public static final String TOOL_NAME = "TestWeave";
    private static final String INFO_URI = "https://github.com/leekh8/TestWeave";

    private SarifReport() {
    }

    /** 물리 위치 기본값. 저장소에 있는 파일이어야 Security 탭에서 위치가 열린다. */
    public static final String DEFAULT_ARTIFACT_URI = ".github/workflows/security-scan.yml";

    public static Map<String, Object> build(List<TargetReport> reports, String toolVersion) {
        return build(reports, toolVersion, DEFAULT_ARTIFACT_URI);
    }

    /** ObjectMapper 로 바로 직렬화할 수 있는 Map 을 만든다. 순수 함수라 테스트로 모양을 고정한다. */
    public static Map<String, Object> build(List<TargetReport> reports, String toolVersion, String artifactUri) {
        Map<String, Map<String, Object>> rules = new LinkedHashMap<>();
        List<Map<String, Object>> results = new ArrayList<>();
        List<Map<String, Object>> notifications = new ArrayList<>();

        for (TargetReport t : reports) {
            String url = UrlRedactor.redact(t.url());
            if (t.hasError()) {
                notifications.add(Map.of(
                        "level", "error",
                        "message", Map.of("text", "스캔 실패: " + url + " / " + UrlRedactor.redact(t.error()))));
                continue;
            }
            for (Regression r : t.regressions()) {
                boolean regression = "REGRESSION".equals(r.verdict());
                if (!regression && !"FAIL".equals(r.current())) {
                    continue;
                }
                String ruleId = ruleId(r);
                rules.computeIfAbsent(ruleId, id -> rule(id, r));
                results.add(result(ruleId, r, url, artifactUri));
            }
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", TOOL_NAME);
        driver.put("informationUri", INFO_URI);
        driver.put("version", toolVersion);
        driver.put("rules", new ArrayList<>(rules.values()));

        Map<String, Object> invocation = new LinkedHashMap<>();
        invocation.put("executionSuccessful", notifications.isEmpty());
        if (!notifications.isEmpty()) {
            invocation.put("toolExecutionNotifications", notifications);
        }

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("invocations", List.of(invocation));
        run.put("results", results);

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", VERSION);
        root.put("$schema", SCHEMA);
        root.put("runs", List.of(run));
        return root;
    }

    /**
     * 규칙 id. 모듈과 규칙명을 잇는다(예: {@code HEADER/HSTS 설정}). 규칙명이 곧 baseline 키이자
     * 수용 등록부 키라 회차 사이에 바뀌지 않는다. GitHub 는 ruleId 가 실행마다 같기를 요구한다.
     */
    static String ruleId(Regression r) {
        return r.checkType() + "/" + r.rule();
    }

    private static Map<String, Object> rule(String id, Regression r) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("id", id);
        rule.put("name", r.rule());
        rule.put("shortDescription", Map.of("text", r.rule()));
        rule.put("fullDescription", Map.of("text", "TestWeave " + r.checkType() + " 모듈의 '" + r.rule() + "' 점검"));
        rule.put("properties", Map.of("tags", List.of("security", r.checkType().toLowerCase(java.util.Locale.ROOT))));
        return rule;
    }

    static String level(Regression r) {
        if ("REGRESSION".equals(r.verdict()) || r.acceptanceExpired()) {
            return "error";
        }
        if (r.accepted()) {
            return "note";
        }
        return "warning";
    }

    private static Map<String, Object> result(String ruleId, Regression r, String url, String artifactUri) {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("ruleId", ruleId);
        res.put("level", level(r));
        res.put("message", Map.of("text", message(r, url)));

        Map<String, Object> physical = new LinkedHashMap<>();
        physical.put("artifactLocation", Map.of("uri", artifactUri));
        physical.put("region", Map.of("startLine", 1));
        Map<String, Object> location = new LinkedHashMap<>();
        location.put("physicalLocation", physical);
        location.put("logicalLocations", List.of(Map.of("fullyQualifiedName", url, "kind", "resource")));
        res.put("locations", List.of(location));

        res.put("partialFingerprints", Map.of("primaryLocationLineHash", fingerprint(url, ruleId)));

        Map<String, Object> props = new LinkedHashMap<>();
        props.put("verdict", r.verdict());
        props.put("previous", r.previous() == null ? "" : r.previous());
        props.put("current", r.current());
        res.put("properties", props);

        if (r.accepted()) {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("kind", "external");
            s.put("status", "accepted");
            s.put("justification", "exceptions.txt 수용, 기한 " + r.acceptance().until()
                    + ": " + UrlRedactor.redact(r.acceptance().reason()));
            res.put("suppressions", List.of(s));
        }
        return res;
    }

    private static String message(Regression r, String url) {
        StringBuilder sb = new StringBuilder();
        sb.append('[').append(r.verdict()).append("] ").append(r.rule());
        sb.append(" (").append(r.previous() == null ? "-" : r.previous()).append(" -> ").append(r.current()).append(')');
        sb.append(" @ ").append(url);
        String detail = UrlRedactor.redact(r.detail());
        if (detail != null && !detail.isBlank()) {
            sb.append(": ").append(detail);
        }
        if (r.acceptanceExpired()) {
            sb.append(" / 수용 기한 ").append(r.acceptance().until()).append(" 지남");
        }
        return sb.toString();
    }

    /** URL 과 규칙으로 만든 고정 지문. 같은 대상의 같은 규칙은 회차가 바뀌어도 같은 값이다. */
    static String fingerprint(String url, String ruleId) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest((url + "\n" + ruleId).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(h, 0, 16) + ":1";
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 없음", e);  // 모든 JDK 에 있다
        }
    }
}
