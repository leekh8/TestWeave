package com.testweave.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.testweave.domain.SecurityTarget;
import com.testweave.check.UrlRedactor;
import com.testweave.report.ReportService;
import com.testweave.report.SarifReport;
import com.testweave.report.TargetReport;
import com.testweave.repository.SecurityTargetRepository;
import com.testweave.scan.AcceptanceRegistry;
import com.testweave.scan.Regression;
import com.testweave.service.ScanService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.StandardOpenOption;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CI 실행기: --spring.profiles.active=ci 로 띄우면 서버 없이
 * 설정된 대상들을 스캔하고 HTML 리포트 + summary.json 을 파일로 남긴 뒤 종료한다.
 * baseline은 H2 파일 DB(data/)에 누적 — CI에서는 actions/cache 로 실행 간 유지한다.
 */
@Component
@Profile("ci")
public class CiScanRunner implements CommandLineRunner {

    private final SecurityTargetRepository targetRepo;
    private final ScanService scanService;
    private final ReportService reportService;
    private final AcceptanceRegistry acceptances;

    @Value("${testweave.ci.targets:}")
    private String targets;          // 콤마 구분 URL 목록

    /**
     * 대상 목록 파일 경로. 한 줄에 URL 하나, {@code #}으로 시작하면 주석.
     *
     * <p>목록을 properties에 두면 대상을 추가할 때마다 커밋이 필요한데, 이 저장소는
     * 공개라 업무 대상 URL을 올릴 수가 없다. 그래서 파일을 쓰고 그 파일은 gitignore에
     * 둔다. 저장소에는 {@code targets.sample.txt}만 남는다.
     *
     * <p>파일이 있으면 파일이 이긴다. 둘 다 없으면 대상 0건으로 즉시 실패한다.
     * 조용히 0건을 스캔하고 "이상 없음"을 내보내면 그게 제일 나쁘다.
     */
    @Value("${testweave.ci.targets-file:targets.local.txt}")
    private String targetsFile;

    @Value("${testweave.ci.check-types:HEADER,COOKIE,TLS}")
    private String checkTypes;

    @Value("${testweave.ci.report-dir:reports}")
    private String reportDir;

    public CiScanRunner(SecurityTargetRepository targetRepo,
                        ScanService scanService,
                        ReportService reportService,
                        AcceptanceRegistry acceptances) {
        this.targetRepo = targetRepo;
        this.scanService = scanService;
        this.reportService = reportService;
        this.acceptances = acceptances;
    }

    @Override
    public void run(String... args) throws Exception {
        List<String> urls = resolveTargets();
        if (urls.isEmpty()) {
            throw new IllegalStateException(
                    "스캔 대상이 없습니다. " + targetsFile + " 를 만들거나 "
                    + "testweave.ci.targets 를 지정하세요 (targets.sample.txt 참고).");
        }

        acceptances.resetUsage();
        List<TargetReport> reports = new ArrayList<>();
        for (String url : urls) {
            try {
                SecurityTarget target = syncTarget(url);
                List<Regression> regressions = scanService.scan(target.getId());
                reports.add(new TargetReport(target.getName(), url, regressions, null));
            } catch (Exception e) {
                // 대상 하나가 죽어도 나머지는 계속 — 오류는 리포트/summary에 표면화
                reports.add(new TargetReport(hostOf(url), url, List.of(), e.toString()));
            }
        }

        LocalDateTime now = LocalDateTime.now();
        Path dir = Path.of(reportDir);
        Files.createDirectories(dir);
        Files.writeString(dir.resolve("scan-report.html"),
                reportService.render(reports, now), StandardCharsets.UTF_8);

        long totalRules = reports.stream().mapToLong(r -> r.regressions().size()).sum();
        long regressions = reports.stream().mapToLong(r -> r.countVerdict("REGRESSION")).sum();
        long fixed = reports.stream().mapToLong(r -> r.countVerdict("FIXED")).sum();
        long fails = reports.stream().mapToLong(TargetReport::countFail).sum();
        // 예외로 죽은 대상만이 아니라 측정 실패 행이 있는 대상도 센다. 대상이 이틀 연속 죽으면
        // 둘째 날은 연결 실패가 SAME 이고 MISSING 도 0 이라, 이걸 안 세면 게이트가 통과한다.
        long errors = reports.stream().filter(TargetReport::scanFailed).count();
        long missing = reports.stream().mapToLong(TargetReport::countMissing).sum();
        long accepted = reports.stream().mapToLong(TargetReport::countAccepted).sum();
        long expired = reports.stream().mapToLong(TargetReport::countExpired).sum();
        long dueSoon = reports.stream().mapToLong(TargetReport::countDueSoon).sum();

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("generatedAt", now.toString());
        summary.put("targets", urls.size());
        summary.put("rules", totalRules);
        summary.put("regressions", regressions);
        summary.put("fixed", fixed);
        summary.put("fails", fails);
        summary.put("errors", errors);
        summary.put("missing", missing);
        summary.put("accepted", accepted);
        summary.put("expired", expired);
        summary.put("dueSoon", dueSoon);
        Files.writeString(dir.resolve("summary.json"),
                new ObjectMapper().writeValueAsString(summary), StandardCharsets.UTF_8);
        writeSarif(dir, reports);

        System.out.printf("%n=== TestWeave CI 스캔 완료: 대상 %d / 규칙 %d ===%n", urls.size(), totalRules);
        System.out.printf("  REGRESSION=%d  MISSING=%d  FIXED=%d  FAIL=%d  ERROR=%d%n",
                regressions, missing, fixed, fails, errors);
        System.out.printf("  수용=%d (만료=%d, 기한임박=%d)%n", accepted, expired, dueSoon);
        reportUnusedAcceptances();
        System.out.println("  리포트: " + dir.resolve("scan-report.html").toAbsolutePath());
        writeStepSummary(urls.size(), totalRules, regressions, missing, fixed, fails, errors,
                accepted, expired);
    }

    /**
     * 대상을 찾거나 만들고, 모듈 목록을 이번 설정에 맞춘다.
     *
     * <p>예전에는 새 대상을 만들 때만 설정값을 썼다. baseline DB 를 이어 쓰는 CI 에서
     * {@code check-types} 에 BROWSER 를 더해도 기존 대상은 옛 목록 그대로라 BROWSER 가
     * 한 번도 안 돌았다. 대상 id 와 이력은 그대로 두고 목록만 바꾼다. 모듈을 빼면 그 모듈의
     * 규칙은 다음 회차에 소멸(MISSING)로 한 번 잡힌다. 조용히 빠지는 것보다 그 편이 낫다.
     */
    SecurityTarget syncTarget(String url) {
        String wanted = scanService.normalizeCheckTypes(checkTypes);
        SecurityTarget target = targetRepo.findByUrl(url).orElse(null);
        if (target == null) {
            return targetRepo.save(new SecurityTarget(hostOf(url), url, wanted));
        }
        if (!wanted.equals(target.getCheckTypes())) {
            System.out.printf("  점검 모듈 변경: %s  %s -> %s%n", hostOf(url), target.getCheckTypes(), wanted);
            target.setCheckTypes(wanted);
            target = targetRepo.save(target);
        }
        return target;
    }

    /**
     * 이번 회차에 한 번도 쓰이지 않은 수용 등록부 줄을 알린다.
     *
     * <p>규칙명이 바뀌었거나 대상에서 빠졌거나 이미 고쳐졌는데 줄만 남은 경우다.
     * 등록부는 정확히 이렇게 썩는다. 안 쓰이는 줄이 쌓이면 아무도 안 읽게 되고,
     * 그때부터 등록부는 있으나 마나다. 실패로 끌고 가지는 않는다. 규칙명 변경 직후처럼
     * 정상적으로 한 회차 비는 경우가 있어서, 여기서 막으면 우회가 습관이 된다.
     */
    private void reportUnusedAcceptances() {
        List<AcceptanceRegistry.Entry> unused = acceptances.unusedEntries();
        if (unused.isEmpty()) {
            return;
        }
        System.out.printf("  [주의] 이번 회차에 쓰이지 않은 수용 %d건 (정리 대상)%n", unused.size());
        for (AcceptanceRegistry.Entry e : unused) {
            System.out.printf("    - %s / %s / %s%n", UrlRedactor.redact(e.url()), e.checkType(), e.rule());
        }
    }

    /**
     * Security 탭용 SARIF. 게이트는 summary.json 을 본다. SARIF 는 보여 주는 통로라 여기서 실패해도
     * 실행을 멈추지 않는다. 멈추면 bootRun 이 실패로 끝나 뒤의 게이트 단계가 건너뛰어지고, 판정이
     * 게이트가 아니라 SARIF 쓰기 오류로 바뀐다. 임시 파일에 쓰고 옮겨서 반쯤 쓴 파일을 남기지 않는다.
     */
    private void writeSarif(Path dir, List<TargetReport> reports) {
        Path target = dir.resolve(SARIF_FILE);
        Path tmp = dir.resolve(SARIF_FILE + ".tmp");
        try {
            Files.writeString(tmp, new ObjectMapper().writerWithDefaultPrettyPrinter()
                            .writeValueAsString(SarifReport.build(reports, toolVersion(), sarifArtifactUri)),
                    StandardCharsets.UTF_8);
            Files.move(tmp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            System.out.println("  SARIF: " + target.toAbsolutePath());
        } catch (Exception e) {
            System.err.println("SARIF 기록 실패 (게이트와 무관): " + e);
            try {
                Files.deleteIfExists(tmp);
                Files.deleteIfExists(target);  // 지난 회차 파일을 이번 결과로 올리지 않게
            } catch (IOException ignored) {
                // 지울 수도 없으면 남겨 둔다. 업로드 단계는 continue-on-error 다
            }
        }
    }

    /**
     * SARIF 위치에 쓸 저장소 상대 경로. GitHub 는 위치가 저장소 파일이기를 기대하고, 업로드 액션은
     * 결과 URI 를 체크아웃 경로(file:)에 맞춰 다루므로 https URL 을 넣으면 스킴이 어긋난다.
     * 대상 URL 은 메시지와 logicalLocations 에 둔다. 기본값은 이 스캔을 돌리는 워크플로 파일이다.
     */
    @Value("${testweave.ci.sarif-artifact-uri:.github/workflows/security-scan.yml}")
    private String sarifArtifactUri;

    /** SARIF 결과 파일 이름. 워크플로의 upload-sarif 단계가 이 경로를 올린다. */
    static final String SARIF_FILE = "testweave.sarif";

    private static String toolVersion() {
        String v = CiScanRunner.class.getPackage().getImplementationVersion();
        return v != null ? v : "dev";
    }

    /** 대상 목록. 파일이 있으면 파일, 없으면 properties. */
    private List<String> resolveTargets() throws IOException {
        Path file = Path.of(targetsFile);
        if (Files.exists(file)) {
            List<String> fromFile = Files.readAllLines(file, StandardCharsets.UTF_8).stream()
                    .map(String::trim)
                    .filter(s -> !s.isEmpty() && !s.startsWith("#"))
                    .toList();
            System.out.printf("대상 목록: %s (%d건)%n", file.toAbsolutePath(), fromFile.size());
            return rejectCredentials(fromFile);
        }
        return rejectCredentials(Arrays.stream(targets.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList());
    }

    /**
     * 자격증명(userinfo)이 든 URL이 있으면 기동을 멈춘다. 그대로 두면 콘솔, 리포트 아티팩트,
     * baseline DB 에 비밀번호가 남는다. 메시지에는 몇 번째 대상인지만 적고 URL은 적지 않는다.
     */
    static List<String> rejectCredentials(List<String> urls) {
        for (int i = 0; i < urls.size(); i++) {
            String userInfo;
            try {
                userInfo = URI.create(urls.get(i)).getRawUserInfo();
            } catch (IllegalArgumentException e) {
                continue;  // 형식 오류는 스캔 단계에서 SsrfGuard 가 사유와 함께 낸다
            }
            if (userInfo != null) {
                throw new IllegalStateException((i + 1) + "번째 대상 URL에 자격증명(userinfo)이 들어 있습니다."
                        + " 대상 URL에는 넣지 않습니다");
            }
        }
        return urls;
    }

    /**
     * GitHub Actions 실행 페이지에 요약을 찍는다.
     *
     * <p>이게 없으면 결과를 보려고 Actions 탭에서 run을 열고 스크롤해서 아티팩트 zip을
     * 받아 풀어서 브라우저로 열어야 한다. 여섯 단계다. 매일 아침에 볼 수 있는 동선이
     * 아니라서 결국 아무도 안 본다.
     */
    private void writeStepSummary(long targets, long rules, long regressions,
                                  long missing, long fixed, long fails, long errors,
                                  long accepted, long expired) {
        String path = System.getenv("GITHUB_STEP_SUMMARY");
        if (path == null || path.isBlank()) {
            // 로컬 실행. 콘솔 출력으로 충분하다. 다만 CI에서 이 줄이 찍히면
            // 환경변수가 하위 프로세스까지 안 내려온 것이므로 원인을 바로 안다.
            System.out.println("  요약: GITHUB_STEP_SUMMARY 미설정, 건너뜀");
            return;
        }
        try {
            Files.writeString(Path.of(path),
                    stepSummaryMarkdown(targets, rules, regressions, missing, fixed, fails, errors,
                            accepted, expired),
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            System.out.println("  요약 기록: " + path);
        } catch (IOException e) {
            // 요약을 못 써도 스캔 결과는 이미 파일에 있다. 여기서 실패로 끌고 가지 않는다.
            System.err.println("STEP_SUMMARY 기록 실패: " + e.getMessage());
        }
    }

    /**
     * 요약 마크다운. 순수 함수라 테스트로 고정한다.
     *
     * <p>처음 쓸 때 표의 인자 순서를 헤더와 다르게 넣어 FAIL 칸에 FIXED 값이 찍혔다.
     * 숫자가 그럴듯해서 눈으로는 안 걸린다. 값을 서로 다르게 준 테스트만 잡는다.
     */
    static String stepSummaryMarkdown(long targets, long rules, long regressions,
                                      long missing, long fixed, long fails, long errors,
                                      long accepted, long expired) {
        String verdict;
        if (regressions > 0 || missing > 0 || errors > 0) {
            verdict = "조치 필요";
        } else if (expired > 0) {
            // 수용 기한이 지났다. 다시 보기로 한 날이 왔는데 아무도 안 봤다는 뜻이라
            // 단순 미충족보다 먼저 쓴다. 기한이 있는 수용만 수용이다.
            verdict = "수용 기한 만료 " + expired + "건";
        } else if (fails > 0) {
            // 회귀는 아니지만 계속 미충족인 상태. 게이트는 통과시키되 "이상 없음"이라고
            // 쓰지는 않는다. 8건이 깨진 채로 초록불을 보는 것이 무감각을 만든다.
            verdict = "미충족 " + fails + "건";
        } else if (accepted > 0) {
            // 조치할 것은 없지만 수용분이 있다. 이것까지 "이상 없음"으로 뭉치면
            // 수용해 둔 항목이 시야에서 사라진다.
            verdict = "이상 없음 (수용 " + accepted + "건)";
        } else {
            verdict = "이상 없음";
        }
        return """
                ## TestWeave %s

                | 대상 | 규칙 | REGRESSION | MISSING | 미충족 | 수용 | 수용만료 | FIXED | 오류 |
                |---:|---:|---:|---:|---:|---:|---:|---:|---:|
                | %d | %d | %d | %d | %d | %d | %d | %d | %d |

                REGRESSION = 직전 PASS에서 이번 FAIL. MISSING = 직전엔 쟀는데 이번 결과에 없음(대상 불통 신호).
                미충족 = 지금 조치가 필요한 FAIL(기한 내 수용분 제외). 수용만료 = 다시 보기로 한 날이 지난 항목.
                자세한 내용은 아래 `scan-report` 아티팩트.
                """.formatted(verdict, targets, rules, regressions, missing, fails, accepted,
                        expired, fixed, errors);
    }

    /** 표시용 호스트. 못 읽으면 URL 을 쓰되 토큰과 userinfo 는 가린다. */
    private static String hostOf(String url) {
        try {
            String host = URI.create(url).getHost();
            return host != null ? host : UrlRedactor.redact(url);
        } catch (Exception e) {
            return UrlRedactor.redact(url);
        }
    }
}
