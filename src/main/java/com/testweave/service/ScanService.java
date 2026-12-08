package com.testweave.service;

import com.testweave.check.CheckOutcome;
import com.testweave.check.SecurityCheck;
import com.testweave.domain.ScanResult;
import com.testweave.domain.SecurityTarget;
import com.testweave.exception.TargetNotFoundException;
import com.testweave.repository.ScanResultRepository;
import com.testweave.repository.SecurityTargetRepository;
import com.testweave.scan.Acceptance;
import com.testweave.scan.AcceptanceRegistry;
import com.testweave.scan.Regression;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Collectors;

/** 대상을 스캔하고, 직전 결과 대비 회귀를 계산해 새 결과를 저장한다. */
@Service
public class ScanService {

    private final SecurityTargetRepository targetRepo;
    private final ScanResultRepository resultRepo;
    private final Map<String, SecurityCheck> checks;
    private final AcceptanceRegistry acceptances;

    public ScanService(SecurityTargetRepository targetRepo,
                       ScanResultRepository resultRepo,
                       List<SecurityCheck> checkList,
                       AcceptanceRegistry acceptances) {
        this.targetRepo = targetRepo;
        this.resultRepo = resultRepo;
        this.acceptances = acceptances;
        this.checks = checkList.stream()
                .collect(Collectors.toMap(SecurityCheck::type, Function.identity()));
    }

    @Transactional
    public List<Regression> scan(Long targetId) {
        SecurityTarget target = targetRepo.findById(targetId)
                .orElseThrow(() -> new TargetNotFoundException(targetId));

        // 모듈 목록부터 확정한다. 모르는 이름을 건너뛰면 결과 0건인 스캔이 "이상 없음"으로 끝난다.
        List<SecurityCheck> selected = resolveChecks(target.getCheckTypes());

        // 이력은 한 번만 읽고 baseline 과 직전 회차 키를 같은 목록에서 만든다. 따로 읽으면
        // 그 사이 다른 스캔이 커밋됐을 때 두 값이 서로 다른 회차를 가리킨다.
        List<ScanResult> history = resultRepo.findByTargetIdOrderByScannedAtDescIdDesc(targetId);

        // 직전 스캔의 (checkType,rule)별 상태 = baseline (새 결과 저장 전에 먼저 읽는다)
        Map<String, String> baseline = latestStatusByKey(history);

        // 직전 회차에 어떤 규칙이 있었는지. 소멸 판정의 기준이 된다.
        Set<String> previousKeys = keysOfLastScan(history);

        String scanId = UUID.randomUUID().toString();
        List<Regression> regressions = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (SecurityCheck check : selected) {
            for (CheckOutcome o : check.run(target)) {
                ScanResult row = new ScanResult(target, check.type(), o.rule(), o.status(), o.detail());
                row.setScanId(scanId);
                resultRepo.save(row);
                String k = key(check.type(), o.rule());
                seen.add(k);
                String prev = baseline.get(k);
                regressions.add(new Regression(check.type(), o.rule(), prev, o.status(), verdict(prev, o.status()))
                        .withDetail(o.detail()));
            }
        }

        // baseline에 있었는데 이번 결과에 없는 규칙 = 규칙 소멸.
        //
        // 이번 outcome만 순회하면 이 경우가 판정에서 통째로 빠진다. 그런데 가장 심각한 사고가
        // 정확히 이 모양으로 나타난다. 대상이 다운되면 HeaderCheck가 예외를 "HTTP 연결" FAIL
        // 한 행으로 흡수하므로, 원래 있던 헤더 규칙 5개가 결과에서 사라지고 새 규칙 하나가
        // NEW로 붙는다. REGRESSION은 0이고 예외도 안 새서 CI가 초록불로 통과한다.
        // 즉 "전부 정상"과 "사이트가 죽었다"가 같은 모양으로 보인다.
        //
        // 소멸을 REGRESSION에 합치지 않고 MISSING으로 따로 두는 이유: PASS에서 FAIL(후퇴)과
        // 규칙이 사라진 것(관측 불가)은 조치가 다르다. 전자는 설정을 되돌리는 문제고
        // 후자는 먼저 왜 못 쟀는지를 봐야 한다.
        //
        // 기준은 "직전 회차에 있었는가"다. "과거 언젠가 있었는가"로 잡으면 오래전에 이름이
        // 바뀌어 폐기된 규칙이 영원히 소멸로 남는다(실측: 규칙명에 만료 일수를 박던 시절의
        // 행 13개가 매 실행마다 소멸로 잡혀 게이트를 계속 실패시켰다).
        for (Map.Entry<String, String> e : baseline.entrySet()) {
            if (seen.contains(e.getKey()) || !previousKeys.contains(e.getKey())) {
                continue;
            }
            String[] parts = e.getKey().split("\\|", 2);
            String checkType = parts[0];
            String rule = parts.length > 1 ? parts[1] : "";
            regressions.add(new Regression(checkType, rule, e.getValue(), MISSING, MISSING));
        }
        return applyAcceptances(target.getUrl(), regressions);
    }

    /**
     * 위험 수용 등록부를 판정에 입힌다.
     *
     * <p>판정 자체는 건드리지 않는다. FAIL은 수용해도 FAIL이다. 바뀌는 것은 "지금 조치해야
     * 하는가"뿐이고, 그래서 수용은 회귀나 소멸에는 적용되지 않는다. 그쪽은 상태가 바뀐 것이라
     * 수용의 전제("지금 상태를 알고 있다")가 이미 깨졌다.
     */
    private List<Regression> applyAcceptances(String url, List<Regression> rows) {
        LocalDate today = LocalDate.now();
        List<Regression> out = new ArrayList<>(rows.size());
        for (Regression r : rows) {
            Acceptance a = acceptances.decide(url, r, today);
            out.add(a == null ? r : r.withAcceptance(a));
        }
        return out;
    }

    /** 직전엔 있었는데 이번 스캔에서 사라진 규칙. current 상태이자 verdict로 함께 쓴다. */
    public static final String MISSING = "MISSING";

    /**
     * baseline 키 = checkType|rule 복합키.
     * rule명만으로 키를 잡으면 서로 다른 체크가 같은 rule명(예: HeaderCheck·CookieCheck의
     * 연결 실패 "HTTP 연결")을 낼 때 충돌해 회귀 판정·집계가 뒤섞인다.
     */
    private static String key(String checkType, String rule) {
        return checkType + "|" + rule;
    }

    /**
     * 직전 회차에 실제로 측정된 규칙 키. scanId가 없는 옛 행은 회차를 알 수 없으므로 뺀다.
     */
    Set<String> keysOfLastScan(Long targetId) {
        return keysOfLastScan(resultRepo.findByTargetIdOrderByScannedAtDescIdDesc(targetId));
    }

    private static Set<String> keysOfLastScan(List<ScanResult> history) {
        String lastScanId = null;
        Set<String> keys = new HashSet<>();
        // 최신순 정렬이므로 첫 행의 scanId가 직전 회차다.
        for (ScanResult r : history) {
            if (r.getScanId() == null) {
                continue;
            }
            if (lastScanId == null) {
                lastScanId = r.getScanId();
            }
            if (lastScanId.equals(r.getScanId())) {
                keys.add(key(r.getCheckType(), r.getRule()));
            }
        }
        return keys;
    }

    Map<String, String> latestStatusByKey(Long targetId) {
        return latestStatusByKey(resultRepo.findByTargetIdOrderByScannedAtDescIdDesc(targetId));
    }

    private static Map<String, String> latestStatusByKey(List<ScanResult> history) {
        Map<String, String> latest = new HashMap<>();
        // 최신순(동시각이면 id 내림차순) 정렬이므로 각 키의 첫 등장(=가장 최근) 상태만 취한다
        for (ScanResult r : history) {
            latest.putIfAbsent(key(r.getCheckType(), r.getRule()), r.getStatus());
        }
        return latest;
    }

    /** 등록된 모듈 이름. */
    public Set<String> knownCheckTypes() {
        return new TreeSet<>(checks.keySet());
    }

    /**
     * 콤마 구분 모듈 목록을 정규화한다(공백 제거, 대문자, 중복 제거, 순서 유지).
     * 모르는 이름이 있거나 남는 것이 없으면 IllegalArgumentException.
     *
     * <p>예전에는 모르는 이름을 조용히 건너뛰었다. {@code header} 나 {@code TSL} 처럼 오타가
     * 나면 그 모듈은 한 번도 안 돌고, 전부 틀리면 결과 0건으로 FAIL 0, ERROR 0 이 나왔다.
     */
    public String normalizeCheckTypes(String raw) {
        return resolveChecks(raw).stream().map(SecurityCheck::type).collect(Collectors.joining(","));
    }

    private List<SecurityCheck> resolveChecks(String raw) {
        Set<String> names = new LinkedHashSet<>();
        for (String t : (raw == null ? "" : raw).split(",")) {
            String name = t.trim().toUpperCase(Locale.ROOT);
            if (!name.isEmpty()) {
                names.add(name);
            }
        }
        if (names.isEmpty()) {
            throw new IllegalArgumentException("점검 모듈이 비어 있습니다. 사용 가능: " + knownCheckTypes());
        }
        List<SecurityCheck> out = new ArrayList<>();
        List<String> unknown = new ArrayList<>();
        for (String n : names) {
            SecurityCheck c = checks.get(n);
            if (c == null) {
                unknown.add(n);
            } else {
                out.add(c);
            }
        }
        if (!unknown.isEmpty()) {
            throw new IllegalArgumentException("알 수 없는 점검 모듈 " + unknown + ". 사용 가능: " + knownCheckTypes());
        }
        return out;
    }

    /** 회귀 판정 (순수 함수 — 단위 테스트 대상). */
    static String verdict(String previous, String current) {
        if (previous == null) {
            return "NEW";
        }
        if ("PASS".equals(previous) && "FAIL".equals(current)) {
            return "REGRESSION";
        }
        if ("FAIL".equals(previous) && "PASS".equals(current)) {
            return "FIXED";
        }
        return "SAME";
    }
}
