package com.testweave.report;

import com.testweave.check.UrlRedactor;
import com.testweave.scan.Regression;

import java.util.List;

/**
 * 리포트 렌더링 단위 — 대상 하나의 스캔 결과 묶음.
 * error가 있으면 스캔 자체가 실패한 대상(네트워크 오류 등)이다.
 */
public record TargetReport(String name, String url, List<Regression> regressions, String error) {

    /**
     * url 과 error 는 HTML 리포트와 SARIF 에 그대로 찍힌다. 둘 다 여기서 가린다.
     * 수용 등록부 매칭은 이 값이 아니라 대상의 원래 URL 로 하므로 가려도 판정은 그대로다.
     */
    public TargetReport {
        name = UrlRedactor.redact(name);  // 형식이 틀린 URL 이면 hostOf 가 URL 을 그대로 이름으로 쓴다
        url = UrlRedactor.redact(url);
        error = UrlRedactor.redact(error);
    }

    public boolean hasError() {
        return error != null;
    }

    /**
     * 스캔이 제대로 안 된 대상. 예외로 통째로 실패했거나, 규칙 중 하나라도 측정 실패
     * (연결 실패, 정책 차단 등)인 경우다. 게이트와 요약의 "오류"가 이 값을 센다.
     */
    public boolean scanFailed() {
        return hasError() || regressions.stream().anyMatch(Regression::measurementError);
    }

    public long countVerdict(String verdict) {
        return regressions.stream().filter(r -> verdict.equals(r.verdict())).count();
    }

    /**
     * 조치가 필요한 미충족 수. 기한 내 수용은 빠지고, 기한이 지난 수용은 다시 들어온다.
     *
     * <p>수용분을 여기서 빼는 것이 이 기능의 전부다. 고칠 방법이 없는 항목이 매일 같은
     * 숫자로 경고에 남으면 사람은 경고 자체를 안 보게 되고, 그때 진짜 회귀가 같은 화면에
     * 섞여 들어온다.
     */
    public long countFail() {
        return regressions.stream().filter(Regression::actionableFail).count();
    }

    /** 기한 내 수용 중인 미충족 수. 0이 아니면 리포트에 사유와 남은 기간이 함께 나온다. */
    public long countAccepted() {
        return regressions.stream().filter(Regression::accepted).count();
    }

    /** 기한이 지나 미충족으로 되돌아온 수. 조치 기한을 넘겼다는 신호다. */
    public long countExpired() {
        return regressions.stream().filter(Regression::acceptanceExpired).count();
    }

    /** 기한이 코앞인 수용. 만료되고 나서 아는 것보다 미리 아는 편이 낫다. */
    public long countDueSoon() {
        return regressions.stream().filter(r -> r.acceptance() != null && r.acceptance().dueSoon()).count();
    }

    /** 수용해 뒀는데 회귀나 소멸이 나서 수용이 무효가 된 수. */
    public long countAcceptanceRejected() {
        return regressions.stream().filter(Regression::acceptanceRejected).count();
    }

    /** 직전엔 있었는데 이번 스캔에서 사라진 규칙 수. 대상 불통 신호라 게이트가 이 값을 본다. */
    public long countMissing() {
        return countVerdict("MISSING");
    }
}
