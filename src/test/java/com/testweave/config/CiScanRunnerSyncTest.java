package com.testweave.config;

import com.testweave.check.CheckOutcome;
import com.testweave.check.SecurityCheck;
import com.testweave.domain.SecurityTarget;
import com.testweave.report.ReportService;
import com.testweave.repository.ScanResultRepository;
import com.testweave.repository.SecurityTargetRepository;
import com.testweave.scan.AcceptanceRegistry;
import com.testweave.service.ScanService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CI 대상 동기화. baseline DB 를 이어 쓰는 CI 에서 check-types 를 바꾸면 기존 대상에도
 * 반영돼야 한다. 예전에는 새 대상을 만들 때만 설정을 읽어 BROWSER 를 더해도 안 돌았다.
 */
@DataJpaTest
class CiScanRunnerSyncTest {

    @Autowired
    SecurityTargetRepository targetRepo;
    @Autowired
    ScanResultRepository resultRepo;

    private record StubCheck(String type) implements SecurityCheck {
        @Override
        public List<CheckOutcome> run(SecurityTarget target) {
            return List.of();
        }
    }

    private CiScanRunner runner(String checkTypes) {
        AcceptanceRegistry acc = new AcceptanceRegistry();
        acc.configure(List.of(), 365);
        ScanService svc = new ScanService(targetRepo, resultRepo,
                List.of(new StubCheck("HEADER"), new StubCheck("TLS"), new StubCheck("BROWSER")), acc);
        CiScanRunner r = new CiScanRunner(targetRepo, svc, new ReportService(), acc);
        ReflectionTestUtils.setField(r, "checkTypes", checkTypes);
        return r;
    }

    @Test
    void 기존_대상의_점검_모듈을_설정에_맞춘다() {
        SecurityTarget before = targetRepo.save(new SecurityTarget("a", "https://a.example", "HEADER,TLS"));

        SecurityTarget after = runner("HEADER,TLS,BROWSER").syncTarget("https://a.example");

        assertEquals(before.getId(), after.getId(), "id 가 바뀌면 baseline 이력이 끊긴다");
        assertEquals("HEADER,TLS,BROWSER", targetRepo.findById(before.getId()).orElseThrow().getCheckTypes());
    }

    @Test
    void 새_대상은_정규화한_목록으로_만든다() {
        SecurityTarget t = runner("header, tls").syncTarget("https://b.example");
        assertEquals("HEADER,TLS", t.getCheckTypes());
    }

    @Test
    void 설정에_모르는_모듈이_있으면_실패한다() {
        assertThrows(IllegalArgumentException.class, () -> runner("HEADER,HEAER").syncTarget("https://c.example"));
    }

    @Test
    void 자격증명이_든_대상_URL은_기동을_멈춘다() {
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> CiScanRunner.rejectCredentials(List.of("https://ok.example", "https://u:secret@x.example")));
        assertTrue(ex.getMessage().startsWith("2번째"), ex.getMessage());
        assertFalse(ex.getMessage().contains("secret"), ex.getMessage());
    }
}
