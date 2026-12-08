package com.testweave.check;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 본체 SsrfGuard 와 브라우저 점검기(probe.py)가 같은 주소를 같게 판정하는지.
 * 표는 src/test/resources/policy-vectors/address-policy.tsv 이고 test_probe.py 도 같은 파일을 읽는다.
 * 두 쪽이 갈리면 같은 대상이 HEADER 에서는 돌고 BROWSER 에서는 막히거나 그 반대가 된다.
 */
class SsrfGuardParityTest {

    @Test
    void addressPolicyMatchesSharedTable() throws Exception {
        List<String[]> rows = PolicyVectors.read("address-policy.tsv");
        assertTrue(rows.size() >= 20, "표가 비었다");
        for (String[] r : rows) {
            InetAddress addr = InetAddress.getByName(r[0]);  // 리터럴이라 DNS 조회 없음
            assertEquals(Boolean.parseBoolean(r[1]), SsrfGuard.isBlockedAddress(addr, false), r[0] + " 기본");
            assertEquals(Boolean.parseBoolean(r[2]), SsrfGuard.isBlockedAddress(addr, true), r[0] + " 사설 허용");
        }
    }
}
