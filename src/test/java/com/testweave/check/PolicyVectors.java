package com.testweave.check;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** src/test/resources/policy-vectors 의 탭 구분 표를 읽는다. # 줄과 빈 줄은 건너뛴다. */
final class PolicyVectors {

    private PolicyVectors() {
    }

    static List<String[]> read(String name) throws IOException {
        try (InputStream in = PolicyVectors.class.getResourceAsStream("/policy-vectors/" + name)) {
            if (in == null) {
                throw new IOException("표 파일 없음: " + name);
            }
            List<String[]> rows = new ArrayList<>();
            for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\r?\n")) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                rows.add(line.split("\t", -1));
            }
            return rows;
        }
    }
}
