package com.testweave.check;

import com.testweave.domain.SecurityTarget;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import java.io.File;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 로컬 TLS 서버와 실제 핸드셰이크를 해서 TlsCheck 의 판정을 본다.
 *
 * <p>인증서는 테스트가 돌 때 JDK 의 keytool 로 만든다. 저장소에 키스토어를 넣어 두면 그 인증서가
 * 만료되는 날 테스트가 깨지고, 만료 임박 판정도 날짜에 따라 바뀐다. 매번 만들면 유효기간을
 * 테스트가 정한다.
 *
 * <p>확인하는 것: 정상 인증서는 프로토콜 버전과 만료 규칙이 PASS, 호스트 이름이 다른 인증서는
 * "TLS 연결" FAIL(호스트 검증이 실제로 켜져 있는지), 유효기간이 짧은 인증서는 "인증서 만료" FAIL.
 * TLS 1.0/1.1 서버는 만들지 않는다. 최근 JDK 는 java.security 에서 두 버전을 꺼 두어
 * 서버 쪽에서 협상 자체가 안 된다.
 */
class TlsHandshakeTest {

    private static final char[] PASS = "changeit".toCharArray();
    private static Path dir;
    private static Path good;
    private static Path wrongHost;
    private static Path shortLived;

    @BeforeAll
    static void makeCertificates() throws Exception {
        dir = Files.createTempDirectory("tw-tls");
        good = keystore("good", "san=dns:localhost,ip:127.0.0.1", 90);
        wrongHost = keystore("wrong", "san=dns:other.example.com", 90);
        shortLived = keystore("short", "san=dns:localhost,ip:127.0.0.1", 5);
    }

    @AfterAll
    static void cleanUp() throws Exception {
        if (dir == null) {
            return;
        }
        // 이 테스트가 만든 임시 폴더 하나만 비운다. 하위 폴더는 만들지 않는다
        try (var files = Files.list(dir)) {
            for (Path p : files.toList()) {
                Files.deleteIfExists(p);
            }
        }
        Files.deleteIfExists(dir);
    }

    @Test
    void validCertificate_passesProtocolAndExpiry() throws Exception {
        Map<String, CheckOutcome> out = scan(good, "localhost");
        assertEquals("PASS", out.get("TLS 프로토콜 버전").status(), out.toString());
        assertTrue(out.get("TLS 프로토콜 버전").detail().startsWith("TLSv1."), out.toString());
        assertEquals("PASS", out.get("인증서 만료").status(), out.toString());
    }

    @Test
    void ipLiteralTarget_handshakesWithoutSni() throws Exception {
        // IP 로 부를 때 SNI 를 안 넣는 분기. 인증서의 IP SAN 으로 호스트 검증이 통과해야 한다
        Map<String, CheckOutcome> out = scan(good, "127.0.0.1");
        assertEquals("PASS", out.get("TLS 프로토콜 버전").status(), out.toString());
    }

    @Test
    void hostnameMismatch_failsConnect() throws Exception {
        // 체인은 신뢰하는데 이름이 다르다. 호스트 검증을 빼면 이 테스트가 PASS 로 바뀐다
        Map<String, CheckOutcome> out = scan(wrongHost, "localhost");
        assertEquals("FAIL", out.get(CheckOutcome.RULE_TLS_CONNECT).status(), out.toString());
        assertEquals(1, out.size(), out.toString());
    }

    @Test
    void shortLivedCertificate_failsExpiry() throws Exception {
        Map<String, CheckOutcome> out = scan(shortLived, "localhost");
        assertEquals("FAIL", out.get("인증서 만료").status(), out.toString());
    }

    /** keystore 로 서버를 띄우고, 같은 인증서를 신뢰하는 클라이언트로 TlsCheck 를 돌린다. */
    private static Map<String, CheckOutcome> scan(Path keystore, String host) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            ks.load(in, PASS);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASS);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext server = SSLContext.getInstance("TLS");
        server.init(kmf.getKeyManagers(), null, null);
        SSLContext client = SSLContext.getInstance("TLS");
        client.init(null, tmf.getTrustManagers(), null);

        // 클라이언트(TlsCheck)는 InetSocketAddress(host) 로 첫 주소에 붙는다. 서버도 같은 주소에 띄운다.
        // 루프백을 따로 고르면 IPv6 를 먼저 푸는 환경에서 localhost 가 ::1 로, 서버는 127.0.0.1 로 갈린다
        InetAddress bind = InetAddress.getByName(host);
        assertTrue(bind.isLoopbackAddress(), host + " 가 루프백이 아니다: " + bind);
        try (SSLServerSocket ss = (SSLServerSocket) server.getServerSocketFactory()
                .createServerSocket(0, 1, bind)) {
            Thread t = new Thread(() -> {
                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    s.setSoTimeout(10000);
                    s.startHandshake();
                } catch (Exception ignored) {
                    // 호스트 불일치 사례에서는 클라이언트가 끊는다. 서버 쪽 실패는 보지 않는다
                }
            });
            t.setDaemon(true);
            t.start();

            ScanPolicy policy = new ScanPolicy();
            ReflectionTestUtils.setField(policy, "allowPrivate", true);  // 루프백 허용
            SSLSocketFactory factory = client.getSocketFactory();
            TlsCheck check = new TlsCheck(policy, factory);
            List<CheckOutcome> outcomes = check.run(
                    new SecurityTarget("local", "https://" + host + ":" + ss.getLocalPort() + "/", "TLS"));
            ss.close();  // 클라이언트가 붙지 못했으면 accept 가 여기서 풀린다
            t.join(15000);
            return outcomes.stream().collect(Collectors.toMap(CheckOutcome::rule, o -> o));
        }
    }

    private static Path keystore(String name, String ext, int validityDays) throws Exception {
        Path ks = dir.resolve(name + ".p12");
        String exe = System.getProperty("os.name").toLowerCase().contains("win") ? "keytool.exe" : "keytool";
        Path keytool = Path.of(System.getProperty("java.home"), "bin", exe);
        List<String> cmd = new ArrayList<>(List.of(keytool.toString(),
                "-genkeypair", "-alias", "tw", "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=testweave-local", "-ext", ext, "-validity", String.valueOf(validityDays),
                "-storetype", "PKCS12", "-keystore", ks.toString(),
                "-storepass", new String(PASS), "-keypass", new String(PASS), "-noprompt"));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.to(new File(dir.toFile(), name + ".log"))).start();
        if (!p.waitFor(60, TimeUnit.SECONDS)) {
            p.destroyForcibly().waitFor(10, TimeUnit.SECONDS);  // 임시 파일을 잡고 있지 않게
            throw new AssertionError("keytool 시간 초과");
        }
        Path log = dir.resolve(name + ".log");
        // keytool 은 콘솔 코드페이지로 쓴다(윈도우는 cp949). 진단용이라 깨져도 되게 바이트로 읽는다
        String output = new String(Files.readAllBytes(log), java.nio.charset.StandardCharsets.ISO_8859_1);
        Files.deleteIfExists(log);
        assertEquals(0, p.exitValue(), "keytool 실패: " + output);
        return ks;
    }
}
