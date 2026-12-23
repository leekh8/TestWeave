# TestWeave: Web Security Regression Scanner

[![Tests](https://github.com/leekh8/TestWeave/actions/workflows/test.yml/badge.svg)](https://github.com/leekh8/TestWeave/actions/workflows/test.yml)

> 웹, API의 보안 설정(응답 헤더, TLS, 쿠키 플래그)을 점검하고 **직전 결과(baseline)와 비교해 "회귀"** 를 찾는 도구.

## Why

배포를 거듭하면 보안 설정이 알림 없이 빠지는 경우가 있다. 어제까지 있던 `HSTS`가 빠지거나, 쿠키의 `Secure` 플래그가 사라지거나, 인증서 만료가 다가온다. 한 번 실행하는 스캐너는 "지금 상태"만 보여 주고 **"지난번보다 나빠졌다"** 는 알려 주지 않는다.

TestWeave는 대상별 점검 결과를 저장하고, 스캔할 때마다 직전 결과와 비교해 **`REGRESSION`(PASS→FAIL, 후퇴) / `FIXED`(FAIL→PASS, 개선) / `NEW` / `SAME`** 으로 판정한다. 정기 실행(예: GitHub Actions 스케줄)과 함께 쓰면 보안 설정이 나빠진 것을 배포 직후 알 수 있다.

## Status

🟢 **MVP + 정기 회귀 동작**. 2026-06-30 보안 회귀 스캐너로 방향 전환, 2026-07-02 HTML 리포트, `ci` 프로파일, GitHub Actions 스케줄 스캔까지 구현 완료. 아래 "구현됨"은 코드에 실제로 구현된 것, "로드맵"은 아직 구현하지 않은 것이다.

## Features

**구현됨 (MVP):**
- **점검 대상 관리**: `SecurityTarget`(name/url/checkTypes) 등록, 조회 (`GET/POST /api/targets`)
- **보안 점검 모듈** (`SecurityCheck` 인터페이스. 구현체를 추가하면 새 모듈로 자동 인식)
  - `HeaderCheck`: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy. **헤더 존재와 값의 기준 충족까지 검증**. HSTS `max-age≥1년`(디렉티브 단위로 파싱, **https 응답에서만 인정**), X-Frame-Options ∈ {DENY,SAMEORIGIN}(값이 다른 헤더가 여럿이면 FAIL), CSP는 디렉티브와 소스 토큰으로 나눠 `'unsafe-inline'`과 와일드카드 스크립트 출처(`*`, `https:`, `http:`, `data:`, `https://*`)를 거부하고 **`default-src`나 `script-src`가 없으면 FAIL**(frame-ancestors만 있는 CSP는 스크립트를 막지 못한다). 같은 디렉티브에 nonce나 해시가 있으면 `'unsafe-inline'`은 브라우저가 무시하므로 FAIL로 보지 않고, 스크립트 디렉티브에 `'strict-dynamic'`이 있으면 호스트, 스킴 출처도 무시한다(CSP Level 3). 값이 빈 `'nonce-'`처럼 문법에 맞지 않는 nonce는 인정하지 않고, `script-src-elem`이 있으면 그것도 본다. CSP 헤더가 여럿이거나 쉼표로 이은 정책이 여럿이면 브라우저가 모두 적용하므로 하나라도 기준을 채우면 PASS. Referrer-Policy는 브라우저처럼 **알아듣는 마지막 토큰**을 적용 값으로 보고 `unsafe-url`이면 FAIL(헤더가 여럿이면 한 목록으로 이어 해석), X-Content-Type-Options `nosniff`
  - `CookieCheck`: `Set-Cookie`의 Secure / HttpOnly / SameSite 플래그 (속성 토큰 파싱. 값 속 문자열 오탐 방지). **`SameSite=None`이면 `Secure` 필수**로 검증. SameSite는 브라우저처럼 마지막 값을 쓰고 Strict/Lax/None 외의 값은 FAIL. **리다이렉트 홉의 쿠키도 점검**(302 응답에 세션 쿠키를 싣는 로그인 흐름). 이름이 같은 쿠키가 경로나 도메인만 달라 여럿이면 규칙명에 `(path=...)`를 붙여 회귀 키 중복 방지. **이름 접두사 규칙**: `__Secure-`는 Secure, `__Host-`는 Secure와 `Path=/`와 Domain 없음이 필수. 어기면 브라우저가 쿠키를 저장하지 않으므로 FAIL. 그 쿠키를 보낸 홉이 https가 아니어도 FAIL(평문 응답의 Secure 쿠키는 브라우저가 버린다). 접두사가 있는 쿠키에만 규칙을 만들어 기존 대상에 NEW가 늘지 않는다
  - `TlsCheck`: HTTPS 사용 여부, **호스트네임(SAN/CN) 검증**, **협상 프로토콜 버전 검증(TLS 1.2 미만 FAIL)**, 서버 인증서 만료 임박(임계 14일을 날짜가 아니라 시각으로 비교, 규칙명 고정 → PASS→FAIL 회귀 추적). IP 리터럴 대상에는 SNI를 보내지 않음
  - `CorsCheck`(`CORS`, 선택): 요청 `Origin`을 존재하지 않는 출처(`https://testweave-cors-probe.invalid`)와 `null`로 바꿔 두 번 보내고, 서버가 그 값을 `Access-Control-Allow-Origin`에 그대로 돌려주면서 `Access-Control-Allow-Credentials: true`도 주면 FAIL. 두 헤더 모두 브라우저처럼 정확히 한 줄이고 값이 글자 그대로 같을 때만 허용으로 본다(`TRUE`나 중복 헤더는 브라우저가 거부). 이 조합이면 다른 사이트가 로그인한 사용자의 응답을 읽을 수 있다. 자격증명 없이 돌려주기만 하는 것은 `*`와 같은 효과라 PASS로 두고 detail에 적는다. 나중에 자격증명 허용이 붙으면 PASS→FAIL 회귀로 잡힌다. GET 요청 2개만 보내고 리다이렉트는 SSRF 검증을 거친다. 판정은 최종 응답 기준이라 리다이렉트됐으면 detail에 최종 URL을 적는다. 요청에 붙일 수 있는 헤더는 `Origin` 하나로 막아 두었다(모든 홉에 같이 가므로 자격증명 헤더가 다른 출처로 새지 않게). 기본 CI 모듈 목록에는 넣지 않았다(`testweave.ci.check-types`에 `CORS`를 더해 켠다)
  - `SsrfGuard` + `SafeHttpFetcher`: fetch 전에 대상 URL을 검증해 **내부/사설/링크로컬 주소(루프백, 10/8, 172.16/12, 192.168/16, 100.64/10, IPv6 fc00::/7, 메타데이터 169.254.169.254와 fd00:ec2::254)를 차단** (스캐너 자체 SSRF 방어). IPv4를 담은 IPv6 형식(NAT64 `64:ff9b::/96`, 6to4, IPv4 호환)은 안의 IPv4로 다시 판정. 자격증명(userinfo)이 든 URL은 거부. **리다이렉트도 직접 따라가며 매 홉을 재검증**. 공개 URL이 302로 내부 주소를 가리키는 우회 차단. *남은 위험: DNS 리바인딩*
- **API 인증(HTTP Basic)**: 대상 등록, 스캔 등 모든 엔드포인트에 인증 적용(Spring Security). 자격 미지정 시 기동 로그에 임의 비밀번호 출력(하드코딩 없음), 운영은 `SPRING_SECURITY_USER_*` 환경변수 주입. **H2 콘솔은 기본 프로파일에서 off**. `dev` 프로파일에서만 켜지며 그때도 인증 필요
- **CSRF**: 브라우저가 보낸 쓰기 요청(`Origin` 또는 `Sec-Fetch-*` 헤더가 있는 POST 등)에 CSRF 토큰 요구. Basic 자격을 기억한 브라우저가 다른 사이트의 폼으로 스캔을 실행하는 공격 차단. curl 같은 API 클라이언트는 그 헤더를 보내지 않으므로 기존대로 사용
- **입력 검증**: 대상 등록 시 `url`/`checkTypes` 누락, 비-http(s) URL, 자격증명이 든 URL, **모르는 점검 모듈 이름**(`HEAER` 같은 오타)을 저장 전 **400으로 반려**(`@Valid`), 존재하지 않는 대상은 **404**. 5xx 응답 없음. 모듈 이름은 대소문자와 공백을 정리해 저장
- **회귀 판정**: 스캔 결과를 직전 baseline과 비교해 `NEW/REGRESSION/FIXED/SAME` 판정 (`POST /api/targets/{id}/scan`)
- **HTML 리포트**: `REGRESSION` 강조 리포트 (`POST /api/targets/{id}/report`, ci 모드는 `reports/scan-report.html` 파일 생성)
- **정기 회귀 (GitHub Actions)**: `ci` 프로파일은 서버 없이 스캔→리포트 파일→종료. baseline은 H2 파일 DB를 actions/cache로 실행 사이에 유지. 매일 06:20 KST 스케줄, `REGRESSION`이나 스캔 오류가 있으면 워크플로우 실패 → GitHub 기본 알림. `FAIL_ON=fail`로 두면 회귀가 아닌 **상시 FAIL**(신규 대상이 첫날부터 미충족 등)도 빌드 실패로 처리
  - **스캔 오류**는 예외로 스캔이 중단된 대상과 **측정 실패 행**(`HTTP 연결`, `TLS 연결`, `SSRF 차단`, 브라우저 결과 부재)이 있는 대상을 함께 집계. 대상이 이틀 연속 연결에 실패하면 둘째 날은 연결 실패가 `SAME`이고 `MISSING`도 0이라, 회귀만 보면 워크플로우가 성공으로 끝나기 때문. 측정 실패는 수용 등록부로도 제외 불가
  - `testweave.ci.check-types`를 바꾸면 baseline DB에 이미 있는 대상에도 반영(대상 id와 이력은 유지). 모듈을 빼면 그 모듈의 규칙은 다음 회차에 `MISSING`으로 한 번 표시. 모르는 모듈 이름이 있으면 그 대상은 스캔 오류
- **위험 수용 등록부**: 고칠 수 없는 항목을 사유, 기한과 함께 `exceptions.txt`에 등록하면 기한까지 미충족 집계에서 제외. **회귀와 소멸은 수용 불가.** 만료되면 자동으로 미충족 복귀 + 별도 판정. 아래 절 참고
- **데모 실행**: `demo` 프로파일로 실행하면 샘플 대상을 스캔해 회귀 판정을 콘솔에 출력

**실제로 쓰려면:**

```bash
# 1) 대상 목록을 만든다 (targets.local.txt 는 gitignore 대상)
cp targets.sample.txt targets.local.txt

# 2) 공개 자산만 점검 (기본)
./gradlew bootRun --args='--spring.profiles.active=ci'

# 3) 사내 자산까지 점검
./gradlew bootRun --args='--spring.profiles.active=ci --testweave.allow-private=true'
```

대상 목록을 `application-ci.properties`가 아니라 파일에 두는 이유는 이 저장소가 공개라
업무 대상 URL을 커밋할 수 없기 때문이다. 저장소에는 `targets.sample.txt`만 남는다.

`testweave.allow-private`는 기본 `false`다. 켜면 이 프로세스가 내부망으로 요청을 대신
보내는 프록시가 되므로, 자기 자산을 아는 사람이 자기 환경에서만 켜는 설정으로 둔다.
**켜도 링크로컬(169.254/16)은 차단한다.** 클라우드 메타데이터 엔드포인트가 이 범위에 있고,
이 엔드포인트는 내부 자산 점검과 무관하면서 인스턴스 자격증명을 노출한다. 켜져 있으면 기동할 때마다
경고가 뜬다.

결과는 GitHub Actions 실행 페이지 상단에 요약 표로 나온다. 자세한 내용은
`scan-report` 아티팩트에 있다.

**로드맵:**
- [ ] `AuthCheck`: 보호 엔드포인트가 무인증 요청에 401/403을 반환하는지 점검(인가 회귀)
- [ ] Slack 알림 (현재는 워크플로우 실패 → GitHub 기본 알림)
- [ ] 운영 DB(PostgreSQL) 프로파일 분리 + 서버 상시 배포
- [ ] OWASP ZAP(DAST) 연동으로 실제 취약점 스캔까지 확장

## Security 탭 연동 (SARIF)

CI 스캔은 `reports/testweave.sarif` 를 함께 만든다. 현재 FAIL 이거나 회귀(REGRESSION)인 행만 들어간다. 워크플로가 `github/codeql-action/upload-sarif` 로 올리면 저장소 Security 탭에 경고로 표시된다.

- 심각도: 회귀와 수용 기한 만료는 error, 그 밖의 미충족은 warning, 기한 내 수용은 note(억제 표시)
- 위치: 경고의 파일 위치는 워크플로 파일로 고정하고 대상 URL 은 메시지에 적음. `testweave.ci.sarif-artifact-uri` 로 변경 가능
- 게이트는 그대로 `summary.json` 을 봄. SARIF 쓰기나 업로드가 실패해도 판정은 바뀌지 않음

## URL 토큰 가리기

대상 URL 이나 오류 문장에 `token`, `key`, `secret`, `password`, `sig`, `signature`, `access_token`, `api_key` 파라미터가 있으면 값을 `REDACTED` 로 바꿔 기록한다. 콘솔, HTML 리포트, SARIF, DB 의 detail, 브라우저 점검 결과 파일이 대상이다. `scheme://사용자:비밀번호@` 형태의 사용자 정보도 가린다. 대상 목록 파일과 baseline DB 의 대상 URL 은 원래 값을 쓴다.

## 위험 수용 등록부

고칠 방법이 없는 항목이 매일 같은 숫자로 경고에 남으면 사람은 그 경고를 안 보게 된다.
그러면 같은 화면에 새 회귀가 섞여 들어와도 놓친다. 등록부는 이 문제를 막는다.

이 저장소의 CI 대상에서 실제로 있었던 일이다. `https://leekh8.github.io`는 GitHub Pages라
커스텀 응답 헤더를 붙일 수 없어서 헤더 4건이 매일 FAIL이었다. 15회 연속 같은 값이었고,
그동안 알림은 0건이었다.

```
# exceptions.txt  (대상URL | 모듈 | 규칙 | 기한 | 사유)
https://leekh8.github.io | HEADER | CSP 적용 | 2026-12-31 | GitHub Pages는 커스텀 응답 헤더를 지원하지 않는다
```

```
# 등록 전                                   # 등록 후
REGRESSION=0 MISSING=0 FAIL=4 ERROR=0      REGRESSION=0 MISSING=0 FAIL=0 ERROR=0
                                           수용=4 (만료=0, 기한임박=0)
```

**등록 규칙**

| 규칙 | 이유 |
|---|---|
| 회귀와 소멸은 수용 불가 | 수용은 "지금 상태를 안다"는 선언인데, 회귀는 상태가 바뀐 것이라 그 전제가 맞지 않는다. 등록해 둬도 "수용 무효"로 표시만 된다. 측정 실패(연결 실패 등)도 같다 |
| 기한 필수, 상한 1년 | 기한이 없으면 잊힌 수용과 구별할 수 없다. 먼 날짜를 쓰면 기한이 없는 것과 같다 |
| 사유 필수 | 없으면 기동 실패. 다음 사람이 판단을 이어받을 수 없는 기록은 수용이 아니라 방치다 |
| 형식 오류는 기동 실패 | 오류를 그냥 넘기면 오타 하나로 수용이 사라지거나 다른 규칙에 붙는다 |
| 만료는 삭제가 아니라 별도 표시 | 지난 기한도 파싱은 통과시키고 "수용 만료"로 따로 보여 준다 |
| 안 쓰인 줄을 보고 | 규칙명이 바뀌었는데 줄만 남으면 등록부에 쓸모없는 줄이 쌓인다. 매 회차 정리 대상을 출력한다 |

수용해도 판정과 상태는 그대로 `FAIL`이다. 바뀌는 것은 "지금 조치해야 하는가"뿐이다.

`exceptions.txt`는 일부러 저장소에 커밋한다. 누가 언제 무엇을 왜 수용했는지가 git 이력에
남아야 감사 증적이 된다. 공개할 수 없는 업무 대상은 `exceptions.local.txt`에 두면
그쪽이 우선 적용된다(gitignore 대상).

관련 설정:

| 키 | 기본값 | 의미 |
|---|---|---|
| `testweave.exceptions-file` | `exceptions.txt` | 등록부 경로 |
| `testweave.exceptions-local-file` | `exceptions.local.txt` | 있으면 이쪽을 우선 적용 |
| `testweave.exceptions-max-days` | `365` | 기한 상한(일) |

## Stack

- **Java 17**, **Spring Boot 3.4.4** (Spring Web, Spring Data JPA, **Spring Security**, Validation)
- **H2**: 로컬 개발은 인메모리, `ci` 프로파일은 파일 DB(baseline 영속). 운영 PostgreSQL은 로드맵
- HTTP/TLS 점검은 **표준 라이브러리**(`java.net.http`, `javax.net.ssl`)로 구현, 외부 의존성 최소화
- **Thymeleaf** (엔진 코어만): HTML 리포트 렌더링
- Lombok, JUnit 5

> 이전 프로토타입의 Selenium, REST Assured, iText, Mail 의존성은 방향을 바꾸면서 제거했다.

## Run

```bash
# 일반 실행 (localhost:8080). 자격을 지정하지 않으면 기동 로그에 임의 비밀번호가 출력된다.
# 안정적 자격이 필요하면 환경변수로 주입:
#   SPRING_SECURITY_USER_NAME=admin SPRING_SECURITY_USER_PASSWORD=<강한값> ./gradlew bootRun
./gradlew bootRun

# 데모: 샘플 대상 스캔 결과를 콘솔에 출력
./gradlew bootRun --args='--spring.profiles.active=demo'

# CI 모드: 서버 없이 스캔 → reports/scan-report.html + summary.json 생성 후 종료
#   대상은 src/main/resources/application-ci.properties 의 testweave.ci.targets
./gradlew bootRun --args='--spring.profiles.active=ci'
```

REST 예시:

```bash
# 대상 등록 (Basic 인증 필요: -u 사용자:비밀번호)
curl -u admin:$PW -X POST localhost:8080/api/targets -H 'Content-Type: application/json' \
  -d '{"name":"example","url":"https://example.com","checkTypes":"HEADER,COOKIE,TLS"}'

# 스캔 + 회귀 판정
curl -u admin:$PW -X POST localhost:8080/api/targets/1/scan
```

H2 콘솔: `dev` 프로파일에서만 활성. `./gradlew bootRun --args='--spring.profiles.active=dev'` 실행 후
`http://localhost:8080/h2-console` (Basic 인증 후, JDBC URL `jdbc:h2:mem:testweave`, user `sa`)

## Structure

```
src/main/java/com/testweave/
  TestweaveApplication.java          # Spring Boot 진입점
  domain/
    SecurityTarget.java              # 점검 대상 (url, checkTypes)
    ScanResult.java                  # 규칙별 스캔 결과 (PASS/FAIL)
  check/
    SecurityCheck.java               # 점검 모듈 인터페이스
    CheckOutcome.java                # 규칙 하나의 결과 (record)
    HeaderCheck.java / CookieCheck.java / TlsCheck.java / CorsCheck.java
  scan/
    Regression.java                  # 회귀 판정 결과 (record)
    Acceptance.java                  # 위험 수용 판단 (ACTIVE/EXPIRED/REJECTED)
    AcceptanceRegistry.java          # exceptions.txt 파싱, 적용, 안 쓰인 줄 탐지
  service/
    ScanService.java                 # 스캔 실행 + baseline 대비 회귀 계산
  report/
    ReportService.java               # HTML 리포트 렌더링 (Thymeleaf 엔진 직접 구성)
    TargetReport.java                # 리포트 단위 (record)
  repository/                        # Spring Data JPA
  controller/
    ScanController.java              # REST: 대상 등록/조회, 스캔/리포트 실행
  config/
    DemoDataRunner.java              # demo 프로파일 CLI 실행기
    CiScanRunner.java                # ci 프로파일: 스캔 → 리포트 파일 → 종료
src/main/resources/
  templates/report.html              # 리포트 템플릿 (REGRESSION 강조)
  application-ci.properties          # ci 대상/체크 설정 + H2 파일 DB
.github/workflows/security-scan.yml  # 매일 06:20 KST 스케줄 스캔 + 회귀 시 실패
.github/workflows/test.yml           # push, PR 마다 Gradle 테스트 + 점검기 단위 테스트
tools/browser-probe/probe.py         # 브라우저 점검기(파이썬). 아래 «브라우저 점검» 참고
```

설계 상세는 [`docs/DESIGN.md`](docs/DESIGN.md) 참고.

## 브라우저 점검 (tools/browser-probe)

본체(Java)는 브라우저를 띄우지 않는다. 헤더만 봐서는 안 보이는 결함이 따로 있어서
파이썬 점검기를 분리해 뒀다.

어떤 결함은 응답 헤더가 전부 정상인데도 렌더된 HTML 에만 있다. 2026-09-17 에 개인
블로그에서 시리즈 페이지 18개가 전부 canonical 을 홈으로 지정하고 있었다. 글 40편으로 가는
발견 경로가 전부 끊긴 상태였는데 응답 헤더는 정상이었고 소스도 한 줄짜리 컴포넌트
호출이라 문제가 없어 보였다. 헤더만 보는 스캐너로는 이런 결함을 잡을 수 없다.

```bash
python tools/browser-probe/probe.py --targets targets.local.txt \
    --out reports/browser-findings.json
```

매일 도는 스캔에 브라우저 런타임을 넣지 않으려고 따로 둔다. 회귀 판정, 수용 등록부,
리포트는 본체에 이미 있어서 다시 만들지 않는다.

### 본체에서 결과 처리 (BROWSER 모듈)

`BrowserCheck` 가 그 json 을 읽어 **다른 점검과 똑같이** 처리한다. 파이썬이 내는
`rule / status / detail` 세 칸이 Java 의 `CheckOutcome` 과 같아서 변환이 필요 없다.
그래서 브라우저에서 잡은 결함에도 회귀 판정(`REGRESSION` / `FIXED` / `NEW` / `SAME`),
수용 등록부, HTML 리포트가 그대로 적용된다.

**켜는 순서가 있다.** 순서를 바꾸면 첫 회차가 전부 FAIL 이다.

```bash
# 1. 먼저 점검기를 돌려 결과를 만든다
python tools/browser-probe/probe.py --targets targets.local.txt \
    --out reports/browser-findings.json

# 2. 그다음 BROWSER 를 켠다
#    application-ci.properties 의 testweave.ci.check-types 에 BROWSER 를 더하거나
./gradlew bootRun --args='--spring.profiles.active=ci \
    --testweave.ci.check-types=HEADER,COOKIE,TLS,BROWSER'
```

| 설정 | 기본값 | |
|---|---|---|
| `testweave.browser-findings-file` | `reports/browser-findings.json` | 점검기 결과 |
| `testweave.browser-findings-max-hours` | `26` | 이 시간보다 오래되면 FAIL |

> 🛑 **결과가 없으면 통과가 아니라 미충족이다.**
> 파일이 없거나, 이 대상이 그 안에 없거나, json 이 오래됐거나, 모르는 `status` 가
> 들어 있으면 전부 FAIL 로 낸다. 경과 시간은 시간 단위로 버리지 않고 그대로 비교한다
> (상한 26시간이면 26시간 1분도 FAIL). 현재보다 1시간 넘게 미래인 시각도 FAIL 이다.
>
> 점검기는 페이지를 열지 못한 대상이 하나라도 있으면 결과 파일에 `페이지 로드` FAIL 을
> 남기고 종료 코드 3 으로 끝난다.
>
> 결과가 없을 때 아무것도 남기지 않으면 「브라우저 점검을 켰는데 아무 말도 없다」가 되고, 그것은
> **「문제가 없다」와 구별되지 않는다.** 이 저장소에서 같은 일이 한 번 있었다.
> 메일 설정이 없는 CI 가 10일간 성공으로 끝나는 동안 권고문을 놓쳤다.
>
> 오래된 결과를 막는 이유는 따로 있다. 회귀 판정은 「지난번 대비 지금」을 보는
> 것인데 오래된 파일을 현재 결과로 읽으면 **그 비교 결과가 틀린다.** 어제 고친 것이
> 오늘도 FAIL 로 남거나, 오늘 깨진 것이 어제 값으로 PASS 가 된다.
>
> 🛑 **규칙 이름은 다듬지 않고 그대로 옮긴다.** 수용 등록부가 리포트에 나오는
> 이름 그대로 매칭한다. 한 글자라도 다르면 등록해 둔 수용이 알림 없이 적용되지 않는다.

아직 CI 에서는 켜지 않았다. 켜려면 워크플로에 파이썬과 Chromium 설치가 들어가고
(매 회차 내려받는 양이 늘어난다), 그 비용을 감수할지는 따로 판단한다.

### 브라우저 점검기의 주소 차단

`probe.py` 는 페이지가 보내는 모든 요청(하위 자원, 리다이렉트 홉, 웹소켓)을 나가기 전에 검사하고, 사설, 루프백, 링크로컬, 클라우드 메타데이터 주소로 가면 끊는다. 기준은 본체 `SsrfGuard` 와 같고, 두 쪽은 `src/test/resources/policy-vectors` 의 같은 표(주소 30행, URL 가리기 21행)로 테스트한다.

- 최상위 문서가 막힌 주소로 이동하면 그 대상은 `SSRF 차단` FAIL 이고 스캔 오류로 셈
- 하위 자원이 막힌 주소를 부르면 `내부 주소 요청 없음` FAIL
- Playwright 1.31 이상 필요. 웹소켓 사전 차단은 1.48 이상
- 남은 위험: 검사할 때 확인한 주소와 브라우저가 연결할 때 확인한 주소가 다를 수 있음(DNS 리바인딩)

테스트(Playwright 불필요): `python -m unittest discover -s tools/browser-probe -p "test_*.py"`
