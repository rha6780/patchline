# 설정

[English](configuration.md) | 한국어

Patchline은 환경변수로 설정합니다. 서비스, 담당자, 채널은 [인벤토리](../examples/inventory/services.yaml)에, 기한은 [정책](../examples/policy/policy.yaml)에 둡니다.

## 웹 UI

`http://localhost:8080/`(데모는 `:18080`)으로 접속합니다. 모든 화면과 API에 로그인이 필요합니다. 처음 실행하면 `admin`과 로그에 출력된 일회용 비밀번호로 로그인해 새 비밀번호를 정하세요. OIDC를 설정하면 SSO로 로그인하고, 그룹에 따라 할 수 있는 일이 정해집니다. [로그인과 권한](access-control.ko.md)을 참고하세요.

헤더에서 언어(English / 한국어)와 테마(시스템 / 라이트 / 다크)를 바꿀 수 있습니다. 선택은 쿠키에 저장되고, 저장된 값이 없으면 브라우저 언어를 따릅니다.

| 화면 | 경로 |
|---|---|
| Overview: 열린 Finding, 서비스 × 심각도, 조치 필요 건, 최근 해결, MTTR | `/` |
| Finding 목록: 빠른 필터(열림, 기한 초과, 7일 내 기한, 열린 critical, 검증대기)와 서비스·환경·상태·심각도 필터 | `/findings` |
| Finding 상세: 정보, 수정 PR, 근거 타임라인 | `/findings/{id}` |
| 서비스: 담당자, 저장소, 프로젝트별 브랜치·커밋, 환경별 Finding(`main`에서는 해결됐지만 `prod`에 남은 건 강조). 검색, 심각도, 환경, 브랜치, 저장소로 필터 | `/services/{name}` |
| 연동 상태: 프로젝트(SBOM 업로드, 연결했다면 Dependency-Track)별 마지막 SBOM·커밋과 새 Finding 알림이 가는 곳(Slack 채널, Webhook, stdout, 또는 보내지 않는 이유), SBOM이 없는 인벤토리 프로젝트, 처리·알림 실패 | `/integrations` |
| 구성요소: 패키지 사용처 검색, 취약점 영향 분석 | `/components`, `/vulnerabilities/{id}` |
| 승인: 대기 중인 위험 수용·기한 연장 요청, 최근 결정(`exceptions.request` 또는 `exceptions.approve`) | `/approvals` |
| 설정: Webhook 토큰·Secret 교체와 알림·탐지 설정 요약(읽기 전용, `settings.webhooks`), API 토큰(`tokens.manage`), 감사 로그(`audit.read`) | `/settings` |
| 연동 가이드: Finding의 출처(자체 탐지, 선택 사항인 Dependency-Track, 예정인 OpenCVE), 도구 연결 방법, `docs/integrations` 가이드 링크 | `/docs/integrations` |

모든 화면 하단의 푸터에 연동 가이드, 이 문서, 연동 도구, 프로젝트 링크가 있습니다.

## 엔드포인트

| 메서드 | 경로 | 용도 |
|---|---|---|
| `GET` | `/healthz` | Liveness |
| `GET` | `/readyz` | Readiness(DB) |
| `POST` | `/webhooks/dependency-track` | Dependency-Track Outbound Webhook(`?token=` 또는 `Authorization: Bearer`) |
| `POST` | `/webhooks/gitea` | Gitea / Forgejo / GitHub `pull_request` Webhook(HMAC 서명 또는 토큰) |
| `POST` | `/ingest/sbom` | 자체 탐지용 CycloneDX(JSON·XML)·SPDX(JSON) SBOM 업로드([가이드](integrations/native-detection.ko.md)). Webhook 토큰이나 `sbom.upload` 권한의 API 토큰으로 인증 |
| `GET` | `/api/v1/findings` | 서비스 담당자와 처리 담당자를 포함한 Finding 목록. 필터: `q`(취약점 ID·별칭, 구성요소, 제목), `service`, `environment`, `branch`(그 Finding을 보고한 최신 SBOM의 브랜치·태그: `main`, `v1.4.0`), `repository`, `severity`(실효 심각도), `state`, `assignee`, `open=1`, `limit` |
| `GET` | `/api/v1/findings/{id}/events` | Finding 타임라인 |
| `GET` | `/api/v1/findings/{id}/pull-requests` | Finding에 연결된 PR |
| `GET` | `/api/v1/findings/{id}/refs` | 도구별로 Finding을 가리키는 ID(그 도구의 프로젝트·구성요소·취약점 ID)와, 알 수 있으면 그 도구의 페이지 링크 |
| `GET` | `/api/v1/components` | 저장된 SBOM에서 패키지 사용처 검색. `q`, `ecosystem`, `version`(예: `<2.17.0`), `limit` |
| `GET` | `/api/v1/vulnerabilities/{id}` | CVE·GHSA의 영향 범위: 영향받는 스냅샷, 고치는 버전, 모든 출처의 Finding |
| `GET` | `/api/v1/vex` | 프로젝트 버전의 CycloneDX 1.5 VEX(`project`, `version`, 파일로 받으려면 `download=1`) |
| `PUT` | `/api/v1/findings/{id}/assignee` | 처리 담당자 지정·해제(`findings.assign`) |
| `GET`, `POST` | `/api/v1/findings/{id}/requests` | Finding의 예외 요청 목록, 예외 요청(`exceptions.request`) |
| `POST` | `/api/v1/requests/{id}/cancel` | 본인이 낸 대기 중인 요청 철회 |
| `GET` | `/api/v1/openapi.yaml` | 모든 필드를 담은 API의 OpenAPI 3.1 명세 |
| `GET` | `/login` | 로그인 화면(로컬 관리자, SSO) |
| `POST` | `/auth/local`, `/account/password` | 로컬 관리자 로그인과 비밀번호 변경 |
| `GET` | `/auth/login`, `/auth/callback`; `POST /auth/logout` | OIDC 로그인(설정한 경우), 로그아웃 |

`/api/v1/*`에는 `findings.read` 권한이 있는 세션이나 [API 토큰](access-control.ko.md#api-토큰)이 필요하며, 없으면 `401`을 반환합니다(`PATCHLINE_ALLOW_ANONYMOUS=true`면 예외). 오류 응답은 `{"error": "..."}` 형식입니다. `v1` 안에서는 필드가 추가될 수 있으니 클라이언트는 모르는 필드를 무시해야 합니다. 클라이언트 생성용 OpenAPI 파일은 저장소의 [`internal/api/openapi.yaml`](../internal/api/openapi.yaml)에도 있습니다.

## 설정

| 환경변수 | 기본값 | 설명 |
|---|---|---|
| `PATCHLINE_ADDR` | `:8080` | 수신 주소 |
| `PATCHLINE_DB_PATH` | `data/patchline.db` | SQLite 파일 |
| `PATCHLINE_INVENTORY_PATH` | — | 인벤토리 YAML 파일 또는 디렉터리([예시](../examples/inventory/services.yaml)) |
| `PATCHLINE_WEBHOOK_TOKEN` | — | SBOM 업로드와 Webhook의 공유 비밀값. 비우면 인증 없음(개발용) |
| `PATCHLINE_GITEA_WEBHOOK_SECRET` | — | PR Webhook의 Secret. 비우면 `PATCHLINE_WEBHOOK_TOKEN` 사용 |
| `PATCHLINE_POLICY_PATH` | — | 조치 정책 YAML([예시](../examples/policy/policy.yaml)). 비우면 기본값 |
| `PATCHLINE_KEV_URL` | CISA 피드 | CISA KEV 카탈로그 주소(하루 한 번 갱신). `off`면 사용 안 함 |
| `PATCHLINE_SLACK_BOT_TOKEN` | — | Slack Bot 토큰(`chat:write`, `chat:write.public`). 이 값과 Webhook이 모두 없으면 stdout으로 출력 |
| `PATCHLINE_SLACK_DEFAULT_CHANNEL` | — | `slack_channel`이 없는 서비스와 미등록 프로젝트용 채널 |
| `PATCHLINE_SLACK_MIN_SEVERITY`, `PATCHLINE_SLACK_SERVICES`, `PATCHLINE_SLACK_ENVIRONMENTS` | — | Slack으로 보낼 심각도·서비스·환경 제한(쉼표 구분) |
| `PATCHLINE_NOTIFY_WEBHOOK_URL` | — | Finding과 변경마다 JSON을 POST ([Webhook 알림](integrations/webhook-notifications.ko.md)) |
| `PATCHLINE_NOTIFY_WEBHOOK_SECRET` | — | `X-Patchline-Signature-256`용 HMAC-SHA256 키 |
| `PATCHLINE_NOTIFY_WEBHOOK_MIN_SEVERITY`, `_SERVICES`, `_ENVIRONMENTS` | — | Webhook에 적용할 같은 필터 |
| `PATCHLINE_NOTIFY_MIN_SEVERITY` | `medium` | 알림을 보낼 최소 심각도. sink별 값이 없을 때 적용 |
| `PATCHLINE_NOTIFY_LANG` | `en` | 메시지 언어(Slack, Webhook `text`, 콘솔): `en` 또는 `ko` |
| `PATCHLINE_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `PATCHLINE_LOG_FORMAT` | `text` | `text` 또는 `json` |
| `PATCHLINE_SHUTDOWN_TIMEOUT` | `10s` | 정상 종료 제한 시간 |
| `PATCHLINE_OSV_ECOSYSTEMS` | `Maven,npm,PyPI,Go` | 자체 탐지에서 대조할 OSV 생태계(`crates.io`, `NuGet`, `RubyGems`, `Packagist`도 가능). `off`면 SBOM을 저장만 함 |
| `PATCHLINE_OSV_URL` | OSV export | OSV export 주소. 사내 미러를 쓸 때 지정 |
| `PATCHLINE_OSV_REFRESH` | `30m` | OSV 변경분을 받는 주기 |
| `PATCHLINE_TRIVY_URL` | `http://localhost:4954` | OSV와 함께 쓰는 자체 탐지의 두 번째 엔진인 Trivy 서버. OS 패키지(deb, rpm, apk) 대조. 기본값은 `trivy server`가 기본으로 듣는 주소이고, `off`(또는 빈 값)면 Trivy를 끕니다. 서버가 응답할 때까지 OS 패키지가 있는 업로드는 재시도합니다 |
| `PATCHLINE_TRIVY_TOKEN` | — | Trivy 서버의 `--token` |
| `PATCHLINE_TRIVY_SCOPE` | `os` | `all`이면 언어 패키지도 Trivy로 보냄(OSV 결과와 합쳐짐) |
| `PATCHLINE_PLUGINS` | 설정된 것 | 켤 연동, 쉼표로 구분(`dependencytrack`, `gitea`, `kev`, `slack`, `webhook`). `none`이면 모두 끔. [플러그인](#플러그인) 참고 |
| `PATCHLINE_SELF_SCAN` | `true` | Patchline 자체 빌드(Go 모듈, Go 표준 라이브러리)의 취약점 점검. [Patchline 자체 취약점](#patchline-자체-취약점) 참고. `false`면 끔 |
| `PATCHLINE_PUBLIC_URL` | — | 사용자가 접속하는 Patchline 주소. OIDC를 쓰면 필수(Redirect URI `/auth/callback`). `https://`면 세션 쿠키에 Secure가 붙음 |
| `PATCHLINE_LOCAL_ADMIN` | `true` | 내장 `admin` 계정(로그에 출력되는 일회용 비밀번호로 시작, 비밀번호 변경 강제). `false`로 하려면 OIDC 필요 |
| `PATCHLINE_ADMIN_PASSWORD` | — | 계정을 만들거나 재설정할 때 쓸 일회용 비밀번호. 비우면 무작위로 생성 |
| `PATCHLINE_ALLOW_ANONYMOUS` | `false` | 세션 없는 요청도 조회 허용. 인증 프록시 뒤에서만 사용 |
| `PATCHLINE_TRUSTED_PROXIES` | — | Patchline 앞의 리버스 프록시(주소 또는 CIDR, 쉼표로 구분). 이 프록시가 보낸 `X-Forwarded-For`로 로그인 시도의 클라이언트를 구분하고, `X-Forwarded-Proto: https`면 세션 쿠키에 Secure를 붙입니다. 다른 곳에서 온 두 헤더는 무시합니다 |
| `PATCHLINE_OIDC_ISSUER` | — | OIDC Issuer URL. 비우면 로컬 관리자만 사용 |
| `PATCHLINE_OIDC_CLIENT_ID` | — | OIDC 클라이언트 ID |
| `PATCHLINE_OIDC_CLIENT_SECRET` | — | OIDC 클라이언트 Secret |
| `PATCHLINE_OIDC_SCOPES` | `profile,email` | `openid` 외에 요청할 scope |
| `PATCHLINE_OIDC_GROUPS_CLAIM` | `groups` | 그룹으로 읽을 ID 토큰 클레임. 쉼표로 여러 개, 점(.)으로 중첩 클레임(`realm_access.roles`) |
| `PATCHLINE_SESSION_TTL` | `12h` | 로그인 유지 시간 |
| `PATCHLINE_ACCESS_POLICY_PATH` | — | 그룹 → 권한 매핑([예시](../examples/access/access-policy.yaml)). 비우면 로그인한 사람은 조회만 가능 |

### 플러그인

자체 탐지가 핵심입니다. 업로드된 SBOM을 OSV 미러와 Trivy 서버로 대조하며, 둘 다 기본으로 켜져 있습니다. 그 밖의 도구는 플러그인으로 붙습니다.

| 플러그인 | 추가되는 기능 | 이 설정이 있으면 켜짐 |
|---|---|---|
| `dependencytrack` | `/webhooks/dependency-track`, API로 Finding 조회, 결정 되쓰기, 링크 | `PATCHLINE_DT_URL`, `PATCHLINE_DT_API_KEY` 또는 `PATCHLINE_DT_UI_URL` |
| `gitea` | `/webhooks/gitea`: Gitea / Forgejo / GitHub PR을 Finding에 연결([Git 웹훅](integrations/git-webhooks.ko.md)) | 항상(웹훅 토큰으로 대체) |
| `kev` | 정책의 KEV 상향에 쓰는 CISA KEV 카탈로그([KEV와 EPSS](integrations/kev-epss.ko.md)) | `PATCHLINE_KEV_URL`(기본값은 CISA 피드, `off`면 끔) |
| `slack` | Slack 메시지 | `PATCHLINE_SLACK_BOT_TOKEN` |
| `webhook` | 외부 Webhook 알림 | `PATCHLINE_NOTIFY_WEBHOOK_URL` |

`PATCHLINE_PLUGINS`가 없으면 이전처럼 자기 설정이 있는 플러그인이 켜집니다. 지정하면 목록에 있는 플러그인만 켜지고, 필수 설정이 빠진 플러그인이 목록에 있으면 시작하지 않습니다. 켜진 플러그인과 빌드에 포함된 플러그인은 시작 로그와 **설정** 화면에 나옵니다. 꺼진 플러그인은 아무것도 추가하지 않습니다. 예를 들어 `dependencytrack`이 없으면 `/webhooks/dependency-track`은 404를 반환합니다. `gitea`와 `kev`는 기본으로 켜져 있으므로, `PATCHLINE_PLUGINS`를 지정할 때 PR 추적과 KEV 상향을 유지하려면 둘도 목록에 넣어야 합니다.

플러그인은 바이너리에 함께 빌드되며, `no_<이름>` 태그로 뺄 수 있습니다(예: `go build -tags no_dependencytrack ./cmd/patchline`). 새 연동은 자기 패키지에서 `plugin.Register`로 등록하고(`internal/plugin` 참고) [소스 포트](design/source-ports.ko.md)나 알림 싱크를 구현합니다.

### Patchline 자체 취약점

Patchline은 시작할 때마다 자신의 바이너리(빌드에 쓰인 Go 모듈과 Go 표준 라이브러리)로 SBOM을 만들어 업로드된 SBOM과 똑같이 대조합니다. 찾은 취약점은 프로젝트 `patchline`(환경 `default`)의 Finding이 되고, 다른 Finding과 같은 방식으로 알림이 갑니다. Patchline은 자신을 인벤토리에 서비스 `patchline`(저장소 `rha6780/patchline`, 노출도 `internal`, 담당자 없음)으로 추가하므로, 이 Finding은 등록된 서비스에 속하고 `PATCHLINE_SLACK_DEFAULT_CHANNEL`, Webhook, stdout으로 보냅니다. 담당자나 채널을 정하려면 직접 만든 서비스 아래에 프로젝트 `patchline`을 등록하세요. 그러면 자동으로 추가하지 않습니다. 나중에 공개된 권고는 OSV 데이터가 갱신될 때 다시 대조해 찾아내고, Patchline을 업그레이드하면 새 빌드에서 고쳐진 Finding은 해결됩니다. Finding의 수정 버전은 Patchline 릴리스에 포함돼야 할 모듈 버전입니다.

`PATCHLINE_OSV_ECOSYSTEMS`에 `Go`가 있어야 하며, 기본값에 포함돼 있습니다. 끄려면 `PATCHLINE_SELF_SCAN=false`로 설정하세요.

### Dependency-Track(선택)

[Dependency-Track](integrations/dependency-track.ko.md)을 두 번째 출처로 연결할 때만 필요합니다.

| 환경변수 | 기본값 | 설명 |
|---|---|---|
| `PATCHLINE_DT_URL` | — | Dependency-Track API 서버 URL |
| `PATCHLINE_DT_API_KEY` | — | `VIEW_PORTFOLIO`, `VIEW_VULNERABILITY` 권한의 API 키(판정을 기록하려면 `VULNERABILITY_ANALYSIS`도) |
| `PATCHLINE_DT_UI_URL` | — | 메시지·Finding 페이지·`/api/v1/findings/{id}/refs`에 넣을 Dependency-Track UI 주소 |
| `PATCHLINE_DT_RECONCILE_DELAY` | `2m` | `BOM_PROCESSED`를 받은 뒤 Finding을 대조하기 전에 기다리는 시간 |
