# ⚡ Pulse 공용 AI 서버 — 폰만으로 5분 배포 가이드

PulseCare · PulseLingo · PulseMiles · PulseRecover **네 앱이 함께 쓰는 AI 서버**예요.
Gemini API 키는 **Cloudflare Worker Secret 에만** 숨어 있고, 앱(APK)에는 절대 들어가지 않아요.

> 지금은 **배포 전 로컬 완성본**이에요. 아래 1~4단계만 폰에서 따라 하면 주소가 하나 나오고,
> 그 주소를 피클 채팅에 붙여 주면 네 앱에 연결돼요.

---

## 1단계 · 무료 Gemini API 키 만들기 (Google AI Studio)

1. 폰 브라우저에서 **`aistudio.google.com`** 열기 → Google 로그인
2. **Get API key** (또는 `API 키` 메뉴) → **Create API key** → 키 복사 (`AIza...` 로 시작)
3. 메모 앱에 잠깐 붙여 두기 — 3단계에서 한 번만 쓸 거예요.

> **요금 메모 (2026-12-29 확인)**
> - 기본 모델 `gemini-3.5-flash-lite`: 무료 등급 있음 · 유료 시 입력 $0.30 / 출력 $2.50 (100만 토큰당)
> - `gemini-3.8-flash`: 무료 등급 있음 · 유료 시 2026-12-31까지 $0.75 / $3.75 → **2027-01-01부터 $1.50 / $7.50 로 2배**
> - **무료 등급은 Google 이 품질 개선에 내용을 사용할 수 있어요.** 공개 사용자가 많아지면 유료 등급으로 올리세요.
> - 지금 설정된 모델은 가장 저렴한 `gemini-3.5-flash-lite` 예요. 바꾸고 싶으면 3단계의 `GEMINI_MODEL` 값만 바꾸면 돼요.

---

## 2단계 · Cloudflare Worker 만들고 코드 붙여넣기

1. 폰 브라우저에서 **`dash.cloudflare.com`** → 무료 계정 만들기 / 로그인 (카드 등록 필요 없음)
2. 왼쪽 메뉴 **Workers & Pages** → **Create** → **Start with Hello World!**
3. 이름을 **`pulse-ai-proxy`** 로 정하고 **Deploy**
4. **Edit code** (코드 편집) 누르기 → 편집기에 있는 내용을 **전부 지우고**
   이 저장소의 **`worker-single.js`** 파일 내용 전체를 복사해서 붙여넣기 → **Deploy**

> 폰에서 복사가 어려우면 피클에게 "worker-single.js 내용 보여줘"라고 하면 통째로 보내줘요.
> 파일 하나·설치할 패키지 0개라 이 화면에 그대로 붙여넣으면 바로 동작해요.

---

## 3단계 · Gemini 키를 Secret 으로 넣기

1. Worker 페이지 → **Settings** → **Variables and Secrets** → **Add**
2. 아래처럼 **Secret** 으로 추가:

| Variable name | 값 | Type |
|---|---|---|
| `GEMINI_API_KEY` | 1단계에서 복사한 `AIza...` 키 | **Secret** 🔒 |

3. **Save and deploy** (저장하고 배포)

### (선택) 하루 사용 횟수 제한 켜기 — KV

지금 상태로도 동작하지만, 사용량 제한은 **KV**를 붙여야 켜져요. (안 붙이면 `stateless` 모드)

1. Cloudflare 대시보드 → **Storage & Databases** → **KV** → **Create a namespace** → 이름 예: `pulse-ai-usage`
2. Worker 페이지 → **Settings** → **Bindings** → **Add** → **KV namespace**
   - **Variable name**: `AI_USAGE_KV`
   - **KV namespace**: 방금 만든 `pulse-ai-usage`
3. **Save and deploy**
   - 기본 한도: 1명당 하루 **30회**(`DAILY_LIMIT_PER_UID`) · 전체 하루 **2000회**(`GLOBAL_DAILY_LIMIT`)
   - 한국 시간 자정에 초기화돼요.

### (선택) 다른 모델로 바꾸기

**Settings → Variables and Secrets** 에 일반 변수(Plaintext)로 추가:

| Variable name | 값 |
|---|---|
| `GEMINI_MODEL` | `gemini-3.8-flash` (기본값은 `gemini-3.5-flash-lite`) |

> 코드는 고칠 필요 없어요. 저장하고 배포만 다시 하면 바로 그 모델로 바뀌어요.

---

## 4단계 · 잘 떴는지 확인하고 피클에게 주소 주기

1. 브라우저 주소창에 열기:
   **`https://pulse-ai-proxy.<내 서브도메인>.workers.dev/health`**
2. 아래처럼 보이면 성공:

```json
{"ok":true,"service":"pulse-ai-proxy","apps":["PulseCare","PulseLingo","PulseMiles","PulseRecover"],"model":"gemini-3.5-flash-lite","fallbackModels":["gemini-3.1-flash-lite"],"kvQuota":false}
```

> 무료 등급 한도(HTTP 429)에 걸리면 서버가 **무료 백업 모델 `gemini-3.1-flash-lite`** 로 자동 우회해요(둘 다 무료 Flash-Lite · 추가 비용 0). 429 난 모델은 25초 동안 쉬었다가 다시 시도해요. 응답의 `model` 값은 실제로 답한 모델을 정확히 알려줘요.

3. 이 주소를 **피클 채팅에 그대로 붙여넣기**:
   `https://pulse-ai-proxy.<내 서브도메인>.workers.dev`
4. 피클이 네 앱(PulseCare · PulseLingo · PulseMiles · PulseRecover)에 `AI_PROXY_URL` 로 연결해 줘요.
   - PulseRecover AI 는 `POST /v1/recover/advisor` 로 **텍스트 설명·개수 같은 메타데이터만** 보내요(사진·영상 원본·바이트는 서버로 보내지 않고, 그런 필드가 오면 서버가 거절해요).

> `/health` 응답에는 키·비밀번호 같은 건 하나도 안 나와요.

---

## 🚑 안 될 때 체크

| 증상 | 원인 · 해결 |
|---|---|
| `503 ai_not_configured` | `GEMINI_API_KEY` Secret 이 없거나 틀림 → 3단계 다시 |
| `401 unauthorized` | 앱이 로그인(익명 로그인 포함) 전이거나 토큰 만료 → 앱을 다시 열기 |
| `403 ai_pass_required` | 그 계정에 AI 패스가 없음 → 관리자 페이지에서 무료 쿠폰·AI 패스 코드 등록 |
| `429 daily_limit_reached` | 오늘 30회를 다 씀 → 한국 시간 자정에 다시 충전 |
| `/health` 가 안 열림 | Worker 이름·배포 상태 확인 → **Deploy** 를 한 번 더 |

---

## (선택) GitHub Actions 로 자동 배포

폰만으로는 생략해도 돼요. GitHub 저장소에 이 폴더를 올린 뒤 Secrets 에만 두 개 넣으면 끝:

- `CLOUDFLARE_API_TOKEN` — Cloudflare API 토큰 (Workers Scripts: Edit)
- `CLOUDFLARE_ACCOUNT_ID` — Cloudflare 계정 ID

워크플로: `.github/workflows/deploy-worker.yml` (테스트 통과 후 `wrangler deploy`).
`GEMINI_API_KEY` 는 GitHub 에 넣지 말고 Cloudflare Secret 에만 둬요.

---

## 🔐 보안 메모

- `GEMINI_API_KEY` 는 **절대** 앱 코드·APK·Git·채팅에 붙이지 않기 — Cloudflare Secret 에만 있어요.
- 네 앱은 Firebase 로그인 토큰을 보내고, 서버가 `admin_vip/{uid}` 의 `aiPass`·`adminBadge`·`app`·`vipExpiresAt` 을 직접 확인한 뒤에만 Gemini 를 호출해요.
- AI 패스는 한 앱 전용(`PulseCare` 등)이거나 전체(`ALL`)로 줄 수 있어요.
- 추적 스크립트·제휴 링크·하드코딩 비밀 0건.
