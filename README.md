# chjo-profile

SNS 링크와 프로필 사진을 보여 주는 개인 프로필 페이지. Cloudflare Workers + KV + 정적 파일.
배포 주소: https://chjo-profile.i2nu.workers.dev/

## 복원 기록 (2026-11-30)

원본 폴더가 사라져서 배포본에서 되살렸다.

| 파일 | 출처 | 상태 |
|---|---|---|
| `src/index.js` | 배포된 Worker의 소스맵(sourcesContent) | 원본 그대로 + 보안 헤더 추가(아래) |
| `wrangler.jsonc` | Worker 이름, KV 바인딩 ID, 코드 주석 | 재작성. `compatibility_date`, `ALLOWED_LOGIN` 값은 추정 |
| `public/` | 아직 없음 | 배포된 사이트에서 저장하거나 새로 만들어야 함 |

## 바뀐 점

- 정적 페이지 응답에 보안 헤더 추가: `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`
- 보안 리뷰 결과: `findings.json` (agent_skills / security-first 형식)

## 로컬 실행

```bash
npm install
cp .dev.vars.example .dev.vars   # 값 채우기
npm run dev                      # http://localhost:8787 , 로그인은 /auth/dev-login
```

## 배포

```bash
npx wrangler deploy
```

비밀값(`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `SESSION_SECRET`)은 Cloudflare에 이미 저장돼 있어서 다시 넣지 않아도 된다.
`public/`이 비어 있는 채로 배포하면 화면이 사라지니 **public/을 채운 뒤에** 배포할 것.
