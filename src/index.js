// chjo-profile Worker
//
// 공개
//   GET  /api/links          SNS 링크(JSON)
//   GET  /api/photo          프로필 사진 (없으면 404)
// 로그인 (GitHub OAuth, ALLOWED_LOGIN 계정만 허용)
//   GET  /auth/login         GitHub 로그인 페이지로 이동
//   GET  /auth/callback      GitHub가 돌려보내는 주소
//   POST /auth/logout        로그아웃
//   GET  /api/me             로그인한 계정 확인
// 편집 (로그인 필요)
//   PUT  /api/links          SNS 링크 저장
//   PUT  /api/photo          사진 올리기 (jpeg·png·webp, 3MB 이하)
//   DELETE /api/photo        사진 지우기
// 그 밖의 경로는 public/ 정적 파일
//
// 필요한 설정
//   vars    ALLOWED_LOGIN            편집을 허용할 GitHub 아이디
//   secrets GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, SESSION_SECRET
//   (로컬 전용) DEV_LOGIN — .dev.vars 에만 둡니다. 배포 설정에 넣지 마세요.

const KEYS = [
  "github", "linkedin", "instagram", "threads", "x", "facebook", "youtube", "velog",
  "tistory", "naver", "medium", "notion", "discord", "kakaotalk", "email", "website",
];
const DEFAULT_LINKS = { github: "https://github.com/chjogit" };
const MAX_LEN = 300;
const MAX_PHOTO = 3 * 1024 * 1024;
const SESSION_TTL = 12 * 60 * 60; // 12시간
const EMAIL_RE = /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/;
const COOKIE = "session";

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });

/* ---------- 입력 검사 ---------- */
export function validate(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "형식이 올바르지 않습니다." };
  const out = {};
  for (const [key, raw] of Object.entries(body)) {
    if (!KEYS.includes(key)) return { error: `알 수 없는 항목: ${key}` };
    if (raw === null || raw === "") continue;
    if (typeof raw !== "string") return { error: `${key}: 문자열이어야 합니다.` };
    const v = raw.trim();
    if (!v) continue;
    if (v.length > MAX_LEN) return { error: `${key}: ${MAX_LEN}자를 넘을 수 없습니다.` };
    if (key === "email") {
      if (!EMAIL_RE.test(v)) return { error: "이메일 형식이 올바르지 않습니다." };
    } else {
      let u;
      try { u = new URL(v); } catch { return { error: `${key}: 주소 형식이 올바르지 않습니다.` }; }
      if (u.protocol !== "https:") return { error: `${key}: https:// 로 시작해야 합니다.` };
    }
    out[key] = v;
  }
  return { links: out };
}

// 파일 앞부분으로 실제 이미지 형식을 확인 (확장자·헤더는 믿지 않음)
export function sniffImage(buf) {
  const b = new Uint8Array(buf.slice(0, 12));
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return "image/png";
  if (String.fromCharCode(...b.slice(0, 4)) === "RIFF" && String.fromCharCode(...b.slice(8, 12)) === "WEBP") return "image/webp";
  return null;
}

/* ---------- 세션 (HMAC 서명 쿠키) ---------- */
const enc = new TextEncoder();
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
export async function signSession(payload, secret) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(body));
  return `${body}.${b64url(sig)}`;
}
export async function readSession(token, secret) {
  if (!token || !secret) return null;
  const [body, sig] = token.split(".");
  if (!body || !sig) return null;
  try {
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(secret), fromB64url(sig), enc.encode(body));
    if (!ok) return null;
    const p = JSON.parse(new TextDecoder().decode(fromB64url(body)));
    if (!p.exp || p.exp < Math.floor(Date.now() / 1000)) return null;
    return p;
  } catch { return null; }
}
const getCookie = (req, name) => {
  const m = (req.headers.get("cookie") || "").match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? m[1] : null;
};
const cookieHeader = (name, value, maxAge, path = "/") =>
  `${name}=${value}; Path=${path}; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;

async function currentUser(req, env) {
  const s = await readSession(getCookie(req, COOKIE), env.SESSION_SECRET);
  if (!s || !env.ALLOWED_LOGIN || s.login.toLowerCase() !== env.ALLOWED_LOGIN.toLowerCase()) return null;
  return s.login;
}

// 편집 요청은 같은 사이트에서 온 것만 받음 (CSRF 방지)
function sameOrigin(req) {
  const origin = req.headers.get("origin");
  return !origin || origin === new URL(req.url).origin;
}

async function startSession(login, env) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL;
  const token = await signSession({ login, exp }, env.SESSION_SECRET);
  return new Response(null, {
    status: 302,
    headers: { location: "/edit", "set-cookie": cookieHeader(COOKIE, token, SESSION_TTL), "cache-control": "no-store" },
  });
}

/* ---------- GitHub OAuth ---------- */
async function authLogin(req, env) {
  if (!env.GITHUB_CLIENT_ID) return new Response("GitHub 로그인이 아직 설정되지 않았습니다.", { status: 503 });
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const u = new URL("https://github.com/login/oauth/authorize");
  u.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
  u.searchParams.set("redirect_uri", new URL("/auth/callback", req.url).toString());
  u.searchParams.set("state", state);
  u.searchParams.set("allow_signup", "false");
  return new Response(null, {
    status: 302,
    headers: { location: u.toString(), "set-cookie": cookieHeader("oauth_state", state, 600, "/auth"), "cache-control": "no-store" },
  });
}

async function authCallback(req, env) {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const expected = getCookie(req, "oauth_state");
  const fail = (msg) => // msg: expired | failed | denied (문구는 편집 화면에서 정함)
    new Response(null, {
    status: 302,
    headers: { location: "/edit?error=" + msg, "set-cookie": cookieHeader("oauth_state", "", 0, "/auth") },
  });
  if (!code || !state || !expected || state !== expected) return fail("expired");

  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/json" },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: new URL("/auth/callback", req.url).toString(),
    }),
  });
  const tok = await tokenRes.json().catch(() => ({}));
  if (!tok.access_token) return fail("failed");

  const userRes = await fetch("https://api.github.com/user", {
    headers: { authorization: `Bearer ${tok.access_token}`, "user-agent": "chjo-profile", accept: "application/vnd.github+json" },
  });
  const user = await userRes.json().catch(() => ({}));
  if (!user.login || !env.ALLOWED_LOGIN || user.login.toLowerCase() !== env.ALLOWED_LOGIN.toLowerCase()) {
    return fail("denied");
  }
  return startSession(user.login, env);
}

/* ---------- API ---------- */
async function handleLinks(req, env) {
  if (req.method === "GET") return json((await env.LINKS.get("links", "json")) || DEFAULT_LINKS);
  if (req.method !== "PUT") return new Response(null, { status: 405, headers: { allow: "GET, PUT" } });
  if (!sameOrigin(req)) return json({ error: "허용되지 않은 요청입니다." }, 403);
  if (!(await currentUser(req, env))) return json({ error: "로그인이 필요합니다." }, 401);
  if (Number(req.headers.get("content-length") || 0) > 10_000) return json({ error: "요청이 너무 큽니다." }, 413);
  let body;
  try { body = await req.json(); } catch { return json({ error: "JSON 형식이 아닙니다." }, 400); }
  const { links, error } = validate(body);
  if (error) return json({ error }, 400);
  await env.LINKS.put("links", JSON.stringify(links));
  return json(links);
}

async function handlePhoto(req, env) {
  if (req.method === "GET" || req.method === "HEAD") {
    const { value, metadata } = await env.LINKS.getWithMetadata("photo", "arrayBuffer");
    if (!value || !metadata) return new Response("Not found", { status: 404 });
    const etag = `"${metadata.updated}"`;
    const headers = { "content-type": metadata.type, etag, "cache-control": "public, max-age=0, must-revalidate", "x-content-type-options": "nosniff" };
    if (req.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers });
    return new Response(req.method === "HEAD" ? null : value, { headers });
  }
  if (req.method !== "PUT" && req.method !== "DELETE") return new Response(null, { status: 405, headers: { allow: "GET, PUT, DELETE" } });
  if (!sameOrigin(req)) return json({ error: "허용되지 않은 요청입니다." }, 403);
  if (!(await currentUser(req, env))) return json({ error: "로그인이 필요합니다." }, 401);

  if (req.method === "DELETE") {
    await env.LINKS.delete("photo");
    return json({ ok: true });
  }
  if (Number(req.headers.get("content-length") || 0) > MAX_PHOTO) return json({ error: "사진은 3MB 이하만 올릴 수 있습니다." }, 413);
  const buf = await req.arrayBuffer();
  if (buf.byteLength === 0) return json({ error: "빈 파일입니다." }, 400);
  if (buf.byteLength > MAX_PHOTO) return json({ error: "사진은 3MB 이하만 올릴 수 있습니다." }, 413);
  const type = sniffImage(buf);
  if (!type) return json({ error: "JPG, PNG, WebP 이미지만 올릴 수 있습니다." }, 415);
  const updated = Date.now();
  await env.LINKS.put("photo", buf, { metadata: { type, updated } });
  return json({ ok: true, type, updated });
}

export default {
  async fetch(req, env) {
    const { pathname } = new URL(req.url);
    switch (pathname) {
      case "/api/links": return handleLinks(req, env);
      case "/api/photo": return handlePhoto(req, env);
      case "/api/me": {
        const login = await currentUser(req, env);
        return login ? json({ login }) : json({ login: null }, 401);
      }
      case "/auth/login": return authLogin(req, env);
      case "/auth/callback": return authCallback(req, env);
      case "/auth/logout":
        if (req.method !== "POST" || !sameOrigin(req)) return new Response(null, { status: 405 });
        return json({ ok: true }, 200, { "set-cookie": cookieHeader(COOKIE, "", 0) });
      case "/auth/dev-login":
        // 로컬 개발 전용. DEV_LOGIN 은 .dev.vars 에만 있고 배포 설정에는 없습니다.
        if (!env.DEV_LOGIN || !["localhost", "127.0.0.1"].includes(new URL(req.url).hostname)) return new Response("Not found", { status: 404 });
        return startSession(env.DEV_LOGIN, env);
    }
    return withSecurityHeaders(await env.ASSETS.fetch(req));
  },
};

// 정적 페이지(/, /edit)에 붙이는 보안 헤더 (findings F1)
// CSP는 frame-ancestors만 둠: 화면 파일의 스크립트·폰트 출처를 확인한 뒤 넓힐 것
const SECURITY_HEADERS = {
  "content-security-policy": "frame-ancestors 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
};
function withSecurityHeaders(res) {
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) out.headers.set(k, v);
  return out;
}
