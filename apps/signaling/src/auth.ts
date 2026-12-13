import crypto from "node:crypto";

// Auth layer: pluggable login methods behind one identity model.
//   - phone / email: 6-digit verification code (dev: printed to console)
//   - github / wechat: standard OAuth2 web flow (enabled via env vars)
//   - guest: no auth, nickname only
// A successful login yields a signed token; the client presents it when
// joining a room. Identity id is stable per account so peers recognize
// the same user across sessions.

export type LoginMethod = "guest" | "phone" | "email" | "github" | "wechat";

export interface Identity {
  id: string;
  name: string;
  method: LoginMethod;
}

const CODE_TTL_MS = 5 * 60_000;
const TOKEN_TTL_MS = 7 * 24 * 3600_000;
const MAX_CODE_ATTEMPTS = 5;

const secret =
  process.env.AUTH_SECRET ?? crypto.createHash("sha256").update("dchat-dev-secret").digest("hex");

// ---------- verification codes ----------

interface CodeRecord {
  code: string;
  expiresAt: number;
  attempts: number;
}

const codes = new Map<string, CodeRecord>();

function normalizeTarget(channel: LoginMethod, target: string): string {
  if (channel === "phone") return target.replace(/[^\d+]/g, "");
  return target.trim().toLowerCase();
}

export function isValidTarget(channel: LoginMethod, target: string): boolean {
  if (channel === "phone") return /^\+?\d{7,15}$/.test(normalizeTarget(channel, target));
  if (channel === "email") return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(target.trim());
  return false;
}

export function issueCode(channel: LoginMethod, target: string): { ok: boolean; code?: string; error?: string } {
  if (!isValidTarget(channel, target)) return { ok: false, error: "invalid target" };
  const key = `${channel}:${normalizeTarget(channel, target)}`;
  const code = String(crypto.randomInt(100000, 1000000));
  codes.set(key, { code, expiresAt: Date.now() + CODE_TTL_MS, attempts: 0 });
  // Dev driver: log the code. Production drivers (SMS gateway / SMTP)
  // plug in here, selected via env vars such as SMS_PROVIDER / SMTP_HOST.
  console.log(`[auth] ${channel} verification code for ${key}: ${code}`);
  const devMode = process.env.AUTH_DEV_MODE !== "0";
  return { ok: true, ...(devMode ? { code } : {}) };
}

export function verifyCode(channel: LoginMethod, target: string, input: string): boolean {
  const key = `${channel}:${normalizeTarget(channel, target)}`;
  const record = codes.get(key);
  if (!record || record.expiresAt < Date.now()) return false;
  if (record.attempts >= MAX_CODE_ATTEMPTS) {
    codes.delete(key);
    return false;
  }
  record.attempts += 1;
  if (record.code !== input.trim()) return false;
  codes.delete(key);
  return true;
}

// ---------- signed tokens ----------

function b64url(buf: Buffer): string {
  return buf.toString("base64url");
}

function sign(data: string): string {
  return crypto.createHmac("sha256", secret).update(data).digest("base64url");
}

export function createToken(identity: Identity): string {
  const payload = b64url(Buffer.from(JSON.stringify({ ...identity, exp: Date.now() + TOKEN_TTL_MS })));
  return `${payload}.${sign(payload)}`;
}

export function verifyToken(token: string): Identity | null {
  const [payload, mac] = token.split(".");
  if (!payload || !mac) return null;
  if (sign(payload) !== mac) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Identity & { exp: number };
    if (data.exp < Date.now()) return null;
    return { id: data.id, name: data.name, method: data.method };
  } catch {
    return null;
  }
}

export function identityFrom(channel: LoginMethod, target: string, name: string): Identity {
  const stable = crypto.createHash("sha256").update(`${channel}:${normalizeTarget(channel, target)}`).digest("hex");
  return { id: `${channel}-${stable.slice(0, 16)}`, name, method: channel };
}

// ---------- OAuth: github ----------

export const oauthConfig = {
  github: {
    enabled: Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET),
    clientId: process.env.GITHUB_CLIENT_ID ?? "",
    clientSecret: process.env.GITHUB_CLIENT_SECRET ?? "",
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    apiBase: "https://api.github.com",
  },
  wechat: {
    enabled: Boolean(process.env.WECHAT_APP_ID && process.env.WECHAT_APP_SECRET),
    clientId: process.env.WECHAT_APP_ID ?? "",
    clientSecret: process.env.WECHAT_APP_SECRET ?? "",
    authorizeUrl: "https://open.weixin.qq.com/connect/qrconnect",
    tokenUrl: "https://api.weixin.qq.com/sns/oauth2/access_token",
    apiBase: "https://api.weixin.qq.com/sns",
  },
};

const stateStore = new Map<string, number>();

export function createOAuthState(): string {
  const state = crypto.randomBytes(16).toString("hex");
  stateStore.set(state, Date.now() + 10 * 60_000);
  return state;
}

export function consumeOAuthState(state: string): boolean {
  const exp = stateStore.get(state);
  stateStore.delete(state);
  return exp !== undefined && exp > Date.now();
}

export function oauthStartUrl(provider: "github" | "wechat", redirectUri: string): string | null {
  const cfg = oauthConfig[provider];
  if (!cfg.enabled) return null;
  const state = createOAuthState();
  if (provider === "github") {
    const q = new URLSearchParams({ client_id: cfg.clientId, redirect_uri: redirectUri, scope: "read:user", state });
    return `${cfg.authorizeUrl}?${q}`;
  }
  const q = new URLSearchParams({ appid: cfg.clientId, redirect_uri: redirectUri, response_type: "code", scope: "snsapi_login", state });
  return `${cfg.authorizeUrl}?${q}#wechat_redirect`;
}

export async function oauthExchangeGitHub(code: string, redirectUri: string): Promise<Identity | null> {
  const cfg = oauthConfig.github;
  const tokenRes = await fetch(cfg.tokenUrl, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ client_id: cfg.clientId, client_secret: cfg.clientSecret, code, redirect_uri: redirectUri }),
  });
  const tokenJson = (await tokenRes.json()) as { access_token?: string };
  if (!tokenJson.access_token) return null;
  const userRes = await fetch(`${cfg.apiBase}/user`, {
    headers: { authorization: `Bearer ${tokenJson.access_token}` },
  });
  const user = (await userRes.json()) as { id?: number; login?: string };
  if (!user.id) return null;
  return { id: `github-${user.id}`, name: user.login ?? "github-user", method: "github" };
}

export async function oauthExchangeWechat(code: string): Promise<Identity | null> {
  const cfg = oauthConfig.wechat;
  const q = new URLSearchParams({ appid: cfg.clientId, secret: cfg.clientSecret, code, grant_type: "authorization_code" });
  const tokenRes = await fetch(`${cfg.tokenUrl}?${q}`);
  const tokenJson = (await tokenRes.json()) as { access_token?: string; openid?: string };
  if (!tokenJson.access_token || !tokenJson.openid) return null;
  const infoRes = await fetch(`${cfg.apiBase}/userinfo?access_token=${tokenJson.access_token}&openid=${tokenJson.openid}`);
  const info = (await infoRes.json()) as { nickname?: string };
  return { id: `wechat-${tokenJson.openid}`, name: info.nickname ?? "wechat-user", method: "wechat" };
}
