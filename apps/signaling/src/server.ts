import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WebSocketServer, type WebSocket } from "ws";
import {
  createToken,
  identityFrom,
  issueCode,
  loginAccount,
  oauthExchangeGitHub,
  oauthExchangeWechat,
  oauthStartUrl,
  registerAccount,
  verifyCode,
  verifyToken,
  consumeOAuthState,
  type LoginMethod,
} from "./auth.ts";

// The signaling server is intentionally stateless beyond room membership:
// it relays SDP/ICE blobs and never sees chat content (that flows P2P).

type PeerInfo = { id: string; name: string };

type ClientMessage =
  | { type: "join"; room: string; peer: PeerInfo; token?: string }
  | { type: "leave" }
  | { type: "signal"; from: string; to: string; payload: unknown };

type ServerMessage =
  | { type: "peers"; peers: PeerInfo[] }
  | { type: "peer-joined"; peer: PeerInfo }
  | { type: "peer-left"; id: string }
  | { type: "signal"; from: string; to: string; payload: unknown }
  | { type: "error"; message: string };

const appRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const webDist = path.join(appRoot, "apps", "web");
const port = Number(process.env.PORT ?? 8787);

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

function json(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

function readBody(req: http.IncomingMessage): Promise<Record<string, string>> {
  return new Promise((resolve) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 10_000) req.destroy();
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(raw || "{}") as Record<string, string>);
      } catch {
        resolve({});
      }
    });
  });
}

function publicOrigin(req: http.IncomingMessage): string {
  return process.env.PUBLIC_URL ?? `http://${req.headers.host ?? `localhost:${port}`}`;
}

async function handleAuth(req: http.IncomingMessage, res: http.ServerResponse, url: URL): Promise<boolean> {
  const route = url.pathname;

  if ((route === "/api/auth/register" || route === "/api/auth/login") && req.method === "POST") {
    const body = await readBody(req);
    const result = route.endsWith("register")
      ? registerAccount(body.username ?? "", body.password ?? "")
      : loginAccount(body.username ?? "", body.password ?? "");
    if (!result.ok || !result.identity) return json(res, 400, { error: result.error }), true;
    return json(res, 200, { token: createToken(result.identity), identity: result.identity }), true;
  }

  if (route === "/api/auth/code" && req.method === "POST") {
    const body = await readBody(req);
    const channel = body.channel as LoginMethod;
    if (channel !== "phone" && channel !== "email") return json(res, 400, { error: "invalid channel" }), true;
    const result = issueCode(channel, body.target ?? "");
    return json(res, result.ok ? 200 : 400, result.ok ? { ok: true, dev_code: result.code } : { error: result.error }), true;
  }

  if (route === "/api/auth/verify" && req.method === "POST") {
    const body = await readBody(req);
    const channel = body.channel as LoginMethod;
    if (channel !== "phone" && channel !== "email") return json(res, 400, { error: "invalid channel" }), true;
    if (!verifyCode(channel, body.target ?? "", body.code ?? "")) return json(res, 401, { error: "wrong or expired code" }), true;
    const name = (body.name ?? "").trim().slice(0, 24) || `${channel}用户`;
    const identity = identityFrom(channel, body.target ?? "", name);
    return json(res, 200, { token: createToken(identity), identity }), true;
  }

  if (route === "/api/auth/me" && req.method === "GET") {
    const identity = verifyToken(url.searchParams.get("token") ?? "");
    return json(res, identity ? 200 : 401, identity ? { identity } : { error: "invalid token" }), true;
  }

  if (route === "/api/auth/github/start" || route === "/api/auth/wechat/start") {
    const provider = route.includes("github") ? "github" : "wechat";
    const redirectUri = `${publicOrigin(req)}/api/auth/${provider}/callback`;
    const startUrl = oauthStartUrl(provider, redirectUri);
    if (!startUrl) return redirect(res, `/?auth_error=${provider}_not_configured`), true;
    return redirect(res, startUrl), true;
  }

  if (route === "/api/auth/github/callback" || route === "/api/auth/wechat/callback") {
    const provider = route.includes("github") ? "github" : "wechat";
    const code = url.searchParams.get("code") ?? "";
    const state = url.searchParams.get("state") ?? "";
    if (!code || !consumeOAuthState(state)) return redirect(res, `/?auth_error=${provider}_bad_state`), true;
    let identity = null;
    try {
      identity = provider === "github"
        ? await oauthExchangeGitHub(code, `${publicOrigin(req)}/api/auth/github/callback`)
        : await oauthExchangeWechat(code);
    } catch {
      identity = null;
    }
    if (!identity) return redirect(res, `/?auth_error=${provider}_failed`), true;
    return redirect(res, `/?token=${createToken(identity)}`), true;
  }

  return false;
}

function redirect(res: http.ServerResponse, location: string): void {
  res.writeHead(302, { location });
  res.end();
}

const server = http.createServer((req, res) => {
  const urlPath = decodeURIComponent(new URL(req.url ?? "/", "http://localhost").pathname);
  const url = new URL(req.url ?? "/", "http://localhost");

  void (async () => {
    if (urlPath.startsWith("/api/auth/")) {
      const handled = await handleAuth(req, res, url);
      if (handled) return;
    }

    const filePath = path.join(webDist, urlPath === "/" ? "index.html" : urlPath);
    if (!filePath.startsWith(webDist) || !fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
      return;
    }
    res.writeHead(200, { "content-type": MIME[path.extname(filePath)] ?? "application/octet-stream" });
    fs.createReadStream(filePath).pipe(res);
  })();
});

const wss = new WebSocketServer({ server, path: "/signaling" });

// room -> socket -> peer info
const rooms = new Map<string, Map<WebSocket, PeerInfo>>();
const socketRoom = new Map<WebSocket, string>();

function send(ws: WebSocket, msg: ServerMessage): void {
  if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(msg));
}

function roomOf(ws: WebSocket): Map<WebSocket, PeerInfo> | undefined {
  const room = socketRoom.get(ws);
  return room ? rooms.get(room) : undefined;
}

function cleanup(ws: WebSocket): void {
  const room = socketRoom.get(ws);
  if (!room) return;
  socketRoom.delete(ws);
  const members = rooms.get(room);
  const info = members?.get(ws);
  members?.delete(ws);
  if (members && members.size === 0) rooms.delete(room);
  if (info && members) {
    for (const peer of members.keys()) send(peer, { type: "peer-left", id: info.id });
  }
}

wss.on("connection", (ws) => {
  ws.on("message", (data) => {
    let msg: ClientMessage;
    try {
      msg = JSON.parse(String(data)) as ClientMessage;
    } catch {
      return send(ws, { type: "error", message: "invalid JSON" });
    }

    if (msg.type === "join") {
      // A verified login identity is authoritative over client-provided info.
      let peer = msg.peer;
      if (msg.token) {
        const identity = verifyToken(msg.token);
        if (!identity) return send(ws, { type: "error", message: "invalid or expired token" });
        peer = { id: identity.id, name: identity.name };
      }
      if (socketRoom.has(ws)) cleanup(ws);
      let members = rooms.get(msg.room);
      if (!members) {
        members = new Map();
        rooms.set(msg.room, members);
      }
      members.set(ws, peer);
      socketRoom.set(ws, msg.room);
      // Tell the newcomer who is already here (it initiates offers to them).
      send(ws, { type: "peers", peers: [...members.values()].filter((p) => p.id !== peer.id) });
      for (const [other, info] of members) {
        if (other !== ws && info.id !== peer.id) {
          send(other, { type: "peer-joined", peer });
        }
      }
      return;
    }

    if (msg.type === "leave") {
      cleanup(ws);
      ws.close();
      return;
    }

    if (msg.type === "signal") {
      const members = roomOf(ws);
      if (!members) return send(ws, { type: "error", message: "not in a room" });
      for (const [peer, info] of members) {
        if (info.id === msg.to) {
          send(peer, { type: "signal", from: msg.from, to: msg.to, payload: msg.payload });
          return;
        }
      }
    }
  });

  ws.on("close", () => cleanup(ws));
  ws.on("error", () => cleanup(ws));
});

server.listen(port, () => {
  console.log(`dchat signaling + static server: http://localhost:${port}`);
});
