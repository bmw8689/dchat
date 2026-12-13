import { ChatClient, type ChatMessage, type PeerInfo } from "@dchat/core";
import { WebRTCTransport } from "@dchat/transport-webrtc";

interface Identity {
  id: string;
  name: string;
  method: string;
}

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
};

const input = (id: string): HTMLInputElement => $<HTMLInputElement>(id);
const joinPanel = $("join-panel");
const chatPanel = $("chat-panel");
const joinForm = $<HTMLFormElement>("join-form");
const sendForm = $<HTMLFormElement>("send-form");
const messages = $("messages");
const peersList = $("peers");
const roomTitle = $("room-title");
const peerCount = $("peer-count");
const statusDot = $("status-dot");
const textInput = input("text-input");
const authStatus = $("auth-status");
const authName = $("auth-name");
const authFeedback = $("auth-feedback");

// crypto.randomUUID is only available in secure contexts; fall back for http://localhost etc.
function generateId(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  if (typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
    return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}

let client: ChatClient | null = null;
let room = "";
let identity: Identity | null = null;
let token: string | null = null;

// ---------- auth ----------

function setSession(newToken: string | null, newIdentity: Identity | null): void {
  token = newToken;
  identity = newIdentity;
  if (newToken) localStorage.setItem("dchat-token", newToken);
  else localStorage.removeItem("dchat-token");
  renderAuth();
}

function renderAuth(): void {
  authStatus.hidden = !identity;
  $("login-tabs").hidden = Boolean(identity);
  for (const form of document.querySelectorAll<HTMLElement>(".login-form")) form.hidden = true;
  if (identity) {
    authName.textContent = `已登录:${identity.name}(${identity.method})`;
  } else {
    const active = $<HTMLElement>(`login-${currentMethod}`);
    active.hidden = false;
  }
}

let currentMethod = "account";

$("login-tabs").addEventListener("click", (ev) => {
  const tab = (ev.target as HTMLElement).closest<HTMLElement>(".tab");
  if (!tab) return;
  currentMethod = tab.dataset.method ?? "guest";
  for (const t of document.querySelectorAll(".tab")) t.classList.toggle("active", t === tab);
  renderAuth();
});

$("logout-btn").addEventListener("click", () => setSession(null, null));

function feedback(text: string): void {
  authFeedback.textContent = text;
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "content-type": "application/json" },
    ...init,
  });
  return (await res.json()) as T;
}

async function sendCode(channel: "phone" | "email"): Promise<void> {
  const target = input(`${channel}-input`).value.trim();
  if (!target) return feedback("请先填写" + (channel === "phone" ? "手机号" : "邮箱"));
  const res = await api<{ ok?: boolean; dev_code?: string; error?: string }>("/api/auth/code", {
    method: "POST",
    body: JSON.stringify({ channel, target }),
  });
  if (!res.ok) return feedback(`发送失败:${res.error}`);
  feedback("验证码已发送(开发模式下同时输出到服务器控制台)");
  if (res.dev_code) input(`${channel}-code`).value = res.dev_code;
}

async function verifyLogin(channel: "phone" | "email"): Promise<void> {
  const res = await api<{ token?: string; identity?: Identity; error?: string }>("/api/auth/verify", {
    method: "POST",
    body: JSON.stringify({
      channel,
      target: input(`${channel}-input`).value.trim(),
      code: input(`${channel}-code`).value.trim(),
      name: input(`${channel}-name`).value.trim(),
    }),
  });
  if (!res.token || !res.identity) return feedback(`登录失败:${res.error}`);
  setSession(res.token, res.identity);
  feedback("");
}

$("phone-send").addEventListener("click", () => void sendCode("phone"));
$("email-send").addEventListener("click", () => void sendCode("email"));

async function accountAuth(route: "login" | "register"): Promise<void> {
  const res = await api<{ token?: string; identity?: Identity; error?: string }>(`/api/auth/${route}`, {
    method: "POST",
    body: JSON.stringify({
      username: input("acct-username").value,
      password: input("acct-password").value,
    }),
  });
  if (!res.token || !res.identity) return feedback(`${route === "register" ? "注册" : "登录"}失败:${res.error}`);
  setSession(res.token, res.identity);
  feedback(route === "register" ? "注册成功,已自动登录" : "");
}

$<HTMLFormElement>("login-account").addEventListener("submit", (ev) => {
  ev.preventDefault();
  void accountAuth("login");
});
$("register-btn").addEventListener("click", () => void accountAuth("register"));
$("login-phone").addEventListener("submit", (ev) => {
  ev.preventDefault();
  void verifyLogin("phone");
});
$("login-email").addEventListener("submit", (ev) => {
  ev.preventDefault();
  void verifyLogin("email");
});

async function restoreSession(): Promise<void> {
  const params = new URLSearchParams(location.search);
  const urlToken = params.get("token");
  const err = params.get("auth_error");
  if (err) feedback(`登录失败:${err.replace(/_/g, " ")}`);
  const candidate = urlToken ?? localStorage.getItem("dchat-token");
  if (!candidate) return;
  history.replaceState(null, "", location.pathname);
  const me = await api<{ identity?: Identity }>(`/api/auth/me?token=${encodeURIComponent(candidate)}`).catch(() => ({}) as { identity?: Identity });
  if (me.identity) setSession(candidate, me.identity);
  else if (urlToken) feedback("登录回调 token 无效");
  else setSession(null, null);
}

// ---------- chat ----------

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function appendMessage(msg: ChatMessage): void {
  const li = document.createElement("li");
  if (msg.from === (identity?.id ?? selfId)) li.classList.add("self");
  const meta = document.createElement("span");
  meta.className = "meta";
  meta.textContent = `${msg.fromName} · ${formatTime(msg.timestamp)}`;
  const bubble = document.createElement("div");
  bubble.className = "bubble";
  bubble.textContent = msg.text;
  li.append(meta, bubble);
  messages.appendChild(li);
  messages.scrollTop = messages.scrollHeight;
}

function renderPeers(peers: PeerInfo[]): void {
  peersList.textContent = "";
  for (const peer of peers) {
    const li = document.createElement("li");
    li.textContent = peer.name;
    peersList.appendChild(li);
  }
  peerCount.textContent = `${peers.length + 1} 人在线`;
}

const selfId = generateId();

joinForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  room = input("room-input").value.trim();
  if (!room) return;
  const guestName = input("guest-name").value.trim();
  if (!identity) {
    if (currentMethod === "guest" && !guestName) return feedback("请填写昵称,或先注册登录账号");
    if (currentMethod !== "guest") return feedback("请先完成登录,或切到「游客」直接聊天");
  }

  const self: PeerInfo = identity
    ? { id: identity.id, name: identity.name }
    : { id: selfId, name: guestName };

  const transport = new WebRTCTransport({ authToken: token ?? undefined });
  client = new ChatClient(transport, self);
  client.on("message", appendMessage);
  client.on("peers", renderPeers);
  client.on("status", (status) => {
    statusDot.dataset.status = status;
  });

  joinPanel.hidden = true;
  chatPanel.hidden = false;
  roomTitle.textContent = `房间 ${room}`;
  void client.connect(room).catch(() => {
    statusDot.dataset.status = "disconnected";
    alert("无法连接信令服务器,请确认服务已启动。");
  });
  textInput.focus();
});

sendForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const text = textInput.value.trim();
  if (!client || !text) return;
  appendMessage(client.sendText(room, text));
  textInput.value = "";
  textInput.focus();
});

$("leave-btn").addEventListener("click", () => {
  void client?.leave();
  client = null;
  messages.textContent = "";
  peersList.textContent = "";
  chatPanel.hidden = true;
  joinPanel.hidden = false;
});

// ---------- donations ----------

const tipModal = $("tip-modal");
for (const trigger of document.querySelectorAll(".tip-trigger")) {
  trigger.addEventListener("click", () => {
    tipModal.hidden = false;
  });
}
$("tip-close").addEventListener("click", () => {
  tipModal.hidden = true;
});
tipModal.addEventListener("click", (ev) => {
  if (ev.target === tipModal) tipModal.hidden = true;
});
$("tip-qr").addEventListener("error", () => {
  ($("tip-qr") as HTMLImageElement).style.display = "none";
  $("tip-note").hidden = false;
});

void restoreSession();
renderAuth();
