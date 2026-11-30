// ⚠️ ВПИШИ СЮДА СВОЮ ССЫЛКУ ОТ RENDER:
const DEFAULT_SERVER_URL = "https://coffline-server.onrender.com";

// --- Состояние ---
let serverHttpUrl = localStorage.getItem("coffline_server") || DEFAULT_SERVER_URL;
let myName = localStorage.getItem("coffline_nick") || "";
let roomId = "";
let roomKeyB64 = "";
let roomCryptoKey = null;
let ws = null;
let reconnectTimer = null;
let spyMode = false;
const chatHistory = [];

const BAD_PARAMS = [
  "_t", "_r", "si", "igsh", "igshid", "fbclid", "gclid",
  "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
  "share_app_id", "sender_device", "is_from_webapp"
];

// --- Элементы ---
const statusDot = document.getElementById("statusDot");
const statusText = document.getElementById("statusText");
const welcomeScreen = document.getElementById("welcomeScreen");
const welcomeTitle = document.getElementById("welcomeTitle");
const welcomeDesc = document.getElementById("welcomeDesc");
const welcomeNameInput = document.getElementById("welcomeNameInput");
const welcomeActionBtn = document.getElementById("welcomeActionBtn");
const manualJoinWrap = document.getElementById("manualJoinWrap");
const showPasteBtn = document.getElementById("showPasteBtn");
const pasteBox = document.getElementById("pasteBox");
const pasteLinkInput = document.getElementById("pasteLinkInput");
const pasteJoinBtn = document.getElementById("pasteJoinBtn");

const mainApp = document.getElementById("mainApp");
const shareInviteBtn = document.getElementById("shareInviteBtn");
const leaveRoomBtn = document.getElementById("leaveRoomBtn");
const messagesEl = document.getElementById("messages");
const chatForm = document.getElementById("chatForm");
const msgInput = document.getElementById("msgInput");

const openSettingsBtn = document.getElementById("openSettingsBtn");
const settingsModal = document.getElementById("settingsModal");
const settingsNickInput = document.getElementById("settingsNickInput");
const toggleSpyBtn = document.getElementById("toggleSpyBtn");
const serverUrlInput = document.getElementById("serverUrlInput");
const saveSettingsBtn = document.getElementById("saveSettingsBtn");
const closeSettingsBtn = document.getElementById("closeSettingsBtn");
const toastEl = document.getElementById("toast");

let pendingInvite = null; // если зашли по ссылке-приглашению

// --- Помощники ---
function showToast(text) {
  toastEl.textContent = text;
  toastEl.classList.remove("hidden");
  setTimeout(() => toastEl.classList.add("hidden"), 2500);
}

function setStatus(state, label) {
  statusDot.className = "dot " + state;
  statusText.textContent = label;
}

function toB64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64Url(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function parseInviteFromString(str) {
  try {
    const hashPart = str.includes("#") ? str.split("#")[1] : str;
    const params = new URLSearchParams(hashPart);
    const r = params.get("r");
    const k = params.get("k");
    if (r && k) return { r, k };
  } catch {}
  return null;
}

function getInviteUrl() {
  const base = window.location.href.split("#")[0];
  return `${base}#r=${encodeURIComponent(roomId)}&k=${encodeURIComponent(roomKeyB64)}`;
}

// --- Шифрование AES-256-GCM + выравнивание пакетов ---
async function createNewRoom() {
  if (!window.crypto?.subtle) {
    alert("Открой через localhost или HTTPS, чтобы работала защита!");
    return false;
  }
  const rnd = crypto.getRandomValues(new Uint8Array(8));
  roomId = "cof_" + toB64Url(rnd);
  roomCryptoKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", roomCryptoKey));
  roomKeyB64 = toB64Url(raw);
  history.replaceState(null, "", `#r=${encodeURIComponent(roomId)}&k=${encodeURIComponent(roomKeyB64)}`);
  return true;
}

async function loadRoom(r, k) {
  if (!window.crypto?.subtle) return false;
  try {
    const keyBytes = fromB64Url(k);
    roomCryptoKey = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, true, ["encrypt", "decrypt"]);
    roomId = r.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64);
    roomKeyB64 = k;
    history.replaceState(null, "", `#r=${encodeURIComponent(roomId)}&k=${encodeURIComponent(roomKeyB64)}`);
    return true;
  } catch {
    showToast("Ссылка-приглашение повреждена");
    return false;
  }
}

async function encryptPayload(obj) {
  const data = new TextEncoder().encode(JSON.stringify(obj));
  const blockSize = Math.max(256, Math.ceil((data.length + 2) / 256) * 256);
  const padded = new Uint8Array(blockSize);
  crypto.getRandomValues(padded);
  padded[0] = (data.length >> 8) & 0xff;
  padded[1] = data.length & 0xff;
  padded.set(data, 2);

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, roomCryptoKey, padded);
  return {
    iv: toB64Url(iv),
    ciphertext: toB64Url(new Uint8Array(cipherBuf)),
    wireSizeBytes: iv.length + cipherBuf.byteLength,
    time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
  };
}

async function decryptPayload(packet) {
  const iv = fromB64Url(packet.iv);
  const cipherBytes = fromB64Url(packet.ciphertext);
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, roomCryptoKey, cipherBytes);
  const dec = new Uint8Array(plainBuf);
  const len = (dec[0] << 8) | dec[1];
  return JSON.parse(new TextDecoder().decode(dec.slice(2, 2 + len)));
}

// --- Сеть ---
async function connectSocket() {
  clearTimeout(reconnectTimer);
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  if (!roomId || !roomCryptoKey) return;

  setStatus("waking", "Подключаемся...");
  try {
    await fetch(serverHttpUrl.replace(/\/+$/, "") + "/health", { mode: "no-cors" });
  } catch {}

  const wsUrl = serverHttpUrl.replace(/\/+$/, "").replace(/^http/i, "ws") + "/?room=" + encodeURIComponent(roomId);
  ws = new WebSocket(wsUrl);

  ws.onopen = async () => {
    setStatus("online", "На связи 🔒");
    // Сообщаем собеседнику по шифрованному каналу, что мы зашли
    await sendEncryptedPacket({ kind: "hello", sender: myName });
  };

  ws.onmessage = async (event) => {
    try {
      const rawText = typeof event.data === "string" ? event.data : await event.data.text();
      const packet = JSON.parse(rawText);
      if (!packet.iv || !packet.ciphertext) return;

      const p = await decryptPayload(packet);
      if (p.kind === "chat") {
        chatHistory.push({ fromMe: false, packet });
        await renderChat();
      } else if (p.kind === "hello") {
        addSystemPill(`👋 ${p.sender || "Друг"} зашёл(а) в чат`);
        await sendEncryptedPacket({ kind: "hello_ack", sender: myName });
      } else if (p.kind === "hello_ack") {
        addSystemPill(`👋 ${p.sender || "Друг"} уже тут`);
      } else if (p.kind === "ttt") {
        handleRemoteTtt(p);
      }
    } catch {}
  };

  ws.onclose = () => {
    setStatus("offline", "Переподключение...");
    reconnectTimer = setTimeout(connectSocket, 4000);
  };

  ws.onerror = () => setStatus("offline", "Нет связи");
}

async function sendEncryptedPacket(payloadObj) {
  if (!roomCryptoKey) return null;
  const packet = await encryptPayload(payloadObj);
  if (ws && ws.readyState === 1) ws.send(JSON.stringify(packet));
  return packet;
}

// --- Чат и рендер ---
function cleanUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    BAD_PARAMS.forEach((p) => u.searchParams.delete(p));
    return u.toString();
  } catch { return rawUrl; }
}

function cleanTextLinks(text) {
  return text.replace(/https?:\/\/[^\s<]+/g, (m) => cleanUrl(m));
}

function addSystemPill(text) {
  const div = document.createElement("div");
  div.className = "sys-msg";
  div.textContent = text;
  messagesEl.appendChild(div);
  messagesEl.scrollTop = messagesEl.scrollHeight;
}

function showWelcomeInviteCard() {
  const card = document.createElement("div");
  card.className = "sys-card";
  const b = document.createElement("b");
  b.textContent = "Чат готов! Ждём собеседника ☕";
  const p = document.createElement("p");
  p.className = "muted";
  p.textContent = "Нажми «Позвать друга» сверху и отправь ссылку в Telegram или WhatsApp. Другу даже не нужно ничего скачивать.";
  card.appendChild(b);
  card.appendChild(p);
  messagesEl.appendChild(card);
}

function appendTextWithLinks(container, text) {
  text.split(/(https?:\/\/[^\s<]+)/g).forEach((part) => {
    if (/^https?:\/\//.test(part)) {
      const a = document.createElement("a");
      a.href = part; a.textContent = part;
      a.target = "_blank"; a.rel = "noopener noreferrer";
      container.appendChild(a);
    } else {
      container.appendChild(document.createTextNode(part));
    }
  });
}

async function renderChat() {
  messagesEl.innerHTML = "";
  if (chatHistory.length === 0) showWelcomeInviteCard();

  for (const item of chatHistory) {
    const div = document.createElement("div");
    if (spyMode) {
      div.className = "msg spy";
      div.textContent = `📦 ${item.fromMe ? "ИСХ" : "ВХ"} (${item.packet.wireSizeBytes} Б)\nIV: ${item.packet.iv}\nDATA: ${item.packet.ciphertext.slice(0, 60)}...`;
    } else {
      div.className = "msg " + (item.fromMe ? "me" : "peer");
      try {
        const p = await decryptPayload(item.packet);
        const sEl = document.createElement("div");
        sEl.className = "msg-sender";
        sEl.textContent = p.sender || "Гость";
        div.appendChild(sEl);

        const bEl = document.createElement("div");
        appendTextWithLinks(bEl, p.text);
        div.appendChild(bEl);
      } catch {
        div.textContent = "🔒 [Не расшифровано]";
      }
    }
    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.textContent = item.packet.time;
    div.appendChild(meta);
    messagesEl.appendChild(div);
  }
  messagesEl.scrollTop = messagesEl.scrollHeight;
}

// --- Логика входа ---
async function enterMainApp() {
  welcomeScreen.classList.add("hidden");
  mainApp.classList.remove("hidden");
  await renderChat();
  connectSocket();
}

welcomeActionBtn.addEventListener("click", async () => {
  const name = welcomeNameInput.value.trim();
  if (!name) { showToast("Введи своё имя!"); return; }
  myName = name;
  localStorage.setItem("coffline_nick", myName);

  const ok = pendingInvite ? await loadRoom(pendingInvite.r, pendingInvite.k) : await createNewRoom();
  if (ok) enterMainApp();
});

showPasteBtn.addEventListener("click", () => pasteBox.classList.toggle("hidden"));

pasteJoinBtn.addEventListener("click", async () => {
  const name = welcomeNameInput.value.trim();
  if (!name) { showToast("Сначала введи своё имя!"); return; }
  const inv = parseInviteFromString(pasteLinkInput.value.trim());
  if (!inv) { showToast("Это не похоже на ссылку-приглашение!"); return; }

  myName = name;
  localStorage.setItem("coffline_nick", myName);
  if (await loadRoom(inv.r, inv.k)) enterMainApp();
});

// --- Кнопки в чате и приглашение ---
shareInviteBtn.addEventListener("click", async () => {
  const url = getInviteUrl();
  if (navigator.share) {
    try {
      await navigator.share({
        title: "Заходи в мой приватный чат Coffline ☕",
        text: "Жми на ссылку, чтобы зайти в защищённый чат или поиграть:",
        url
      });
      return;
    } catch {}
  }
  try {
    await navigator.clipboard.writeText(url);
    showToast("✅ Ссылка скопирована! Отправь её другу");
  } catch {
    prompt("Скопируй и отправь другу эту ссылку:", url);
  }
});

leaveRoomBtn.addEventListener("click", () => {
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  roomId = ""; roomCryptoKey = null; chatHistory.length = 0; pendingInvite = null;
  history.replaceState(null, "", window.location.pathname);
  setStatus("offline", "Отключен");
  mainApp.classList.add("hidden");
  welcomeScreen.classList.remove("hidden");
  welcomeTitle.textContent = "Приватный чат за 2 секунды";
  welcomeActionBtn.textContent = "☕ Создать новый чат";
  manualJoinWrap.classList.remove("hidden");
});

chatForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const raw = msgInput.value.trim();
  if (!raw) return;
  const cleaned = cleanTextLinks(raw);
  const packet = await sendEncryptedPacket({ kind: "chat", sender: myName, text: cleaned });
  if (packet) {
    chatHistory.push({ fromMe: true, packet });
    msgInput.value = "";
    await renderChat();
  }
});

// --- Вкладки ---
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

// --- Безопасные ссылки ---
document.getElementById("cleanOpenBtn").addEventListener("click", () => {
  const val = document.getElementById("urlInput").value.trim();
  if (!val) return;
  const fixed = cleanUrl(val.startsWith("http") ? val : "https://" + val);
  const a = document.getElementById("cleanLinkAnchor");
  a.href = fixed; a.textContent = fixed;
  document.getElementById("cleanResult").classList.remove("hidden");
});
document.querySelectorAll(".qbtn").forEach((b) => {
  b.addEventListener("click", () => window.open(b.dataset.url, "_blank", "noopener,noreferrer"));
});

// --- Игры ---
const tttPanel = document.getElementById("tttPanel");
const customPanel = document.getElementById("customPanel");
const tttBoardEl = document.getElementById("tttBoard");
const tttStatusEl = document.getElementById("tttStatus");
let tttCells = Array(9).fill("");
let nextMark = "X";

function checkWinner(b) {
  const lines = [[0,1,2],[3,4,5],[6,7,8],[0,3,6],[1,4,7],[2,5,8],[0,4,8],[2,4,6]];
  for (const [a, c, d] of lines) if (b[a] && b[a] === b[c] && b[a] === b[d]) return b[a];
  return b.every(Boolean) ? "DRAW" : null;
}

function renderTtt() {
  tttBoardEl.innerHTML = "";
  const win = checkWinner(tttCells);
  if (win === "DRAW") tttStatusEl.textContent = "🤝 Ничья!";
  else if (win) tttStatusEl.textContent = "🏆 Победили: " + win;
  else tttStatusEl.textContent = "Сейчас ходит: " + nextMark;

  tttCells.forEach((val, idx) => {
    const btn = document.createElement("button");
    btn.className = "ttt-cell";
    btn.textContent = val;
    btn.onclick = async () => {
      if (val || win) return;
      tttCells[idx] = nextMark;
      const played = nextMark;
      nextMark = nextMark === "X" ? "O" : "X";
      renderTtt();
      await sendEncryptedPacket({ kind: "ttt", action: "move", idx, mark: played });
    };
    tttBoardEl.appendChild(btn);
  });
}

function handleRemoteTtt(p) {
  if (p.action === "reset") { tttCells = Array(9).fill(""); nextMark = "X"; }
  else if (p.action === "move" && typeof p.idx === "number") {
    tttCells[p.idx] = p.mark;
    nextMark = p.mark === "X" ? "O" : "X";
  }
  renderTtt();
}

document.getElementById("tttResetBtn").addEventListener("click", async () => {
  tttCells = Array(9).fill(""); nextMark = "X"; renderTtt();
  await sendEncryptedPacket({ kind: "ttt", action: "reset" });
});

document.getElementById("openDevAppsBtn").addEventListener("click", () => {
  tttPanel.classList.add("hidden"); customPanel.classList.remove("hidden");
});
document.getElementById("backToTttBtn").addEventListener("click", () => {
  customPanel.classList.add("hidden"); tttPanel.classList.remove("hidden");
});

const appSandbox = document.getElementById("appSandbox");
const DEMO_GAME_HTML = `<!doctype html><html><body style="margin:0;height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;background:#110d0b;color:#f5ebe0;font-family:sans-serif;"><h2 style="margin:0 0 8px;">☕ Кофе-Тапалка</h2><p id="sc" style="color:#2ceaa3;font-size:2.2rem;margin:8px;">0</p><button id="tap" style="padding:16px 32px;font-size:1.1rem;border:none;border-radius:12px;background:#d4a373;color:#110d0b;font-weight:bold;">ТАП!</button><button id="send" style="margin-top:16px;padding:10px 18px;border:1px solid #2ceaa3;border-radius:8px;background:transparent;color:#2ceaa3;">📤 Кинуть рекорд в чат</button><script>let s=0;document.getElementById("tap").onclick=()=>{s++;document.getElementById("sc").textContent=s;};document.getElementById("send").onclick=()=>{parent.postMessage({type:"COFFLINE_SEND",text:"🎮 Мой рекорд в тапалке: "+s+"!"},"*");};<\/script></body></html>`;

document.getElementById("loadDemoBtn").addEventListener("click", () => (appSandbox.srcdoc = DEMO_GAME_HTML));
document.getElementById("toggleCodeBtn").addEventListener("click", () => {
  const ed = document.getElementById("editorBox");
  ed.classList.toggle("hidden");
  const ta = document.getElementById("htmlCodeInput");
  if (!ta.value) ta.value = DEMO_GAME_HTML;
});
document.getElementById("runCustomBtn").addEventListener("click", () => {
  appSandbox.srcdoc = document.getElementById("htmlCodeInput").value;
  document.getElementById("editorBox").classList.add("hidden");
});

window.addEventListener("message", async (e) => {
  if (e.source !== appSandbox.contentWindow) return;
  if (e.data?.type === "COFFLINE_SEND" && typeof e.data.text === "string") {
    const packet = await sendEncryptedPacket({ kind: "chat", sender: myName, text: e.data.text.slice(0, 300) });
    if (packet) {
      chatHistory.push({ fromMe: true, packet });
      await renderChat();
      showToast("Рекорд отправлен в чат!");
    }
  }
});

// --- Настройки (для технарей) ---
openSettingsBtn.addEventListener("click", () => {
  settingsNickInput.value = myName;
  serverUrlInput.value = serverHttpUrl;
  settingsModal.classList.remove("hidden");
});
closeSettingsBtn.addEventListener("click", () => settingsModal.classList.add("hidden"));
toggleSpyBtn.addEventListener("click", async () => {
  spyMode = !spyMode;
  toggleSpyBtn.textContent = spyMode ? "👁️ Показать зашифрованные пакеты: ВКЛ" : "👁️ Показать зашифрованные пакеты: ВЫКЛ";
  await renderChat();
});
saveSettingsBtn.addEventListener("click", () => {
  const n = settingsNickInput.value.trim();
  const s = serverUrlInput.value.trim();
  if (n) { myName = n; localStorage.setItem("coffline_nick", myName); }
  if (s) { serverHttpUrl = s.startsWith("http") ? s : "https://" + s; localStorage.setItem("coffline_server", serverHttpUrl); }
  settingsModal.classList.add("hidden");
  showToast("Сохранено!");
  if (roomId) connectSocket();
});

// --- Старт приложения ---
renderTtt();
welcomeNameInput.value = myName;
pendingInvite = parseInviteFromString(window.location.hash);

if (pendingInvite) {
  if (myName) {
    loadRoom(pendingInvite.r, pendingInvite.k).then((ok) => ok && enterMainApp());
  } else {
    welcomeTitle.textContent = "Тебя позвали в закрытый чат ☕";
    welcomeDesc.textContent = "Напиши своё имя и сразу попадёшь в переписку с другом.";
    welcomeActionBtn.textContent = "🚪 Войти в чат";
    manualJoinWrap.classList.add("hidden");
  }
} else {
  setStatus("offline", "Готов к старту");
}
