"use strict";
// The page only draws and asks. Files, paths and recovered data live in the Rust
// backend, and everything shown here is inserted as text, never as HTML.

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const all = (selector) => [...document.querySelectorAll(selector)];

let file = null; // description of the open file
let secret = null; // {name, size} of the file to hide
let page = "home";
let busy = 0;

// ── Helpers ────────────────────────────────────────────────────────────────

/** Build an element. Children may be nodes or plain strings. */
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c != null));
  return node;
}

function svg(tag, attrs, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  node.append(...children);
  return node;
}

const icon = (name) => svg("svg", { "aria-hidden": "true" }, svg("use", { href: `#i-${name}` }));

function size(bytes) {
  if (bytes < 1000) return `${bytes} byte${bytes === 1 ? "" : "s"}`;
  const units = ["KB", "MB", "GB", "TB"];
  let n = bytes;
  let u = -1;
  do {
    n /= 1000;
    u++;
  } while (n >= 999.5 && u < units.length - 1);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${units[u]}`;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

let toastTimer;
function toast(message, { error = false, action, onAction } = {}) {
  clearTimeout(toastTimer);
  $("toast-text").textContent = message;
  $("toast").classList.toggle("error", error);
  $("toast-action").hidden = !action;
  $("toast-action").textContent = action || "";
  $("toast-action").onclick = () => {
    $("toast").hidden = true;
    onAction();
  };
  $("toast").hidden = false;
  if (!error && !action) toastTimer = setTimeout(() => ($("toast").hidden = true), 5000);
}
$("toast-close").onclick = () => ($("toast").hidden = true);

/** Call the backend, showing progress and any error. Returns undefined on failure. */
async function call(command, args) {
  busy++;
  $("busy").hidden = false;
  try {
    return await invoke(command, args);
  } catch (e) {
    toast(String(e), { error: true });
    return undefined;
  } finally {
    if (--busy === 0) $("busy").hidden = true;
  }
}

/** Run a handler, ignoring repeat clicks until it finishes. */
let acting = false;
const once = (handler) => async (event) => {
  event?.preventDefault?.();
  if (acting) return;
  acting = true;
  try {
    await handler(event);
  } finally {
    acting = false;
  }
};

function segmented(id, onChange) {
  const buttons = [...$(id).children];
  for (const button of buttons) {
    button.onclick = () => {
      buttons.forEach((b) => b.setAttribute("aria-pressed", b === button));
      onChange(button.dataset.value);
    };
  }
}

// ── Navigation ─────────────────────────────────────────────────────────────

async function go(target) {
  if (target !== "home" && !file) {
    await openFile();
    if (!file) return;
  }
  page = target;
  $("toast").hidden = true;
  all("[data-page]").forEach((s) => (s.hidden = s.dataset.page !== page));
  all(".rail [data-go]").forEach((b) => {
    if (b.dataset.go === page) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  document.querySelector("main").scrollTop = 0;
  if (page === "home") drawChart();
  if (page === "hide") updateHide();
  if (page === "reveal") await reveal("");
  if (page === "analyze") await analyze();
  if (page === "sanitize") showSanitize();
}
all("[data-go]").forEach((b) => (b.onclick = once(() => go(b.dataset.go))));

// ── Open file ──────────────────────────────────────────────────────────────

function setFile(view) {
  file = view;
  $("items").replaceChildren();
  $("findings").replaceChildren();
  $("sanitize-result").replaceChildren();
  $("reveal-password").value = "";
  all("[data-needs]").forEach((n) => (n.hidden = (n.dataset.needs === "file") !== Boolean(file)));
  $("chart-mode").hidden = !file;
  $("chip-name").textContent = file ? file.name : "Open a file";
  $("chip-sub").textContent = file ? `${file.format}, ${size(file.fileSize)}` : "Image or audio";
  $("chip-badge").replaceChildren(file ? file.format : icon("open"));
  $("file-chip").title = file ? `${file.name}\nClick to open another file` : "Open a file";
  $("stage").querySelectorAll("img, .glyph").forEach((n) => n.remove());
  if (!file) return;

  $("stage").append(
    file.preview
      ? el("img", { src: file.preview, alt: `Preview of ${file.name}` })
      : el("div", { className: "glyph", textContent: file.format }),
  );
  const free = file.capacity === null ? "No fixed limit" : size(Math.max(0, file.capacity - file.used));
  $("file-facts").replaceChildren(
    ...[["Size", size(file.fileSize)], ["Free space", free], ["Method", file.capacity === null ? "Added at end" : "Low bits"]]
      .flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })]),
  );
  const locked = file.payloads.filter((p) => p.encryption).length;
  const status = (style, text) => el("div", {}, el("i", { className: `led ${style}` }), text);
  $("file-status").replaceChildren(
    ...(file.payloads.length
      ? [status("on", plural(file.payloads.length, "hidden item")), status(locked ? "on" : "warn", locked ? `${locked} encrypted` : "Not encrypted")]
      : [status("", "No HideandSeek data")]),
  );
  fillTable();
  drawChart();
}

async function openFile() {
  const view = await call("choose_carrier");
  if (view) await showFile(view);
}

/** Display a newly opened file, refreshing whichever page is in view. */
async function showFile(view) {
  setFile(view);
  await go(page);
}

$("file-chip").onclick = once(openFile);
$("home-drop").onclick = once(openFile);

$("clear").onclick = once(async () => {
  await call("clear_session");
  $("hide-form").reset();
  setSecret(null);
  updateHide();
  setFile(null);
  await go("home");
  toast("Session cleared");
});

listen("drag", ({ payload }) => {
  $("drag-text").textContent = dropIsSecret() ? "Drop to hide this file" : "Drop to open";
  $("drag-veil").hidden = !payload;
});
const dropIsSecret = () => page === "hide" && secretKind === "file";
listen("dropped", once(async () => {
  const result = await call("accept_drop", { asSecret: dropIsSecret() });
  if (result?.carrier) await showFile(result.carrier);
  if (result?.secret) setSecret(result.secret);
}));

// ── Entropy chart ──────────────────────────────────────────────────────────

const percentRange = (i, n) => `${Math.round((i / n) * 100)}–${Math.round(((i + 1) / n) * 100)}%`;

function fillTable() {
  const n = file.entropy.length;
  $("chart-table").querySelector("tbody").replaceChildren(
    ...file.entropy.map((v, i) =>
      el("tr", {}, el("td", { textContent: percentRange(i, n) }), el("td", { textContent: v.toFixed(2) }))),
  );
}

segmented("chart-mode", (mode) => {
  $("chart").hidden = mode !== "chart";
  $("chart-table").hidden = mode !== "table";
  drawChart();
});

function drawChart() {
  const box = $("chart");
  const { clientWidth: w, clientHeight: h } = box;
  if (!file || !w || !h) return;
  const pad = { left: 30, right: 10, top: 12, bottom: 26 };
  const data = file.entropy.length === 1 ? [file.entropy[0], file.entropy[0]] : file.entropy;
  const n = data.length;
  const x = (i) => pad.left + (i / (n - 1)) * (w - pad.left - pad.right);
  const y = (v) => h - pad.bottom - (v / 8) * (h - pad.top - pad.bottom);

  const mean = data.reduce((a, b) => a + b, 0) / n;
  const root = svg("svg", { role: "img", "aria-label": `Entropy along the file. Average ${mean.toFixed(1)} bits per byte, lowest ${Math.min(...data).toFixed(1)}, highest ${Math.max(...data).toFixed(1)}.` });
  root.append(
    svg("defs", {}, svg("linearGradient", { id: "fade", x1: 0, y1: 0, x2: 0, y2: 1 },
      svg("stop", { offset: 0, "stop-color": "#2ec9c9", "stop-opacity": .2 }),
      svg("stop", { offset: 1, "stop-color": "#2ec9c9", "stop-opacity": 0 }))),
  );
  for (const v of [0, 2, 4, 6, 8]) {
    root.append(
      svg("line", { class: "grid", x1: pad.left, x2: w - pad.right, y1: y(v), y2: y(v) }),
      svg("text", { x: pad.left - 12, y: y(v) + 4, "text-anchor": "end" }, String(v)),
    );
  }
  [["start", "Start"], ["middle", "Middle"], ["end", "End"]].forEach(([anchor, label], i) =>
    root.append(svg("text", { x: pad.left + (i / 2) * (w - pad.left - pad.right), y: h - 6, "text-anchor": anchor }, label)));

  const line = data.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join("");
  const cross = svg("line", { class: "cross", y1: pad.top, y2: y(0), visibility: "hidden" });
  const marker = svg("circle", { class: "marker", r: 5, visibility: "hidden" });
  root.append(
    svg("path", { class: "area", d: `${line}L${x(n - 1)} ${y(0)}L${x(0)} ${y(0)}Z` }),
    svg("path", { class: "series", fill: "none", d: line }),
    cross, marker,
  );
  const tip = el("div", { className: "tip", hidden: true });
  box.replaceChildren(root, tip);

  const hide = () => {
    tip.hidden = true;
    cross.setAttribute("visibility", "hidden");
    marker.setAttribute("visibility", "hidden");
  };
  box.onpointerleave = hide;
  box.onpointermove = (event) => {
    const at = event.clientX - box.getBoundingClientRect().left;
    const i = Math.max(0, Math.min(n - 1, Math.round(((at - pad.left) / (w - pad.left - pad.right)) * (n - 1))));
    cross.setAttribute("x1", x(i));
    cross.setAttribute("x2", x(i));
    marker.setAttribute("cx", x(i));
    marker.setAttribute("cy", y(data[i]));
    cross.setAttribute("visibility", "visible");
    marker.setAttribute("visibility", "visible");
    const range = file.entropy.length === 1 ? "Whole file" : `${percentRange(i, n)} of file`;
    tip.replaceChildren(`${data[i].toFixed(2)} bits per byte`, el("small", { textContent: range }));
    tip.hidden = false;
    const flip = x(i) > w / 2;
    tip.style.left = flip ? "" : `${x(i) + 12}px`;
    tip.style.right = flip ? `${w - x(i) + 12}px` : "";
    tip.style.top = `${Math.min(y(data[i]) + 10, h - 80)}px`;
  };
}
new ResizeObserver(drawChart).observe($("chart"));

// ── Hide ───────────────────────────────────────────────────────────────────

let secretKind = "text";
segmented("secret-kind", (kind) => {
  secretKind = kind;
  $("message").hidden = kind !== "text";
  $("secret-drop").hidden = kind !== "file";
  updateHide();
});

function setSecret(view) {
  secret = view;
  $("secret-name").textContent = secret ? secret.name : "Drop a file here, or click to choose";
  $("secret-size").textContent = secret ? `${size(secret.size)}. Click to change` : "Any type of file";
  updateHide();
}

$("secret-drop").onclick = once(async () => {
  const view = await call("choose_secret");
  if (view) setSecret(view);
});

function passwordProblem() {
  const [a, b] = [$("password").value, $("password2").value];
  if (!a) return "Use a long password. It cannot be recovered if you forget it.";
  if (b && a !== b) return "The passwords do not match.";
  if (a.length < 12) return "Short passwords can be guessed. Aim for 12 characters or more.";
  return "";
}

function updateHide() {
  if (!file) return;
  const raw = secretKind === "text" ? new TextEncoder().encode($("message").value).length : secret?.size ?? 0;
  const name = secretKind === "file" && secret ? secret.name.length : 0;
  const needed = raw ? raw + name + ($("encrypt").checked ? 78 : 17) : 0; // header, nonce, salt and tag
  const free = file.capacity === null ? Infinity : Math.max(0, file.capacity - file.used);
  const over = needed > free;
  const squeeze = over && $("compress").checked;
  $("meter-text").textContent = free === Infinity
    ? `${size(needed)}, no fixed limit`
    : `${size(needed)} of ${size(free)}${squeeze ? ", may fit once compressed" : over ? ", too big" : ""}`;
  $("meter-text").classList.toggle("over-text", over);
  $("meter").classList.toggle("over", over);
  $("meter").hidden = free === Infinity;
  $("meter").firstElementChild.style.width = `${Math.min(100, (needed / Math.max(free, 1)) * 100)}%`;
  $("encrypt-fields").hidden = !$("encrypt").checked;
  $("password-hint").textContent = passwordProblem();
}
$("hide-form").oninput = updateHide;

$("show-password").onchange = (e) => {
  for (const id of ["password", "password2"]) $(id).type = e.target.checked ? "text" : "password";
};

$("hide-form").onsubmit = once(async () => {
  const encrypt = $("encrypt").checked;
  if (secretKind === "text" && !$("message").value) return toast("Type a message to hide", { error: true });
  if (secretKind === "file" && !secret) return toast("Choose a file to hide", { error: true });
  if (encrypt && !$("password").value) return toast("Enter a password, or turn encryption off", { error: true });
  if (encrypt && $("password").value !== $("password2").value) return toast("The passwords do not match", { error: true });
  const request = {
    message: secretKind === "text" ? $("message").value : null,
    encrypt,
    algorithm: $("algorithm").value,
    password: encrypt ? $("password").value : "",
    compress: $("compress").checked,
  };
  const name = await call("hide", { request });
  if (!name) return;
  $("message").value = $("password").value = $("password2").value = "";
  if (secret) call("forget_secret");
  setSecret(null);
  toast(`Saved ${name}`, { action: "Open it", onAction: openResult });
});

const openResult = once(async () => {
  const view = await call("open_result");
  if (!view) return;
  setFile(view);
  await go("home");
});

// ── Reveal ─────────────────────────────────────────────────────────────────

async function reveal(password) {
  $("unlock").hidden = true;
  if (!file.payloads.length) {
    $("items").replaceChildren(el("p", { className: "empty", textContent: "This file has no HideandSeek data. Analyze can look for data hidden by other tools." }));
    return;
  }
  const result = await call("reveal", { password });
  if (!result) return;
  const open = new Map(result.items.map((i) => [i.index, i]));
  $("items").replaceChildren(...file.payloads.map((p) => {
    const item = open.get(p.index);
    if (item) return openItem(item);
    const damaged = result.damaged.includes(p.index);
    return row(p.index, p.isFile ? "File" : "Message", damaged
      ? "Damaged and cannot be recovered"
      : `Locked with ${p.encryption}, ${size(p.storedSize)}`);
  }));
  $("unlock").hidden = !result.locked.length;
  if (result.locked.length) {
    $("unlock-label").textContent = `Password for ${plural(result.locked.length, "locked item")}`;
    if (password && !result.unlockedNow) toast("That password does not open anything here", { error: true });
    $("reveal-password").focus();
  }
}

function row(index, title, detail, body, ...buttons) {
  return el("div", { className: "item" },
    el("b", { textContent: String(index).padStart(2, "0") }),
    el("div", { className: "grow" }, el("strong", { textContent: title }), el("small", { textContent: detail }), body),
    el("div", { className: "actions" }, ...buttons));
}

function openItem(item) {
  const save = el("button", { className: "ghost", textContent: "Save" });
  save.onclick = once(async () => {
    const name = await call("save_recovered", { index: item.index });
    if (name) toast(`Saved ${name}`);
  });
  if (item.isFile) return row(item.index, item.filename, `File, ${size(item.size)}`, null, save);
  const text = el("pre", { textContent: item.text });
  const copy = el("button", { className: "ghost", textContent: "Copy" });
  copy.onclick = () => {
    getSelection().selectAllChildren(text);
    const ok = document.execCommand("copy");
    getSelection().removeAllRanges();
    toast(ok ? "Copied" : "Could not copy. Select the text instead", { error: !ok });
  };
  return row(item.index, "Message", size(item.size), text, copy, save);
}

$("unlock").onsubmit = once(async () => {
  const password = $("reveal-password").value;
  if (!password) return;
  $("reveal-password").value = "";
  await reveal(password);
});

// ── Analyze ────────────────────────────────────────────────────────────────

const LEVELS = { high: ["analyze", "Likely"], suspicious: ["reveal", "Possible"], info: ["sanitize", "Info"] };

async function analyze() {
  const findings = await call("analyze");
  if (!findings) return;
  if (!findings.length) {
    $("findings").replaceChildren(el("p", { className: "empty", textContent: "No signs of hidden data found." }));
    return;
  }
  $("findings").replaceChildren(...findings.map((f) => {
    const [symbol, label] = LEVELS[f.severity];
    let save = null;
    if (f.extract) {
      save = el("button", { className: "ghost", textContent: "Save data" });
      save.onclick = once(async () => {
        const name = await call("save_finding", { number: f.extract });
        if (name) toast(`Saved ${name}. Treat it as untrusted`);
      });
    }
    return el("div", { className: "item" },
      el("span", { className: `level ${f.severity}` }, icon(symbol), label),
      el("div", { className: "grow" }, el("strong", { textContent: f.description }), f.hint ? el("small", { textContent: f.hint }) : null),
      save);
  }));
}

// ── Sanitize ───────────────────────────────────────────────────────────────

function showSanitize() {
  $("sanitize-text").textContent = file.capacity === null
    ? `Removes anything stored after the end of the ${file.format} data. ${file.format === "MP3" ? "Song tags" : "Photo details such as date and location"} are kept.`
    : `Clears the lowest bit of every ${file.format === "WAV" ? "audio sample" : "pixel"} and drops extra metadata, which destroys data hidden there by most tools. The change is too small to notice.`;
}

$("sanitize-go").onclick = once(async () => {
  const result = await call("sanitize");
  if (!result) return;
  const removed = [plural(result.payloads, "HideandSeek item") + " removed"];
  if (result.trailingBytes) removed.push(`${size(result.trailingBytes)} cut from the end`);
  const open = el("button", { className: "ghost", textContent: "Open it" });
  open.onclick = openResult;
  $("sanitize-result").replaceChildren(
    el("div", { className: "item" }, el("div", { className: "grow" }, el("strong", { textContent: `Saved ${result.name}` }), el("small", { textContent: removed.join(", ") })), open));
});

// ── Start ──────────────────────────────────────────────────────────────────

document.addEventListener("contextmenu", (e) => {
  if (!e.target.closest("input, textarea, pre")) e.preventDefault();
});

function showDate() {
  const now = new Date();
  $("date-day").textContent = now.toLocaleDateString(undefined, { day: "numeric", month: "long" });
  $("date-year").textContent = now.getFullYear();
}
showDate();
setInterval(showDate, 60_000);

(async () => {
  setFile(null);
  await go("home");
  const view = await call("startup");
  if (view) await showFile(view);
})();
