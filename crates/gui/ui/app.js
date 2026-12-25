"use strict";
// The page only draws and asks. Files, paths and recovered data live in the Rust
// backend, and everything shown here is inserted as text, never as HTML.

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const all = (selector) => [...document.querySelectorAll(selector)];

let file = null; // description of the open file
let secrets = []; // [{name, size}] files waiting to be hidden
let encoded = null; // description of the encoded result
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

function copy(text) {
  // The clipboard API is not available in every webview, so copy a selection.
  const holder = el("pre", { className: "offscreen", textContent: text });
  document.body.append(holder);
  getSelection().selectAllChildren(holder);
  const ok = document.execCommand("copy");
  getSelection().removeAllRanges();
  holder.remove();
  toast(ok ? "Copied" : "Could not copy", { error: !ok });
}

const button = (label, symbol, onclick, style = "btn small") => {
  const node = el("button", { type: "button", className: style, onclick }, label);
  if (symbol) node.prepend(icon(symbol));
  return node;
};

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

for (const peek of all(".peek")) {
  peek.onclick = () => {
    const show = peek.getAttribute("aria-pressed") !== "true";
    peek.setAttribute("aria-pressed", show);
    peek.closest(".panel").querySelectorAll(".input input").forEach((i) => (i.type = show ? "text" : "password"));
  };
}

// ── Navigation ─────────────────────────────────────────────────────────────

async function go(target) {
  page = target;
  $("toast").hidden = true;
  all("[data-page]").forEach((s) => (s.hidden = s.dataset.page !== page));
  $("crumb").textContent = document.querySelector(`[data-page="${page}"]`).dataset.title;
  all("nav [data-go], header [data-go]").forEach((b) => {
    if (b.dataset.go === page) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  document.querySelector("main").scrollTop = 0;
  if (page === "hide") updateHide();
  if (page === "seek") await seek("");
  if (page === "analyze") await analyze();
  if (page === "clean") showClean();
  if (page === "vault") await refreshVault();
  if (page === "history") await showHistory();
  if (page === "settings") $("change-master").reset();
}
all("[data-go]").forEach((b) => (b.onclick = once(() => go(b.dataset.go))));

// ── Open file ──────────────────────────────────────────────────────────────

/** Every page has a box showing the open file, or inviting you to choose one. */
function drawSlots() {
  for (const slot of all("[data-slot]")) {
    const change = el("button", { type: "button", className: "file-box", onclick: once(openFile) });
    if (file) {
      const inside = file.payloads.length ? `${plural(file.payloads.length, "item")} inside` : "Nothing found inside";
      const room = file.capacity === null ? "No fixed limit" : `Room for ${size(Math.max(0, file.capacity - file.used))}`;
      const details = [file.dimensions?.join(" × ").concat(" px"), file.format, size(file.fileSize)].filter(Boolean);
      change.append(
        picture(file.preview, "thumb"),
        el("span", { className: "grow" }, el("strong", { textContent: file.name }), el("small", { textContent: details.join(", ") })),
        el("span", { className: "end" }, el("small", { textContent: slot.dataset.slot === "cover" ? room : inside }), el("u", { textContent: "Change file" })),
      );
    } else {
      change.classList.add("blank");
      change.append(icon("img"), el("span", {}, el("strong", {}, "Drag and drop a file here, or ", el("u", { textContent: "browse files" })), el("small", { textContent: "PNG, BMP, JPEG, WAV or MP3" })));
    }
    slot.replaceChildren(change);
  }
}

/** An image, or the format's name for audio. */
function picture(url, className) {
  return el("span", { className }, url ? el("img", { src: url, alt: "" }) : file.format);
}

function setFile(view) {
  file = view;
  dropEncoded();
  drawSlots();
  for (const id of ["items", "findings", "clean-result"]) $(id).replaceChildren();
  for (const id of ["entropy", "next-step", "clean-info", "clean-go"]) $(id).hidden = !file;
  for (const id of ["unlock-panel", "inside", "unlock-go"]) $(id).hidden = true;
  $("seek-password").value = "";
  if (file) fillTable();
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

const openResult = (target) => once(async () => {
  const view = await call("open_result");
  if (!view) return;
  setFile(view);
  await go(target);
});

/** Empty every form and page. */
function resetWork() {
  for (const id of ["hide-form", "vault-form", "change-master"]) $(id).reset();
  setSecrets([]);
  setFile(null);
}

$("clear").onclick = once(async () => {
  await call("clear_session");
  resetWork();
  await go("home");
  toast("Session cleared");
});

listen("drag", ({ payload }) => document.body.classList.toggle("dragging", payload));
listen("dropped", once(async ({ payload: [x, y] }) => {
  if (!account?.signedIn) return;
  const asSecret = Boolean(document.elementFromPoint(x, y)?.closest('[data-drop="secret"]'));
  const result = await call("accept_drop", { asSecret });
  if (result?.carrier) await showFile(result.carrier);
  if (result?.secrets) setSecrets(result.secrets);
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
      svg("stop", { offset: 0, "stop-color": "#ffffff", "stop-opacity": .13 }),
      svg("stop", { offset: 1, "stop-color": "#ffffff", "stop-opacity": 0 }))),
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

segmented("secret-tabs", (tab) => {
  $("message").hidden = tab !== "text";
  $("add-files").classList.toggle("tall", tab === "file");
});

function setSecrets(list) {
  secrets = list;
  $("files").replaceChildren(...secrets.map((s, position) => {
    const remove = button("", "x", once(async () => {
      const left = await call("remove_secret", { position });
      if (left) setSecrets(left);
    }), "icon");
    remove.setAttribute("aria-label", `Remove ${s.name}`);
    return el("div", { className: "attached" }, icon("file"), el("span", { className: "grow" }, s.name, el("small", { textContent: size(s.size) })), remove);
  }));
  $("add-label").textContent = secrets.length ? "Add another file" : "Add a file";
  dropEncoded();
  updateHide();
}

$("add-files").onclick = once(async () => {
  const list = await call("add_secrets");
  if (list) setSecrets(list);
});

function passwordHint() {
  const [a, b] = [$("password").value, $("password2").value];
  if (b && a !== b) return "The passwords do not match.";
  if (a && a.length < 12) return "Short passwords can be guessed. Aim for 12 characters or more.";
  return "Write it down somewhere safe. It cannot be recovered.";
}

const chosen = (id) => $(id).querySelector('[aria-pressed="true"]').dataset.value;
const toVault = () => chosen("destination") === "vault";
const withAccount = () => toVault() && chosen("lock-with") === "account";
for (const id of ["destination", "lock-with"]) {
  segmented(id, () => {
    dropEncoded();
    updateHide();
  });
}

function updateHide() {
  const encrypt = $("algorithm").value !== "";
  $("password-fields").hidden = !encrypt || withAccount();
  $("hide-note-row").hidden = !toVault();
  $("vault-lock").hidden = !encrypt || !toVault();
  $("lock-text").hidden = !encrypt && !toVault();
  $("lock-text").textContent = !encrypt ? "The vault itself is still encrypted, but a copy you save out of it could be read by anyone."
    : !toVault() ? "Choose a password for this file. Whoever you send it to will need it."
    : withAccount() ? "Opens from your vault without typing anything."
    : "The vault will mark this file as needing a second password. The password itself is not stored.";
  $("hide-go").textContent = toVault() ? "Hide & Store in Vault" : "Encode & Hide";
  $("password-hint").textContent = passwordHint();
  $("engine").replaceChildren(
    el("i", { className: encrypt ? "dot" : "dot off" }),
    encrypt ? $("algorithm").selectedOptions[0].textContent.split(" (")[0] : "Off for new data",
  );

  const overhead = encrypt ? 78 : 17; // header, nonce, salt and tag
  const message = new TextEncoder().encode($("message").value).length;
  const needed = (message ? message + overhead : 0) + secrets.reduce((n, s) => n + s.size + s.name.length + overhead, 0);
  const free = !file || file.capacity === null ? Infinity : Math.max(0, file.capacity - file.used);
  const over = needed > free;
  $("meter-text").textContent = free === Infinity
    ? size(needed)
    : `${size(needed)} of ${size(free)}${over ? ($("compress").checked ? ", may fit compressed" : ", too big") : ""}`;
  $("meter").classList.toggle("over", over);
  $("meter").firstElementChild.style.width = free === Infinity ? "0" : `${Math.min(100, (needed / Math.max(free, 1)) * 100)}%`;
}

/** Forget the result, because the inputs it was made from have changed. */
function dropEncoded() {
  $("output-hint").textContent = encoded && file ? "Something changed. Encode again to see the result" : "Your result will appear here";
  encoded = null;
  $("output").hidden = $("export").hidden = true;
  $("output-empty").hidden = false;
}

$("hide-form").oninput = () => {
  if (encoded) dropEncoded();
  updateHide();
};

$("hide-form").onsubmit = once(async () => {
  const algorithm = $("algorithm").value || null;
  const problem = !file ? "Choose a cover file first"
    : !$("message").value && !secrets.length ? "Type a message or add a file to hide"
    : encoded && toVault() ? "This is already in your vault. Change something to store another"
    : algorithm && !withAccount() && !$("password").value ? "Enter a password, or set encryption to None"
    : algorithm && !withAccount() && $("password").value !== $("password2").value ? "The passwords do not match"
    : "";
  if (problem) return toast(problem, { error: true });
  dropEncoded();
  const request = {
    message: $("message").value,
    algorithm,
    password: algorithm && !withAccount() ? $("password").value : "",
    account: Boolean(algorithm) && withAccount(),
    compress: $("compress").checked,
  };
  $("hide-form").inert = true; // the result must match what is on screen
  const view = await call("encode", { request });
  const stored = view && toVault() ? await call("vault_add", { encoded: true, note: $("hide-note").value }) : null;
  $("hide-form").inert = false;
  if (!view || (toVault() && !stored)) return;
  showEncoded(view);
  if (!stored) return;
  selected = stored.at(-1).id; // highlight it in the vault
  toast(`Stored ${view.name} in your vault`);
});

function showEncoded(view) {
  encoded = view;
  const { change } = view;
  const audio = !file.preview;
  $("toast").hidden = true;
  $("output-empty").hidden = true;
  $("output").hidden = $("export").hidden = false;
  $("before").replaceChildren(picture(file.preview, "fill"));
  $("after").replaceChildren(picture(view.preview, "fill"));

  const percent = (n) => `${n < 0.0001 ? "less than 0.01" : (n * 100).toFixed(n < 0.01 ? 2 : 1)}%`;
  $("map-card").hidden = !view.map;
  if (view.map) {
    $("map").src = view.map;
    $("map-text").textContent = change.largest
      ? `Changes stop ${percent(change.extent)} of the way down the image. No color value moved by more than ${change.largest} out of ${change.peak}.`
      : "No pixels changed.";
  }
  $("no-map").hidden = Boolean(view.map);
  $("no-map").textContent = change
    ? `Changes stop ${percent(change.extent)} of the way through the audio. Everything after that is identical.`
    : `The ${audio ? "audio" : "image"} itself is untouched. Your data was added after the end of it.`;

  const facts = [
    ["Similarity", change?.psnr ? `${change.psnr.toFixed(1)} dB` : "Identical"],
    ["Largest change", change?.largest ? `${change.largest} of ${change.peak.toLocaleString()}` : "None"],
    view.capacity === null ? ["Size added", size(view.added)] : ["Space used", percent(view.used / view.capacity)],
    ["Read-back test", "Passed"],
  ];
  $("metrics").replaceChildren(...facts.map(([k, v]) => el("div", {}, el("dt", { textContent: k }), el("dd", { textContent: v }))));
  $("export-name").textContent = view.name;
  $("export-title").textContent = toVault() ? "In Your Vault" : "Export";
  $("open-vault").hidden = !toVault();
  $("save-encoded").hidden = $("analyze-result").hidden = toVault();
  showSaved(toVault());
}

function showSaved(saved) {
  $("export-state").textContent = `${toVault() ? "Stored in vault" : saved ? "Saved" : "Not saved yet"}, SHA-256 ${encoded.sha256.slice(0, 8)}…${encoded.sha256.slice(-8)}`;
  $("analyze-result").disabled = !saved;
  $("analyze-result").title = saved ? "" : "Save the file first";
}

$("save-encoded").onclick = once(async () => {
  const name = await call("save_encoded");
  if (!name) return;
  $("export-name").textContent = name;
  showSaved(true);
  toast(`Saved ${name}`);
});
$("copy-hash").onclick = () => copy(encoded.sha256);
$("analyze-result").onclick = openResult("analyze");

// ── Seek ───────────────────────────────────────────────────────────────────

const blank = (text) => el("p", { className: "blank-text", textContent: text });

async function seek(password) {
  if (!file) return $("items").replaceChildren(blank("Choose a file to search."));
  if (!file.payloads.length) {
    return $("items").replaceChildren(blank("This file has no HideandSeek data. Steganalysis can look for data hidden by other tools."));
  }
  const result = await call("reveal", { password });
  if (!result) return;
  const open = new Map(result.items.map((i) => [i.index, i]));
  const label = (n) => String(n).padStart(2, "0");
  $("inside").hidden = false;
  $("inside").querySelector("tbody").replaceChildren(...file.payloads.map((p) => el("tr", {},
    el("td", { textContent: `${label(p.index)} ${p.isFile ? "File" : "Message"}` }),
    el("td", { textContent: p.encryption ?? "None" }),
    el("td", { textContent: size(p.storedSize) }))));
  $("items").replaceChildren(...file.payloads.map((p) => {
    const item = open.get(p.index);
    if (item) return recovered(item, label(p.index));
    const damaged = result.damaged.includes(p.index);
    return el("div", { className: "item dim" }, el("em", { textContent: label(p.index) }),
      el("div", { className: "grow" },
        el("strong", { textContent: damaged ? "Damaged item" : `Locked ${p.isFile ? "file" : "message"}` }),
        el("small", { textContent: damaged ? "This cannot be recovered" : password ? "Needs a different password" : "Needs its password" })),
      icon(damaged ? "warn" : "vault"));
  }));
  $("unlock-panel").hidden = $("unlock-go").hidden = !result.locked.length;
  if (result.locked.length) {
    if (password && !result.unlockedNow) toast("That password does not open anything here", { error: true });
    $("seek-password").focus();
  }
}

function recovered(item, label) {
  const save = button("Save", "down", once(async () => {
    const name = await call("save_recovered", { index: item.index });
    if (name) toast(`Saved ${name}`);
  }));
  const buttons = el("div", { className: "actions" }, save);
  if (!item.isFile) buttons.prepend(button("Copy", "copy", () => copy(item.text)));
  return el("div", { className: "item" }, el("em", { textContent: label }),
    el("div", { className: "grow" },
      el("div", { className: "head" },
        el("div", { className: "grow" }, el("strong", { textContent: item.isFile ? item.filename : "Message" }), el("small", { textContent: `${item.isFile ? "File, " : ""}${size(item.size)}` })),
        buttons),
      item.isFile ? null : el("pre", { textContent: item.text })));
}

$("unlock").onsubmit = once(async () => {
  const password = $("seek-password").value;
  if (!password) return;
  $("seek-password").value = "";
  await seek(password);
});

// ── Steganalysis ───────────────────────────────────────────────────────────

const LEVELS = { high: ["warn", "Likely"], suspicious: ["eye", "Possible"], info: ["check", "Info"] };

async function analyze() {
  if (!file) return $("findings").replaceChildren(blank("Choose a file to check."));
  drawChart();
  const findings = await call("analyze");
  if (!findings) return;
  if (!findings.length) return $("findings").replaceChildren(blank("No signs of hidden data found."));
  $("findings").replaceChildren(...findings.map((f) => {
    const [symbol, label] = LEVELS[f.severity];
    const save = f.extract && button("Save data", "down", once(async () => {
      const name = await call("save_finding", { number: f.extract });
      if (name) toast(`Saved ${name}. Treat it as untrusted`);
    }));
    return el("div", { className: "item" },
      el("span", { className: `level ${f.severity}` }, icon(symbol), label),
      el("div", { className: "grow" }, el("strong", { textContent: f.description }), f.hint ? el("small", { textContent: f.hint }) : null),
      save);
  }));
}

// ── Clean ──────────────────────────────────────────────────────────────────

function showClean() {
  if (!$("clean-result").children.length) {
    $("clean-result").replaceChildren(blank(file ? "Nothing cleaned yet." : "Choose a file to clean."));
  }
  if (!file) return;
  $("clean-text").textContent = file.capacity === null
    ? `Anything stored after the end of the ${file.format === "MP3" ? "audio is cut off. Song tags are kept." : "image is cut off. Photo details such as date and location are kept."}`
    : `The lowest bit of every ${file.format === "WAV" ? "audio sample" : "color value"} is cleared and extra metadata is dropped. That destroys data hidden there by most tools, and the change is too small to notice.`;
}

$("clean-go").onclick = once(async () => {
  const result = await call("sanitize");
  if (!result) return;
  const removed = [`${plural(result.payloads, "HideandSeek item")} removed`];
  if (result.trailingBytes) removed.push(`${size(result.trailingBytes)} cut from the end`);
  $("clean-result").replaceChildren(
    el("div", { className: "ready" }, icon("check"),
      el("div", { className: "grow" }, el("strong", { textContent: `Saved ${result.name}` }), el("small", { textContent: removed.join(", ") }))),
    el("div", { className: "buttons" }, button("Analyze the clean copy", "chart", openResult("analyze"), "btn")));
});

// ── Vault ──────────────────────────────────────────────────────────────────

const when = (seconds) => new Date(seconds * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

/** Ask before something that cannot be undone. Closing the box means no. */
function confirmed(question, label) {
  const box = $("confirm");
  $("confirm-text").textContent = question;
  $("confirm-yes").textContent = label;
  box.returnValue = "";
  box.showModal();
  return new Promise((resolve) => {
    box.onclose = () => resolve(box.returnValue === "yes");
  });
}
$("confirm-yes").onclick = () => $("confirm").close("yes");
$("confirm-no").onclick = () => $("confirm").close();

const dangerButton = (label, question, action) =>
  button(label, null, once(async () => {
    if (await confirmed(question, label)) await action();
  }), "btn small danger");

async function refreshVault() {
  const items = await call("vault_status");
  if (items) setVault(items);
}

let vaultItems = [];
let selected = null; // id of the highlighted file
let sort = { by: "added", down: true };

const FLAGS = {
  own: ["vault", "Its own", "Needs its own password"],
  account: ["check", "Account", "Opens with your account"],
  open: ["eye", "None", "Not locked"],
};
/** What is inside, in words. Unknown for files stored by an older version. */
const contains = (item) => (item.contents ? item.contents.join(", ") || "Nothing hidden" : "Open it to find out");

function setVault(items) {
  // Nothing hidden means nothing locked, also for files stored by an older version.
  vaultItems = items.map((i) => (i.contents?.length === 0 ? { ...i, lock: "open" } : i));
  drawVault();
}

function drawVault() {
  const wanted = $("vault-search").value.trim().toLowerCase();
  const text = (i) => [i.name, i.note, contains(i), i.format].join("\n").toLowerCase();
  const key = (i) => (sort.by === "lock" ? i.lock ?? "" : i[sort.by]);
  const compare = (a, b) => (typeof key(a) === "string" ? key(a).localeCompare(key(b), undefined, { numeric: true }) : key(a) - key(b));
  // The backend lists oldest first, which settles ties.
  const shown = vaultItems.map((item, i) => ({ item, i })).filter(({ item }) => text(item).includes(wanted))
    .sort((a, b) => (compare(a.item, b.item) || a.i - b.i) * (sort.down ? -1 : 1)).map(({ item }) => item);
  if (!shown.some((i) => i.id === selected)) selected = shown[0]?.id ?? null;

  $("vault-count").textContent = wanted ? `${shown.length} of ${plural(vaultItems.length, "File")}` : plural(vaultItems.length, "File");
  $("vault-find").hidden = !vaultItems.length;
  $("vault-table").hidden = $("vault-tip").hidden = !shown.length;
  $("vault-empty").hidden = shown.length > 0;
  $("vault-empty").textContent = vaultItems.length ? "Nothing matches your search." : "Nothing here yet. Add a file you already have, or use Hide Data to make one.";
  for (const b of $("vault-table").querySelectorAll("[data-sort]")) {
    const on = b.dataset.sort === sort.by;
    b.closest("th").setAttribute("aria-sort", !on ? "none" : sort.down ? "descending" : "ascending");
  }
  $("vault-table").querySelector("tbody").replaceChildren(...shown.map(vaultRow));
  drawSelected();
}

function vaultRow(item) {
  const flag = FLAGS[item.lock];
  const row = el("tr", { tabIndex: 0 },
    el("td", {}, el("strong", { textContent: item.name }), item.note ? el("small", { textContent: item.note }) : null),
    el("td", { textContent: contains(item) }),
    el("td", {}, flag ? el("span", { className: "with" }, icon(flag[0]), flag[1]) : "Unknown"),
    el("td", { textContent: size(item.size) }),
    el("td", { textContent: new Date(item.added * 1000).toLocaleDateString([], { dateStyle: "medium" }) }));
  row.dataset.id = item.id;
  row.onclick = row.onfocus = () => {
    if (selected === item.id) return;
    selected = item.id;
    drawSelected();
  };
  row.ondblclick = once(() => openStored(item));
  row.onkeydown = (event) => {
    if (event.key === "Enter") row.ondblclick(event);
    const next = { ArrowDown: row.nextElementSibling, ArrowUp: row.previousElementSibling }[event.key];
    if (!next) return;
    event.preventDefault();
    next.focus();
  };
  return row;
}

/** Highlight the selected row and show what can be done with it. */
function drawSelected() {
  for (const row of $("vault-table").querySelectorAll("tbody tr")) row.setAttribute("aria-selected", row.dataset.id === selected);
  const item = vaultItems.find((i) => i.id === selected);
  $("vault-selected").hidden = !item;
  $("vault-item").replaceChildren(...(item ? [stored(item)] : []));
}

$("vault-search").oninput = drawVault;
$("vault-search").onkeydown = (event) => event.key === "Enter" && event.preventDefault();
for (const b of $("vault-table").querySelectorAll("[data-sort]")) {
  b.onclick = () => {
    const by = b.dataset.sort;
    // Text starts at A; sizes and dates start with the biggest and newest.
    sort = { by, down: sort.by === by ? !sort.down : by === "size" || by === "added" };
    drawVault();
  };
}

async function openStored(item) {
  const view = await call("vault_open", { id: item.id });
  if (!view) return;
  setFile(view);
  await go("seek");
  if (item.lock === "own") toast("This file needs its own password");
}

function stored(item) {
  const secret = el("div", { hidden: true });
  const show = item.hasPassword && button("Show password", "eye", once(async () => {
    if (secret.hidden) {
      const password = await call("vault_password", { id: item.id });
      if (password === undefined) return;
      secret.replaceChildren(el("pre", { textContent: password }));
    } else {
      secret.replaceChildren();
    }
    secret.hidden = !secret.hidden;
    show.lastChild.textContent = secret.hidden ? "Show password" : "Hide password";
  }));
  return el("div", { className: "item" }, el("div", { className: "grow" },
    el("strong", { textContent: item.name }),
    el("small", { textContent: `${item.format}, ${size(item.size)}, added ${when(item.added)}` }),
    item.lock ? el("span", { className: `flag ${item.lock}` }, icon(FLAGS[item.lock][0]), FLAGS[item.lock][2]) : null,
    el("p", { textContent: `Contains: ${contains(item)}` }),
    item.note ? el("p", { textContent: `Note: ${item.note}` }) : null,
    secret,
    el("div", { className: "actions" },
      button("Open", "seek", once(() => openStored(item)), "btn small solid"),
      button("Save a copy", "down", once(async () => {
        const name = await call("vault_export", { id: item.id });
        if (name) toast(`Saved ${name}${item.lock === "account" ? ". It opens with your account password, so do not send it to anyone" : ""}`);
      })),
      show || null,
      dangerButton("Delete", `Delete ${item.name} from your vault? This cannot be undone.`, async () => {
        const view = await call("vault_remove", { id: item.id });
        if (view) setVault(view);
      }))));
}

$("vault-form").onsubmit = once(async () => {
  if (!file) return toast("Choose a file to add first", { error: true });
  const view = await call("vault_add", { encoded: false, note: $("vault-note").value });
  if (!view) return;
  $("vault-form").reset();
  selected = view.at(-1).id;
  setVault(view);
  toast(`Added ${file.name}. The original file is still where it was`);
});

// ── Account ────────────────────────────────────────────────────────────────

let account = null; // { username, hasVault, signedIn }
let started = false;

/** Show the app when signed in, and only the sign-in form otherwise. */
function setAccount(view) {
  account = view;
  const locked = !account.signedIn;
  const known = account.hasVault && account.username !== null;
  document.body.classList.toggle("locked", locked);
  $("gate").hidden = !locked;
  $("lock").title = account.username ? `Signed in as ${account.username}` : "";
  $("gate-form").reset();
  all('.peek[aria-pressed="true"]').forEach((peek) => peek.click()); // hide passwords again
  if (!locked) return;
  if ($("confirm").open) $("confirm").close();
  $("toast").hidden = true;
  setVault([]); // may show a password
  $("vault-search").value = "";
  $("change-master").reset();
  $("username").value = account.username ?? "";
  $("gate-title").textContent = known ? "Sign In" : "Create Your Account";
  $("gate-text").textContent = known ? (started ? "The app is locked. Your work is where you left it." : "Welcome back.")
    : account.hasVault ? "You already have a vault. Choose a username and enter the vault's master password, which becomes your account password."
    : "The account exists only on this computer. Its password also locks your vault. It cannot be recovered, so choose one you will remember, with at least 8 characters.";
  $("gate-go").textContent = known ? "Sign In" : "Create Account";
  $("gate-repeat").hidden = account.hasVault;
  $("gate-forgot").hidden = !account.hasVault;
  $(known ? "master" : "username").focus();
}

$("gate-form").onsubmit = once(async () => {
  const [username, password] = [$("username").value, $("master").value];
  const known = account.hasVault && account.username !== null;
  if (!username.trim() || !password) return toast("Enter a username and password", { error: true });
  if (!account.hasVault && password !== $("master2").value) return toast("The passwords do not match", { error: true });
  const view = await call(known ? "sign_in" : "account_create", { username, password });
  if (!view) return;
  $("toast").hidden = true;
  setAccount(view);
  if (!known) resetWork();
  await go(known ? page : "home");
  if (started) return;
  started = true;
  const opened = await call("startup"); // a file the app was opened with
  if (opened) await showFile(opened);
});

const lockApp = async () => {
  const view = await call("sign_out");
  if (view) setAccount(view);
};
$("lock").onclick = once(lockApp);

const deleteAccount = async () => {
  const view = await call("delete_account");
  if (!view) return;
  resetWork();
  setAccount(view);
  toast("Account deleted");
};
$("gate-delete").append(dangerButton("Delete account and vault", "Delete your account and every file in its vault? This cannot be undone.", deleteAccount));
$("delete-account").append(dangerButton("Delete account and vault", "Delete your account and every file in its vault? This cannot be undone.", deleteAccount));

// Compared by clock time, so time spent asleep counts too.
let lastActive = Date.now();
for (const type of ["pointermove", "pointerdown", "keydown", "wheel"]) {
  addEventListener(type, () => (lastActive = Date.now()), { capture: true, passive: true });
}
setInterval(() => {
  const limit = settings?.lockMinutes * 60_000;
  if (limit && account?.signedIn && !busy && Date.now() - lastActive >= limit) lockApp();
}, 5000);

// ── History ────────────────────────────────────────────────────────────────

const ACTIONS = { hid: "Hid data", opened: "Opened hidden data", extracted: "Saved hidden data", analyzed: "Analyzed", cleaned: "Cleaned" };

async function showHistory() {
  const events = await call("list_history");
  if (!events) return;
  $("history-kept").textContent = settings?.keepHistory
    ? "Saved on this computer. You can turn that off in Settings."
    : "Only kept until you close the app or clear the session. You can change that in Settings.";
  $("history-table").hidden = $("history-clear").hidden = !events.length;
  $("history-empty").hidden = events.length > 0;
  $("history-table").querySelector("tbody").replaceChildren(...events.reverse().map((e) =>
    el("tr", {}, ...[when(e.time), ACTIONS[e.action], e.file, e.detail].map((textContent) => el("td", { textContent })))));
}
$("history-clear").append(dangerButton("Clear history", "Clear the whole history? This cannot be undone.", async () => {
  if (await call("clear_history")) await showHistory();
}));

// ── Settings ───────────────────────────────────────────────────────────────

let settings = null;

function applySettings(next) {
  settings = next;
  $("set-algorithm").value = settings.algorithm;
  $("set-compress").checked = settings.compress;
  $("set-lock").value = settings.lockMinutes;
  $("set-history").checked = settings.keepHistory;
  // The defaults are what "Clear session" resets the Hide form to.
  for (const option of $("algorithm").options) option.defaultSelected = option.value === settings.algorithm;
  $("compress").defaultChecked = settings.compress;
  if (encoded) return; // do not disturb a result waiting to be saved
  $("algorithm").value = settings.algorithm;
  $("compress").checked = settings.compress;
  updateHide();
}

$("settings-form").onsubmit = (e) => e.preventDefault();
$("settings-form").onchange = async () => {
  const wanted = {
    algorithm: $("set-algorithm").value,
    compress: $("set-compress").checked,
    lockMinutes: Number($("set-lock").value),
    keepHistory: $("set-history").checked,
  };
  $("settings-form").inert = true; // one save at a time
  const saved = await call("save_settings", { settings: wanted });
  $("settings-form").inert = false;
  applySettings(saved ?? settings);
};

$("change-master").onsubmit = once(async () => {
  const [current, next] = [$("master-current").value, $("master-new").value];
  if (!current || !next) return toast("Fill in the current and new passwords", { error: true });
  if (next !== $("master-new2").value) return toast("The new passwords do not match", { error: true });
  if (!(await call("change_password", { current, new: next }))) return;
  $("change-master").reset();
  toast("Account password changed");
});

// ── Start ──────────────────────────────────────────────────────────────────

document.addEventListener("contextmenu", (e) => {
  if (!e.target.closest("input, textarea, pre")) e.preventDefault();
});

(async () => {
  setFile(null);
  const saved = await call("load_settings");
  if (saved) applySettings(saved);
  else updateHide();
  const status = await call("account_status");
  if (status) setAccount(status);
})();
