"use strict";
// Paths, user agents and addresses come from attackers: only ever set them as text.
(() => {
  const VISIBLE_MS = 3000;
  const HIDDEN_MS = 45000;
  const AWAY_MS = 15 * 60000;
  const MODES = ["Normal", "Diawasi", "Zona tantangan", "Zona labirin"];
  const LEVELS = {
    monitor: ["Pantau", "Semua request diteruskan. Serangan hanya dicatat, tidak dihentikan."],
    challenge: ["Tantangan", "Aktor mencurigakan harus menyelesaikan proof-of-work. Tidak ada yang masuk labirin."],
    full: ["Penuh", "Aktor mencurigakan mendapat proof-of-work, lalu labirin."],
  };
  const RULES = { allow: "Dibebaskan", trap: "Dijebak" };
  const SIGNALS = {
    ja4_mismatch: "Sidik jari tidak cocok", cadence: "Ritme agen AI", rmc: "Menebak dari pesan error",
    bola: "Menebak ID", fuzzer: "Pemindaian path", headless: "Browser tanpa layar",
    dom_trap: "Menyentuh jebakan", spoof_bot: "Crawler palsu",
  };
  const number = new Intl.NumberFormat("id-ID");
  const twoDigits = new Intl.NumberFormat("id-ID", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const decimal = new Intl.NumberFormat("id-ID", { maximumFractionDigits: 1 });

  let data = null;
  let previous = null;
  let selected = null;
  let timer = 0;
  let touched = Date.now();

  function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else if (key === "class") node.className = value;
      else node.setAttribute(key, value);
    }
    node.append(...children.filter((child) => child !== null));
    return node;
  }
  const score = (value) => twoDigits.format(value);
  const signal = (name) => SIGNALS[name] || name;
  const state = (mode) => el("span", { class: `state m${mode}` }, MODES[mode]);
  const clock = (at) => new Date(at).toLocaleTimeString("id-ID");
  function ago(at) {
    const seconds = Math.max(0, Math.round((new Date(data.now) - new Date(at)) / 1000));
    if (seconds < 60) return `${seconds} dtk lalu`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)} mnt lalu`;
    return `${Math.floor(seconds / 3600)} jam lalu`;
  }
  function left(until) {
    const minutes = Math.max(1, Math.round((new Date(until) - new Date(data.now)) / 60000));
    if (minutes < 60) return `${minutes} mnt lagi`;
    return minutes < 2880 ? `${Math.round(minutes / 60)} jam lagi` : `${Math.round(minutes / 1440)} hari lagi`;
  }

  // --- Skeleton: controls are built once, so refreshing never steals focus or input.
  const levelButtons = {};
  for (const [level, [label, help]] of Object.entries(LEVELS)) {
    levelButtons[level] = el("button", { type: "button", title: help, onclick: () => changeLevel(level) }, label);
  }
  const uptime = el("span", { class: "muted" });
  const notice = el("p", { class: "notice" });
  const tiles = {};
  const tileRow = el("section", { class: "tiles", "aria-label": "Ringkasan" });
  for (const [key, label] of Object.entries({
    rate: "Request per detik", actors: "Aktor dilacak", risky: "Aktor di zona labirin",
    errors: "Error backend (sejak start)", connections: "Koneksi terbuka", tokens: "Token umpan dipakai",
  })) {
    tiles[key] = el("strong", {}, "–");
    tileRow.append(el("div", { class: "tile" }, el("span", {}, label), tiles[key]));
  }
  const search = el("input", { type: "search", placeholder: "Cari IP, aktor, user agent, path", "aria-label": "Cari", oninput: () => drawSuspects() });
  const filter = el("select", { "aria-label": "Status", onchange: () => drawSuspects() },
    ...["Semua status", ...MODES].map((label, i) => el("option", { value: i - 1 }, label)));
  const suspectBody = el("tbody");
  const suspectEmpty = el("div", { class: "empty" });
  const ruleBox = el("div", { class: "scroll" });
  const hitBox = el("div", { class: "scroll" });
  const signalBox = el("div");
  const toast = el("div", { class: "toast", role: "status" });
  const dialog = el("dialog");
  const panel = (title, content, ...tools) =>
    el("section", { class: "panel" }, el("header", {}, el("h2", {}, title), ...tools), content);
  const head = (...columns) => el("thead", {}, el("tr", {}, ...columns.map(([label, kind]) => el("th", { class: kind || "" }, label))));

  const duration = el("select", { "aria-label": "Masa berlaku" },
    ...[[60, "1 jam"], [1440, "24 jam"], [10080, "7 hari"]].map(([value, label]) => el("option", { value }, label)));
  const drawerFacts = el("dl");
  const drawerProof = el("ol");
  const removeRule = el("button", { type: "button", onclick: () => rule(null) }, "Cabut aturan");
  const drawer = el("aside", { class: "drawer", "aria-label": "Detail aktor" },
    el("header", {}, el("h2", {}, "Detail aktor"), el("button", { type: "button", onclick: () => select(null) }, "Tutup")),
    drawerFacts,
    el("div", { class: "actions" }, duration,
      el("button", { type: "button", onclick: () => rule("allow") }, "Bebaskan"),
      el("button", { type: "button", class: "danger", onclick: () => rule("trap") }, "Kirim ke labirin"),
      el("button", { type: "button", onclick: resetScore }, "Reset skor"), removeRule),
    el("h2", {}, "Bukti terbaru"), drawerProof);
  drawer.hidden = true;

  const app = el("main", { class: "app" },
    el("div", { class: "top" }, el("h1", {}, "DAEDALUS"), uptime,
      el("div", { class: "levels", role: "group", "aria-label": "Tingkat penindakan" },
        el("span", { class: "muted" }, "Penindakan"), el("div", {}, ...Object.values(levelButtons))),
      el("button", { type: "button", onclick: () => leave(true) }, "Keluar")),
    notice, tileRow,
    panel("Aktor mencurigakan", el("div", { class: "scroll" },
      el("table", {}, head(["Status"], ["Skor", "num"], ["Alamat dan user agent"], ["Sinyal", "optional"], ["Kejadian", "num optional"], ["Terakhir", "num"]), suspectBody),
      suspectEmpty), search, filter),
    el("div", { class: "columns" },
      panel("Sinyal deteksi (sejak start)", signalBox),
      el("div", {}, panel("Aturan manual aktif", ruleBox), el("br"), panel("Token umpan yang dipakai", hitBox))));
  document.body.append(app, drawer, dialog, toast);
  document.title = "DAEDALUS";

  // --- Drawing
  function draw() {
    const m = data.metrics;
    for (const [level, button] of Object.entries(levelButtons)) button.setAttribute("aria-pressed", level === data.level);
    const hours = (new Date(data.now) - new Date(data.started)) / 3600000;
    uptime.textContent = `Berjalan ${hours < 1 ? Math.round(hours * 60) + " menit" : decimal.format(hours) + " jam"}`;
    const notes = [];
    if (data.level === "monitor") notes.push("Mode pantau: serangan hanya dicatat, tidak dihentikan.");
    if (data.level !== data.configured_level) notes.push(`Tingkat ini berlaku sampai restart. Konfigurasi: ${LEVELS[data.configured_level][0]}.`);
    if (data.dropped > 0) notes.push(`${number.format(data.dropped)} event log hilang karena antrean penuh.`);
    notice.textContent = notes.join(" ");
    notice.hidden = notes.length === 0;

    const seconds = previous ? (new Date(data.now) - new Date(previous.now)) / 1000 : 0;
    tiles.rate.textContent = seconds > 0 ? decimal.format(Math.max(0, m.requests - previous.metrics.requests) / seconds) : "–";
    tiles.actors.textContent = number.format(data.actors.reduce((a, b) => a + b, 0));
    tiles.risky.textContent = number.format(data.actors[3]);
    tiles.errors.textContent = number.format(m.upstream_errors);
    tiles.connections.textContent = number.format(data.connections);
    tiles.connections.title = `Batas ${number.format(data.max_connections)}`;
    tiles.tokens.textContent = number.format(m.tokens_used);
    drawSuspects();
    drawSignals(m.signals);
    drawRules();
    drawHits();
    drawDrawer();
  }

  function drawSuspects() {
    if (!data) return;
    const rules = new Map(data.rules.map((r) => [r.actor, r]));
    const wanted = Number(filter.value);
    const text = search.value.trim().toLowerCase();
    const rows = data.suspects.filter((s) => (wanted < 0 || s.mode === wanted) && (!text ||
      [s.actor, s.user_agent || "", ...s.addresses, ...s.evidence.map((e) => e.path)].some((v) => v.toLowerCase().includes(text))));
    rows.sort((a, b) => b.mode - a.mode || b.score - a.score || (a.last < b.last ? 1 : -1));
    const focused = document.activeElement?.dataset?.actor;
    suspectBody.replaceChildren(...rows.map((s) => {
      const manual = rules.get(s.actor);
      const open = () => select(s.actor);
      const row = el("tr", { class: "pick", tabindex: "0", "data-actor": s.actor, "aria-selected": s.actor === selected, onclick: open, onkeydown: (e) => { if (e.key === "Enter") open(); } },
        el("td", {}, state(s.mode), manual ? el("span", { class: "tag" }, RULES[manual.rule]) : null),
        el("td", { class: "num" }, score(s.score)),
        el("td", {}, el("div", { class: "mono" }, s.addresses.join(", ")), el("div", { class: "muted" }, (s.user_agent || "tanpa user agent").slice(0, 90))),
        el("td", { class: "optional" }, Object.keys(s.signals).map(signal).join(", ") || "–"),
        el("td", { class: "num optional" }, number.format(s.sightings)),
        el("td", { class: "num" }, ago(s.last)));
      return row;
    }));
    if (focused) [...suspectBody.children].find((r) => r.dataset.actor === focused)?.focus({ preventScroll: true });
    suspectEmpty.hidden = rows.length > 0;
    suspectEmpty.textContent = data.suspects.length ? "Tidak ada yang cocok dengan pencarian." : "Belum ada aktor mencurigakan.";
  }

  function drawSignals(signals) {
    const rows = Object.entries(signals).sort((a, b) => b[1] - a[1]);
    const top = Math.max(1, rows[0][1]);
    signalBox.replaceChildren(el("div", { class: "bars" }, ...rows.flatMap(([name, count]) => {
      const bar = el("i", { title: `${signal(name)}: ${number.format(count)} request` });
      bar.style.width = `${(100 * count) / top}%`;
      return [el("span", {}, signal(name)), el("div", {}, bar), el("span", { class: "num" }, number.format(count))];
    })));
  }

  function drawRules() {
    ruleBox.replaceChildren(data.rules.length ? el("table", {}, el("tbody", {}, ...data.rules.map((r) =>
      el("tr", { class: "pick", onclick: () => select(r.actor) },
        el("td", {}, RULES[r.rule]), el("td", { class: "mono" }, r.actor), el("td", { class: "num" }, left(r.until))))))
      : el("div", { class: "empty" }, "Tidak ada. Aturan hilang saat restart."));
  }

  function drawHits() {
    hitBox.replaceChildren(data.hits.length ? el("table", {}, el("tbody", {}, ...data.hits.map((h) =>
      el("tr", {}, el("td", {}, h.kind, el("div", { class: "muted mono" }, h.actor || "aktor tidak dikenal")),
        el("td", { class: "mono" }, `${h.ip} (${h.channel})`), el("td", { class: "num" }, ago(h.at))))))
      : el("div", { class: "empty" }, "Belum ada token umpan yang dipakai."));
  }

  function drawDrawer() {
    drawer.hidden = selected === null;
    if (selected === null) return;
    const s = data.suspects.find((x) => x.actor === selected);
    const manual = data.rules.find((x) => x.actor === selected);
    const facts = [["Aktor", el("span", { class: "mono" }, selected)]];
    if (manual) facts.push(["Aturan", `${RULES[manual.rule]}, ${left(manual.until)}`]);
    if (s) {
      facts.push(["Status", state(s.mode)], ["Skor", score(s.score)],
        ["Alamat", el("span", { class: "mono" }, s.addresses.join(", "))],
        ["User agent", el("span", { class: "mono" }, s.user_agent || "–")],
        ["Terlihat", `${clock(s.first)} sampai ${clock(s.last)}, ${number.format(s.sightings)} kejadian`],
        ["Sinyal", Object.entries(s.signals).map(([n, c]) => `${signal(n)} (${number.format(c)})`).join(", ") || "–"]);
    }
    drawerFacts.replaceChildren(...facts.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
    removeRule.hidden = !manual;
    drawerProof.replaceChildren(...(s ? s.evidence : []).map((e) => el("li", {},
      el("div", { class: "mono" }, `${e.method} ${e.path} → ${e.status}`),
      el("div", { class: "muted" }, [clock(e.at), `skor ${score(e.score)}`, ...e.signals.map(signal)].join(" · ")))));
  }

  function select(actor) {
    selected = actor;
    drawSuspects();
    drawDrawer();
  }

  // --- Actions
  function confirm(text, label, danger) {
    return new Promise((resolve) => {
      const close = (answer) => { dialog.close(); resolve(answer); };
      dialog.replaceChildren(el("p", {}, text), el("div", {},
        el("button", { type: "button", onclick: () => close(false) }, "Batal"),
        el("button", { type: "button", class: danger ? "danger" : "", onclick: () => close(true) }, label)));
      dialog.oncancel = () => resolve(false);
      dialog.showModal();
    });
  }
  async function changeLevel(level) {
    if (level === data.level) return;
    const [label, help] = LEVELS[level];
    if (await confirm(`Ubah penindakan ke "${label}"? ${help} Berlaku untuk semua pengunjung sampai restart.`, `Ubah ke ${label}`, true)) {
      await send("/api/level", { level }, `Penindakan: ${label}`);
    }
  }
  async function rule(kind) {
    const actor = selected;
    const time = duration.selectedOptions[0].textContent;
    if (kind === "trap" && !await confirm(`Kirim aktor ini ke labirin selama ${time}? Semua pengunjung dengan browser yang sama di jaringan yang sama ikut terkena.`, "Kirim ke labirin", true)) return;
    const done = kind ? `${RULES[kind]} selama ${time}` : "Aturan dicabut";
    await send("/api/rule", { actor, rule: kind, minutes: kind ? Number(duration.value) : 0 }, done);
  }
  async function resetScore() {
    await send("/api/reset", { actor: selected }, "Skor direset");
  }

  function say(text) {
    toast.textContent = text;
    clearTimeout(say.timer);
    say.timer = setTimeout(() => { toast.textContent = ""; }, 4000);
  }
  async function call(path, body) {
    const headers = { authorization: `Bearer ${sessionStorage.getItem("token")}` };
    if (body) headers["content-type"] = "application/json";
    const resp = await fetch(path, { method: body ? "POST" : "GET", headers, body: body && JSON.stringify(body) });
    if (resp.status === 401) { leave(false); throw new Error("signed out"); }
    if (!resp.ok) throw new Error(String(resp.status));
    return resp.json();
  }
  async function send(path, body, done) {
    try {
      await call(path, body);
      say(done);
      await refresh();
    } catch (err) {
      if (err.message !== "signed out") say(err.message === "507" ? "Gagal: terlalu banyak aturan aktif." : "Gagal. Perubahan tidak diterapkan.");
    }
  }
  async function leave(tell) {
    clearTimeout(timer);
    if (tell) await call("/api/logout", {}).catch(() => {});
    sessionStorage.clear();
    location.reload();
  }

  // --- Refreshing
  async function refresh() {
    clearTimeout(timer);
    if (Date.now() - touched > AWAY_MS) return leave(true);
    try {
      const next = await call("/api/state");
      previous = data;
      data = next;
      draw();
    } catch (err) {
      if (err.message === "signed out") return;
      say("Server tidak menjawab. Mencoba lagi.");
    }
    timer = setTimeout(refresh, document.hidden ? HIDDEN_MS : VISIBLE_MS);
  }
  for (const kind of ["pointerdown", "keydown", "wheel"]) document.addEventListener(kind, () => { touched = Date.now(); }, { passive: true });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !dialog.open) select(null); });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
  refresh();
})();
