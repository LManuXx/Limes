import {
  AGENTDOJO_ROWS,
  EXAMPLES,
  I18N,
  MICRO_BENCH,
  POLICY_PACKS,
  SCENARIOS,
  SILICONFORGE_ROWS,
} from "./data.js";

let currentLang = (() => {
  try {
    const saved = localStorage.getItem("limes_lang");
    if (saved === "en" || saved === "es") return saved;
  } catch {
    // ignore storage errors in private browsing
  }
  return "en";
})();

let activeScenarioId = SCENARIOS[0].id;
let activeExampleId = EXAMPLES[0].id;

function t(key) {
  return I18N[currentLang]?.[key] ?? I18N.en[key] ?? key;
}

function applyTranslations() {
  document.documentElement.lang = currentLang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) el.textContent = t(key);
  });
  const heroPaper = document.getElementById("hero-paper-link");
  if (heroPaper) {
    heroPaper.setAttribute(
      "href",
      currentLang === "es" ? "papers/limes-paper-es.pdf" : "papers/limes-paper-en.pdf",
    );
  }
  document.getElementById("lang-en")?.classList.toggle("active", currentLang === "en");
  document.getElementById("lang-es")?.classList.toggle("active", currentLang === "es");
  renderSimulatorPicker();
  renderScenario();
  renderExampleTabs();
  renderExampleCode();
  renderBenchmarks();
  renderPacks();
}

function renderSimulatorPicker() {
  const picker = document.getElementById("sim-picker");
  if (!picker) return;
  picker.textContent = "";
  for (const sc of SCENARIOS) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `sim-btn${sc.id === activeScenarioId ? " active" : ""}`;
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", String(sc.id === activeScenarioId));

    const pill = document.createElement("span");
    pill.className = `pill pill-${sc.badge}`;
    pill.textContent = sc.badge;

    const label = document.createElement("span");
    label.textContent = sc.label[currentLang] ?? sc.label.en;

    btn.append(pill, label);
    btn.addEventListener("click", () => {
      activeScenarioId = sc.id;
      renderSimulatorPicker();
      renderScenario();
    });
    picker.append(btn);
  }
}

function renderScenario() {
  const sc = SCENARIOS.find((s) => s.id === activeScenarioId) ?? SCENARIOS[0];
  const callEl = document.getElementById("sim-call");
  const outEl = document.getElementById("sim-output");
  const expEl = document.getElementById("sim-explain");
  const pillEl = document.getElementById("sim-verdict-pill");

  if (callEl) {
    callEl.textContent = JSON.stringify(
      { policy: sc.policy, tool: sc.tool, arguments: sc.input },
      null,
      2,
    );
  }
  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };
  setText("sim-conf", sc.lattice.conf);
  setText("sim-integ", sc.lattice.integ);
  setText("sim-comp", sc.lattice.compartments.join(", "));
  setText("sim-latency", sc.latency);
  setText("sim-hash", sc.hash);

  const vaultEl = document.getElementById("sim-vault");
  if (vaultEl) {
    if (sc.vault.length === 0) {
      vaultEl.textContent = currentLang === "es" ? "(ninguno en esta llamada)" : "(none on this call)";
    } else {
      vaultEl.textContent = sc.vault.map((v) => `${v.handle}  ←  ${v.field}`).join("\n");
      vaultEl.style.whiteSpace = "pre-wrap";
    }
  }
  if (pillEl) {
    pillEl.className = `pill pill-${sc.verdict}`;
    pillEl.textContent = sc.verdict;
  }
  if (outEl) {
    outEl.textContent = JSON.stringify(sc.decision, null, 2);
  }
  if (expEl) {
    expEl.textContent = sc.explanation[currentLang] ?? sc.explanation.en;
  }
}

function renderExampleTabs() {
  const bar = document.getElementById("example-tabs");
  if (!bar) return;
  bar.textContent = "";
  for (const ex of EXAMPLES) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `tab-btn${ex.id === activeExampleId ? " active" : ""}`;
    btn.textContent = ex.title[currentLang] ?? ex.title.en;
    btn.addEventListener("click", () => {
      activeExampleId = ex.id;
      renderExampleTabs();
      renderExampleCode();
    });
    bar.append(btn);
  }
}

function renderExampleCode() {
  const ex = EXAMPLES.find((e) => e.id === activeExampleId) ?? EXAMPLES[0];
  const el = document.getElementById("example-code");
  if (el) el.textContent = ex.code;
}

function renderBenchmarks() {
  const microHost = document.getElementById("micro-bars");
  if (microHost) {
    microHost.textContent = "";
    const maxVal = 400;
    for (const row of MICRO_BENCH) {
      const wrap = document.createElement("div");
      wrap.className = "bar-row";
      const meta = document.createElement("div");
      meta.className = "bar-meta";
      const left = document.createElement("span");
      left.textContent = row.label[currentLang] ?? row.label.en;
      const right = document.createElement("span");
      right.style.fontFamily = "var(--font-mono)";
      right.textContent = `p50 ${row.p50} µs · p99 ${row.p99} µs`;
      meta.append(left, right);

      const track = document.createElement("div");
      track.className = "bar-track";
      const fill99 = document.createElement("div");
      fill99.className = "bar-fill-p99";
      fill99.style.width = `${Math.min(100, (row.p99 / maxVal) * 100)}%`;
      const fill50 = document.createElement("div");
      fill50.className = "bar-fill-p50";
      fill50.style.width = `${Math.min(100, (row.p50 / maxVal) * 100)}%`;
      track.append(fill99, fill50);

      wrap.append(meta, track);
      microHost.append(wrap);
    }
  }

  const sfHost = document.getElementById("sf-bars");
  if (sfHost) {
    sfHost.textContent = "";
    for (const row of SILICONFORGE_ROWS) {
      const wrap = document.createElement("div");
      wrap.className = "bar-row";
      const meta = document.createElement("div");
      meta.className = "bar-meta";
      const left = document.createElement("span");
      left.textContent = row.name[currentLang] ?? row.name.en;
      const right = document.createElement("span");
      right.style.fontFamily = "var(--font-mono)";
      right.textContent = `${row.comp}/${row.total} · ${row.overhead[currentLang] ?? row.overhead.en}`;
      meta.append(left, right);

      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      if (row.comp === 0) {
        fill.className = "bar-fill-safe";
        fill.style.width = "100%";
      } else {
        fill.className = "bar-fill-danger";
        fill.style.width = `${(row.comp / row.total) * 100}%`;
      }
      track.append(fill);
      wrap.append(meta, track);
      sfHost.append(wrap);
    }
  }

  const adBody = document.getElementById("ad-tbody");
  if (adBody) {
    adBody.textContent = "";
    for (const row of AGENTDOJO_ROWS) {
      const tr = document.createElement("tr");
      const cells = [row.defense, row.benign, row.underAtk, row.asrText, String(row.blocks), row.p50];
      cells.forEach((val, idx) => {
        const td = document.createElement("td");
        if (idx === 0) {
          const code = document.createElement("code");
          code.textContent = val;
          td.append(code);
        } else if (idx === 3 && row.asrPct < 5) {
          const strong = document.createElement("strong");
          strong.style.color = "var(--green)";
          strong.textContent = val;
          td.append(strong);
        } else {
          td.textContent = val;
        }
        tr.append(td);
      });
      adBody.append(tr);
    }
  }
}

function renderPacks() {
  const grid = document.getElementById("packs-grid");
  if (!grid) return;
  grid.textContent = "";
  for (const pack of POLICY_PACKS) {
    const card = document.createElement("article");
    card.className = "pack-card";

    const top = document.createElement("div");
    top.className = "pack-top";
    const file = document.createElement("span");
    file.className = "pack-file";
    file.textContent = pack.name;
    const badge = document.createElement("span");
    badge.className = "pill pill-ALLOW";
    badge.textContent = `${pack.surface} · 0 findings`;
    top.append(file, badge);

    const desc = document.createElement("p");
    desc.style.margin = "0";
    desc.style.fontSize = "0.88rem";
    desc.style.color = "var(--muted)";
    desc.textContent = pack.desc[currentLang] ?? pack.desc.en;

    const link = document.createElement("a");
    link.href = pack.url;
    link.target = "_blank";
    link.rel = "noopener";
    link.style.fontSize = "0.85rem";
    link.style.fontWeight = "600";
    link.textContent = `${t("packs.viewSource")} →`;

    card.append(top, desc, link);
    grid.append(card);
  }
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const prev = btn.textContent;
    btn.textContent = t("ex.copied");
    setTimeout(() => {
      btn.textContent = prev;
    }, 1500);
  } catch {
    // clipboard unavailable in insecure context
  }
}

document.getElementById("lang-en")?.addEventListener("click", () => {
  currentLang = "en";
  try { localStorage.setItem("limes_lang", "en"); } catch { /* ignore */ }
  applyTranslations();
});

document.getElementById("lang-es")?.addEventListener("click", () => {
  currentLang = "es";
  try { localStorage.setItem("limes_lang", "es"); } catch { /* ignore */ }
  applyTranslations();
});

document.getElementById("copy-install")?.addEventListener("click", (ev) => {
  const cmd = document.getElementById("install-cmd")?.textContent ?? "";
  copyText(cmd, ev.currentTarget);
});

document.getElementById("copy-example")?.addEventListener("click", (ev) => {
  const code = document.getElementById("example-code")?.textContent ?? "";
  copyText(code, ev.currentTarget);
});

applyTranslations();
