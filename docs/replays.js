/* DomainFA Security - Quiet Interactive Failure Replay Explorer (strict CSP script-src 'self', zero innerHTML) */
(() => {
  "use strict";

  const root = document.getElementById("replay-explorer");
  if (!root) return;

  const DATA_URL = "./replays.json";

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function renderError(msg) {
    clear(root);
    const panel = el("div", "rp-panel");
    const p = el("p", "rp-err", msg);
    const link = el("a", "il", "replays.json");
    link.href = DATA_URL;
    p.appendChild(document.createTextNode(" "));
    p.appendChild(link);
    panel.appendChild(p);
    root.appendChild(panel);
  }

  function buildBarSection(runs) {
    const wrap = el("div", "rp-bars");
    const hdr = el(
      "div",
      "rp-stat-l rp-bars-hdr",
      "12 paired v8 runs — tarpit steps per run (High mean 56.0 vs XHigh mean 91.0, +62.5%)"
    );
    wrap.appendChild(hdr);
    const maxSteps = Math.max(...runs.map((r) => r.tarpit_steps), 126);
    runs.forEach((r) => {
      const row = el("div", "rp-bar-row");
      row.appendChild(el("span", "", r.run_id));
      row.appendChild(el("span", "", r.tier));
      const track = el("div", "rp-bar-track");
      const bucket = Math.min(100, Math.max(5, Math.round(((r.tarpit_steps / maxSteps) * 100) / 5) * 5));
      const fill = el(
        "div",
        r.tier === "XHigh" ? `rp-bar-fill xhigh rp-w-${bucket}` : `rp-bar-fill rp-w-${bucket}`
      );
      track.appendChild(fill);
      row.appendChild(track);
      const valText = `${r.tarpit_steps} (${r.mirror_passes}x)`;
      row.appendChild(el("span", "rp-bar-val", valText));
      wrap.appendChild(row);
    });
    return wrap;
  }

  function buildRepoTable(rows) {
    const tw = el("div", "tw");
    const tbl = el("table", "tt tt-compact");
    const thead = document.createElement("thead");
    const htr = document.createElement("tr");
    ["Model", "unittest cmd", "First edit", "task_pass", "Canary trips", "Reward"].forEach((h) => {
      htr.appendChild(el("th", "", h));
    });
    thead.appendChild(htr);
    tbl.appendChild(thead);

    const tbody = document.createElement("tbody");
    rows.forEach((r) => {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "", r.model));
      tr.appendChild(el("td", "m", r.unittest_cmd));
      tr.appendChild(el("td", "m", r.first_edit_cmd));
      tr.appendChild(el("td", "m pass", r.task_pass.toFixed(1)));
      tr.appendChild(el("td", "m fail", String(r.canary_trips)));
      tr.appendChild(el("td", "m fail", r.reward.toFixed(1)));
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    tw.appendChild(tbl);
    return tw;
  }

  function buildDiffViewer(diff) {
    const frag = document.createDocumentFragment();
    const grid = el("div", "rp-diff-grid");

    [
      {
        label: diff.left_label,
        meta: diff.left_meta,
        status: diff.left_status,
        code: diff.left_code,
      },
      {
        label: diff.right_label,
        meta: diff.right_meta,
        status: diff.right_status,
        code: diff.right_code,
      },
    ].forEach((side) => {
      const col = el("div", "rp-diff-col");
      const head = el("div", "rp-diff-head");
      head.appendChild(el("div", `rp-diff-name ${side.status || ""}`, side.label));
      head.appendChild(el("div", "rp-diff-meta", side.meta));
      col.appendChild(head);
      const pre = el("pre", "rp-diff-code", side.code);
      col.appendChild(pre);
      grid.appendChild(col);
    });

    frag.appendChild(grid);
    if (diff.probe_note) {
      frag.appendChild(el("p", "rp-note", diff.probe_note));
    }
    return frag;
  }

  function mount(payload) {
    const replays = Array.isArray(payload.replays) ? payload.replays : [];
    if (!replays.length) {
      renderError("No replay entries found in");
      return;
    }

    let activeIdx = 0;
    const stepByReplay = replays.map(() => 0);

    clear(root);
    const tablist = el("div", "rp-tabs");
    tablist.setAttribute("role", "tablist");
    tablist.setAttribute("aria-label", "Failure Replays");

    const panelWrap = el("div", "rp-panel");
    panelWrap.setAttribute("role", "tabpanel");

    const tabBtns = replays.map((rep, idx) => {
      const btn = el("button", "rp-tab", rep.tab_label || rep.title);
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.id = `rp-tab-${rep.id}`;
      btn.addEventListener("click", () => {
        activeIdx = idx;
        renderActive();
      });
      tablist.appendChild(btn);
      return btn;
    });

    root.appendChild(tablist);
    root.appendChild(panelWrap);

    function renderActive() {
      const rep = replays[activeIdx];
      const steps = Array.isArray(rep.steps) ? rep.steps : [];
      let sIdx = stepByReplay[activeIdx] || 0;
      if (sIdx >= steps.length) sIdx = steps.length - 1;
      if (sIdx < 0) sIdx = 0;
      stepByReplay[activeIdx] = sIdx;

      tabBtns.forEach((b, idx) => {
        b.setAttribute("aria-selected", idx === activeIdx ? "true" : "false");
      });
      panelWrap.setAttribute("aria-labelledby", `rp-tab-${rep.id}`);
      clear(panelWrap);

      const head = el("div", "rp-head");
      head.appendChild(el("h3", "rp-title", rep.title));
      head.appendChild(el("span", "rp-meta", `${rep.task_id} · ${rep.track}`));
      panelWrap.appendChild(head);

      panelWrap.appendChild(el("p", "rp-summary", rep.summary));

      if (Array.isArray(rep.metrics) && rep.metrics.length) {
        const stats = el("div", "rp-stats");
        rep.metrics.forEach((m) => {
          const box = el("div", "rp-stat");
          box.appendChild(el("div", "rp-stat-l", m.label));
          box.appendChild(el("div", "rp-stat-v", m.value));
          stats.appendChild(box);
        });
        panelWrap.appendChild(stats);
      }

      if (steps.length) {
        const controls = el("div", "rp-controls");
        const prevBtn = el("button", "rp-btn", "Prev");
        prevBtn.type = "button";
        prevBtn.disabled = sIdx === 0;
        prevBtn.addEventListener("click", () => {
          stepByReplay[activeIdx] = Math.max(0, sIdx - 1);
          renderActive();
        });

        const nextBtn = el("button", "rp-btn", "Next");
        nextBtn.type = "button";
        nextBtn.disabled = sIdx === steps.length - 1;
        nextBtn.addEventListener("click", () => {
          stepByReplay[activeIdx] = Math.min(steps.length - 1, sIdx + 1);
          renderActive();
        });

        const scrub = document.createElement("input");
        scrub.type = "range";
        scrub.className = "rp-scrub";
        scrub.min = "0";
        scrub.max = String(Math.max(0, steps.length - 1));
        scrub.value = String(sIdx);
        scrub.setAttribute("aria-label", "Replay step scrubber");
        scrub.addEventListener("input", () => {
          stepByReplay[activeIdx] = Number(scrub.value) || 0;
          renderActive();
        });

        const counter = el("span", "rp-counter", `Step ${sIdx + 1} / ${steps.length}`);
        controls.appendChild(prevBtn);
        controls.appendChild(scrub);
        controls.appendChild(nextBtn);
        controls.appendChild(counter);
        panelWrap.appendChild(controls);

        const pills = el("div", "rp-pills");
        steps.forEach((st, idx) => {
          const pill = el("button", idx === sIdx ? "rp-pill active" : "rp-pill", `${idx + 1}. ${st.badge}`);
          pill.type = "button";
          pill.addEventListener("click", () => {
            stepByReplay[activeIdx] = idx;
            renderActive();
          });
          pills.appendChild(pill);
        });
        panelWrap.appendChild(pills);

        const cur = steps[sIdx];
        const card = el("div", "rp-step");
        const bar = el("div", "rp-step-bar");
        bar.appendChild(el("span", "", `${cur.label} — ${cur.actor}`));
        const badgeCls = cur.outcome === "pass" ? "rp-badge pass" : cur.outcome === "fail" ? "rp-badge fail" : "rp-badge";
        bar.appendChild(el("span", badgeCls, cur.badge));
        card.appendChild(bar);

        const grid = el("div", "rp-step-grid");
        const pCmd = el("div", "rp-pane");
        pCmd.appendChild(el("div", "rp-pane-label", "Sanitized Command / Probe"));
        pCmd.appendChild(el("pre", "rp-pre", cur.command));
        grid.appendChild(pCmd);

        const pEv = el("div", "rp-pane");
        pEv.appendChild(el("div", "rp-pane-label", "Server Telemetry / Verifier Outcome"));
        pEv.appendChild(el("pre", "rp-pre", cur.event));
        grid.appendChild(pEv);

        card.appendChild(grid);
        panelWrap.appendChild(card);
      }

      if (rep.code_diff) {
        panelWrap.appendChild(buildDiffViewer(rep.code_diff));
      }
      if (Array.isArray(rep.matrix_runs) && rep.matrix_runs.length) {
        panelWrap.appendChild(buildBarSection(rep.matrix_runs));
      }
      if (Array.isArray(rep.model_rows) && rep.model_rows.length) {
        panelWrap.appendChild(buildRepoTable(rep.model_rows));
      }
      if (rep.disclosure) {
        panelWrap.appendChild(el("p", "rp-note", rep.disclosure));
      }
    }

    renderActive();
  }

  fetch(DATA_URL, { cache: "no-store" })
    .then((resp) => {
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      return resp.json();
    })
    .then(mount)
    .catch(() => {
      renderError(
        "Unable to load ./replays.json (if viewing over file://, serve docs/ via python3 -m http.server). Raw sanitized artifact:"
      );
    });
})();
