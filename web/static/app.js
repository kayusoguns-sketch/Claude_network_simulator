'use strict';

// ── Helpers ───────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);

function esc(s) {
  if (s == null) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTime(isoStr) {
  if (!isoStr) return '';
  try { return new Date(isoStr).toLocaleString(); } catch { return isoStr; }
}

// ── State ─────────────────────────────────────────────────────────────────
let running = false;
let abortCtl = null;

// ── DOM refs ──────────────────────────────────────────────────────────────
const targetInput   = $('target-input');
const btnRunAll     = $('btn-run-all');
const btnStop       = $('btn-stop');
const terminal      = $('terminal');
const runStatus     = $('run-status');
const resultsWrap   = $('results-wrapper');
const resultsTbody  = $('results-tbody');
const resultsSummary = $('results-summary');
const sessionsList  = $('sessions-list');

// ── Tabs ──────────────────────────────────────────────────────────────────
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    $('tab-' + tab.dataset.tab).classList.add('active');
    if (tab.dataset.tab === 'sessions') loadSessions();
  });
});

// ── Header buttons ────────────────────────────────────────────────────────
btnRunAll.addEventListener('click', () => {
  startRun('/api/run/all', { target: targetInput.value.trim() || null }, 'Full EDR Coverage Run');
});
btnStop.addEventListener('click', () => {
  if (abortCtl) abortCtl.abort();
});

// ── Module list (sidebar) ─────────────────────────────────────────────────
async function loadModules() {
  const mods = await fetch('/api/modules').then(r => r.json());

  const TACTIC_ORDER = [
    'Reconnaissance', 'Execution', 'Persistence', 'Credential Access',
    'Defense Evasion', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration'
  ];

  const byTactic = {};
  for (const [name, info] of Object.entries(mods)) {
    if (!byTactic[info.tactic]) byTactic[info.tactic] = {};
    byTactic[info.tactic][name] = info;
  }

  const ordered = [
    ...TACTIC_ORDER.filter(t => byTactic[t]),
    ...Object.keys(byTactic).filter(t => !TACTIC_ORDER.includes(t)),
  ];

  const container = $('module-list');
  container.innerHTML = '';

  for (const tactic of ordered) {
    const group = document.createElement('div');
    group.className = 'tactic-group';

    const header = document.createElement('button');
    header.className = 'tactic-header';
    header.innerHTML = `<span class="tactic-chevron">&#9660;</span> ${esc(tactic)}`;

    const modsDiv = document.createElement('div');
    modsDiv.className = 'tactic-modules';

    header.addEventListener('click', () => {
      header.classList.toggle('collapsed');
      modsDiv.style.display = header.classList.contains('collapsed') ? 'none' : '';
    });

    for (const [name, info] of Object.entries(byTactic[tactic])) {
      const btn = document.createElement('button');
      btn.className = 'module-btn';
      btn.title = info.description;
      btn.innerHTML = `<span class="m-name">${esc(name)}</span><span class="m-tech">${esc(info.technique_id)}</span>`;
      btn.addEventListener('click', () => {
        startRun('/api/run/module', {
          module_name: name,
          target: targetInput.value.trim() || null,
          kwargs: {}
        }, `Module: ${name}`);
      });
      modsDiv.appendChild(btn);
    }

    group.appendChild(header);
    group.appendChild(modsDiv);
    container.appendChild(group);
  }
}

// ── Scenario list (sidebar) ───────────────────────────────────────────────
async function loadScenarios() {
  const scenarios = await fetch('/api/scenarios').then(r => r.json());
  const container = $('scenario-list');
  container.innerHTML = '';

  if (!scenarios.length) {
    container.innerHTML = '<div class="loading-text">No scenarios found.</div>';
    return;
  }

  for (const s of scenarios) {
    const btn = document.createElement('button');
    btn.className = 'scenario-btn';
    btn.title = s.description;
    btn.innerHTML = `<span class="s-name">${esc(s.name)}</span><span class="s-meta">${s.steps} steps</span>`;
    btn.addEventListener('click', () => {
      startRun('/api/run/scenario', {
        scenario: s.file,
        target: targetInput.value.trim() || null,
      }, s.name);
    });
    container.appendChild(btn);
  }
}

// ── SSE run engine ────────────────────────────────────────────────────────
async function startRun(url, body, label) {
  if (running) return;

  // Switch to Live Run tab
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.querySelector('.tab[data-tab="live"]').classList.add('active');
  $('tab-live').classList.add('active');

  running = true;
  abortCtl = new AbortController();
  btnRunAll.disabled = true;
  btnStop.disabled = false;

  // Reset UI
  terminal.innerHTML = '';
  resultsTbody.innerHTML = '';
  resultsWrap.style.display = 'none';
  setStatus('running', `Running: ${label}…`);

  const counts = { success: 0, failure: 0, partial: 0, skipped: 0 };
  termLog('info', '&#9654;', `Starting: ${label}`);

  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: abortCtl.signal,
    });

    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: resp.statusText }));
      throw new Error(err.detail || resp.statusText);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const parts = buf.split('\n\n');
      buf = parts.pop() ?? '';
      for (const part of parts) {
        const line = part.trim();
        if (!line.startsWith('data:')) continue;
        try {
          const event = JSON.parse(line.slice(5).trim());
          handleEvent(event, counts);
        } catch { /* ignore malformed */ }
      }
    }
  } catch (err) {
    if (err.name === 'AbortError') {
      termLog('info', '&#9632;', 'Run stopped by user.');
      setStatus('done', 'Stopped');
    } else {
      termLog('failure', '&#x2715;', `Error: ${err.message}`);
      setStatus('error', `Error: ${err.message}`);
    }
  } finally {
    running = false;
    abortCtl = null;
    btnRunAll.disabled = false;
    btnStop.disabled = true;
  }
}

function handleEvent(ev, counts) {
  if (ev.type === 'module_start') {
    termLog('info', '&#8594;', `Running: ${ev.module}`);

  } else if (ev.type === 'result') {
    const res = ev.result;       // "success" | "failure" | "partial" | "skipped"
    const icon = { success: '&#10004;', failure: '&#10005;', partial: '&#9685;', skipped: '&ndash;' }[res] || '&bull;';
    counts[res] = (counts[res] || 0) + 1;

    termLog(res, icon,
      `${ev.module} (${ev.mitre_technique}) &mdash; ${esc(ev.details)}`
    );
    addResultRow(ev);
    resultsWrap.style.display = '';
    updateSummary(counts);

  } else if (ev.type === 'done') {
    const s = ev.session.summary;
    termLog('success', '&#10004;',
      `Done &mdash; ${s.total_modules} modules in ${(s.total_duration_ms / 1000).toFixed(1)}s`
    );
    setStatus('done',
      `Complete — ${s.success} success  ${s.failure} failure  ${s.partial} partial  ${s.skipped} skipped`
    );
    updateSummary({ success: s.success, failure: s.failure, partial: s.partial, skipped: s.skipped });

  } else if (ev.type === 'error') {
    termLog('failure', '&#10005;', `Server error: ${esc(ev.message)}`);
    setStatus('error', `Error: ${ev.message}`);
  }
}

// ── Terminal helpers ──────────────────────────────────────────────────────
function termLog(type, icon, htmlMsg) {
  const atBottom = terminal.scrollHeight - terminal.clientHeight <= terminal.scrollTop + 4;
  const t = new Date().toLocaleTimeString('en-US', { hour12: false });
  const row = document.createElement('div');
  row.className = 'tl';
  row.innerHTML =
    `<span class="tl-time">${t}</span>` +
    `<span class="tl-icon ${esc(type)}">${icon}</span>` +
    `<span class="tl-msg">${htmlMsg}</span>`;
  terminal.appendChild(row);
  if (atBottom) terminal.scrollTop = terminal.scrollHeight;
}

function addResultRow(r) {
  const tr = document.createElement('tr');
  tr.innerHTML =
    `<td>${esc(r.module)}</td>` +
    `<td><span class="tech-id">${esc(r.mitre_technique)}</span></td>` +
    `<td>${esc(r.tactic)}</td>` +
    `<td><span class="badge ${esc(r.result)}">${esc(r.result.toUpperCase())}</span></td>` +
    `<td class="det-cell">${esc(r.details)}</td>` +
    `<td class="dur-cell">${Number(r.duration_ms).toFixed(0)}</td>`;
  resultsTbody.appendChild(tr);
  resultsTbody.scrollTop = resultsTbody.scrollHeight;
}

function updateSummary(c) {
  resultsSummary.innerHTML =
    `<span style="color:var(--green)">&#10004; ${c.success || 0} Success</span>&ensp;` +
    `<span style="color:var(--red)">&#10005; ${c.failure || 0} Failure</span>&ensp;` +
    `<span style="color:var(--yellow)">&#9685; ${c.partial || 0} Partial</span>&ensp;` +
    `<span style="color:var(--muted)">&ndash; ${c.skipped || 0} Skipped</span>`;
}

function setStatus(state, msg) {
  runStatus.className = 'run-status visible';
  runStatus.innerHTML = `<span class="status-dot ${esc(state)}"></span><span>${esc(msg)}</span>`;
}

// ── Sessions tab ──────────────────────────────────────────────────────────
async function loadSessions() {
  sessionsList.innerHTML = '<div class="loading-text">Loading…</div>';
  const sessions = await fetch('/api/sessions').then(r => r.json());
  sessionsList.innerHTML = '';

  if (!sessions.length) {
    sessionsList.innerHTML = '<div class="loading-text">No sessions yet — run a simulation to see history here.</div>';
    return;
  }

  for (const s of sessions) {
    const sm = s.summary || {};
    const card = document.createElement('div');
    card.className = 'session-card';
    card.innerHTML =
      `<div class="sc-head">` +
        `<span class="sc-name">${esc(s.name)}</span>` +
        `<span class="sc-id">#${esc(s.session_id)}</span>` +
        `<span class="sc-time">${fmtTime(s.started_at)}</span>` +
      `</div>` +
      `<div class="sc-stats">` +
        `<span class="sc-stat"><span class="sv s">${sm.success || 0}</span>&thinsp;success</span>` +
        `<span class="sc-stat"><span class="sv f">${sm.failure || 0}</span>&thinsp;failure</span>` +
        `<span class="sc-stat"><span class="sv p">${sm.partial || 0}</span>&thinsp;partial</span>` +
        `<span class="sc-stat"><span class="sv sk">${sm.skipped || 0}</span>&thinsp;skipped</span>` +
        `<span class="sc-stat" style="margin-left:auto;color:var(--muted)">${((sm.total_duration_ms || 0) / 1000).toFixed(1)}s</span>` +
      `</div>`;
    card.addEventListener('click', () => openSession(s.session_id));
    sessionsList.appendChild(card);
  }
}

async function openSession(sid) {
  const data = await fetch(`/api/sessions/${sid}`).then(r => r.json());
  const sm = data.summary || {};

  $('modal-title').textContent = `${data.name}  —  #${data.session_id}`;
  $('modal-body').innerHTML =
    `<div class="modal-summary">` +
      `<div class="ms-card"><div class="ms-val s">${sm.success || 0}</div><div class="ms-label">SUCCESS</div></div>` +
      `<div class="ms-card"><div class="ms-val f">${sm.failure || 0}</div><div class="ms-label">FAILURE</div></div>` +
      `<div class="ms-card"><div class="ms-val p">${sm.partial || 0}</div><div class="ms-label">PARTIAL</div></div>` +
      `<div class="ms-card"><div class="ms-val sk">${sm.skipped || 0}</div><div class="ms-label">SKIPPED</div></div>` +
    `</div>` +
    `<table class="results-table">` +
      `<thead><tr>` +
        `<th>Module</th><th>Technique</th><th>Tactic</th><th>Result</th><th>Details</th><th>ms</th>` +
      `</tr></thead><tbody>` +
      (data.results || []).map(r =>
        `<tr>` +
          `<td>${esc(r.module)}</td>` +
          `<td><span class="tech-id">${esc(r.mitre_technique)}</span></td>` +
          `<td>${esc(r.tactic)}</td>` +
          `<td><span class="badge ${esc(r.result)}">${esc(r.result.toUpperCase())}</span></td>` +
          `<td class="det-cell">${esc(r.details)}</td>` +
          `<td class="dur-cell">${Number(r.duration_ms || 0).toFixed(0)}</td>` +
        `</tr>`
      ).join('') +
      `</tbody></table>`;

  $('modal-overlay').style.display = 'flex';
}

$('modal-close').addEventListener('click', () => { $('modal-overlay').style.display = 'none'; });
$('modal-overlay').addEventListener('click', e => {
  if (e.target === $('modal-overlay')) $('modal-overlay').style.display = 'none';
});

// ── Init ──────────────────────────────────────────────────────────────────
loadModules();
loadScenarios();
