'use strict';

/* Lab Tunnel Manager web page. Everything comes from the service's JSON API:
 *   GET  /api/status                                   everything shown on the page
 *   POST /api/login {password}     POST /api/logout
 *   POST /api/check                                    run the leak checks now
 *   POST /api/connect {id}                             switch VPN, or reconnect the active one
 *   POST /api/disconnect                               no VPN (the kill switch keeps the internet blocked)
 *   POST /api/vpn/add {name, config, replace?, connect?}   add; or change VPN `replace` (empty config keeps it)
 *   POST /api/vpn/remove {id}                          remove (disconnects it first if it's in use)
 *   POST /api/settings {interval}
 *   POST /api/killswitch {on}                          turn the kill switch on or off
 */

const POLL_MS = 2000;

const ui = {
  status: null,     // last /api/status
  offset: 0,        // server clock minus ours, in ms
  offline: false,
  checking: false,
  busy: false,      // a connect or disconnect request is running
  connecting: null, // VPN id being connected, until the service reports it
  pollTimer: null,
  detailsId: null,
  editing: null,    // VPN id being replaced, or null when adding
  lastTab: '',
};

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const now = () => Date.now() + ui.offset;
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
/** Time of day (with or without seconds), with the date in front when it isn't today. */
function stamp(t, seconds = true) {
  const d = new Date(t * 1000);
  if (d.toDateString() === new Date(now()).toDateString()) return seconds ? clock(t) : clock(t).slice(0, 5);
  return `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${clock(t).slice(0, 5)}`;
}

function ago(t) {
  const s = Math.max(0, Math.round(now() / 1000 - t));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

const ICONS = {
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  x: '<path d="M7 7l10 10M17 7L7 17"/>',
  alert: '<path d="M12 6.5v7M12 17.5h.01"/>',
  minus: '<path d="M7 12h10"/>',
  dots: '<path d="M7 12h.01M12 12h.01M17 12h.01"/>',
  spin: '<path d="M12 3a9 9 0 1 0 9 9"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
};
const icon = (n) => `<svg viewBox="0 0 24 24" class="${n === 'spin' ? 'spin' : ''}" aria-hidden="true">${ICONS[n]}</svg>`;

/** Set innerHTML only when it changed, so focus and hover survive the 2-second refresh. */
function setHTML(el, html) {
  if (el._html !== html) {
    el._html = html;
    el.innerHTML = html;
  }
}

/* ───────────── API ───────────── */

async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  };
  let res;
  try {
    res = await fetch(path, { ...opts, cache: 'no-store', credentials: 'same-origin' });
  } catch {
    throw Object.assign(new Error("Can't reach the Lab Tunnel Manager service."), { offline: true });
  }
  let data = {};
  try { data = await res.json(); } catch { /* not JSON */ }
  if (res.status === 401 && path !== '/api/login') {
    showLogin();
    throw Object.assign(new Error(data.error || 'Log in first'), { auth: true });
  }
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function takeStatus(s) {
  if (!s) return;
  // The service was upgraded while this page was open: load the matching page.
  if (ui.status && s.version !== ui.status.version) location.reload();
  ui.status = s;
  ui.offset = s.now * 1000 - Date.now();
  ui.offline = false;
}

async function poll() {
  clearTimeout(ui.pollTimer);
  try {
    takeStatus(await api('/api/status'));
    showMain();
  } catch (e) {
    if (e.auth) return; // the login screen is up; polling restarts after logging in
    ui.offline = true;
    showMain(); // so the "can't reach" banner is visible
  }
  render();
  clearTimeout(ui.pollTimer); // another poll may have finished meanwhile: keep one timer
  ui.pollTimer = setTimeout(poll, POLL_MS);
}

/* ───────────── views ───────────── */

function showLogin() {
  clearTimeout(ui.pollTimer);
  ui.status = null;
  $('#main').hidden = true;
  $('#login').hidden = false;
  for (const d of document.querySelectorAll('dialog[open]')) d.close();
  document.title = 'Lab Tunnel Manager';
  ui.lastTab = '';
  $('#password').focus();
}

function showMain() {
  if (!$('#main').hidden) return;
  $('#login').hidden = true;
  $('#main').hidden = false;
}

/* ───────────── state ───────────── */

function level() {
  const s = ui.status;
  if (ui.offline) return 'offline';
  if (!s) return 'idle';
  if (s.switching || ui.connecting) return 'busy';
  if (!s.result) return 'idle';
  if (now() / 1000 - s.result.at > Math.max(3 * s.interval, 45)) return 'stale';
  return s.result.level; // ok | leak | down | none
}

const activeVpn = () => ui.status && ui.status.vpns.find((v) => v.id === ui.status.active);
const vpnById = (id) => ui.status && ui.status.vpns.find((v) => v.id === id);
const checksAt = (lvl) => (ui.status?.result?.checks || []).filter((c) => c.level === lvl);

/* ───────────── rendering ───────────── */

function render() {
  renderStatus();
  renderTab();
  if (!ui.status) return;
  renderHeader();
  renderVpns();
  renderChecks();
  renderMeta();
  renderHistory();
  renderIfaces();
  renderEvents();
  if ($('#details').open) renderDetails();
  $('#foot').textContent = `Lab Tunnel Manager ${ui.status.version} · full log: journalctl -u lab-tunnel-manager`;
}

function renderHeader() {
  const h = ui.status.host;
  $('#host').textContent = [h.name, h.lan].filter(Boolean).join(' · ');
}

function renderStatus() {
  const lvl = level();
  const s = ui.status;
  const vpn = activeVpn();
  const firstText = (l) => checksAt(l)[0]?.text || '';
  const ksOn = s?.killswitch !== false;
  const blocked = ksOn ? 'Until then the kill switch blocks the internet.' : 'The kill switch is OFF, so traffic goes out directly.';
  const text = {
    ok: ksOn ? ['Protected', `All traffic leaves through ${vpn?.name} · kill switch on`, 'check']
      : ['VPN working', `All traffic leaves through ${vpn?.name}, but the kill switch is OFF`, 'check'],
    leak: ['Leak detected', checksAt('fail').filter((c) => ksOn || c.id !== 'killswitch').map((c) => `${c.name}: ${c.text}`).join(' · '), 'alert'],
    down: ['VPN not working', `${vpn?.name || 'The VPN'}: ${firstText('warn')}. ${ksOn ? 'The kill switch lets nothing out except through the tunnel, so nothing leaks.' : 'The kill switch is OFF!'}`, 'alert'],
    none: ['No VPN', `${s?.vpns.length ? 'Connect a VPN below.' : 'Add a VPN below to get online.'} ${blocked}`, 'minus'],
    busy: [`Connecting to ${vpnById(s?.switching || ui.connecting)?.name || 'VPN'}…`, 'Leak checks continue once connected', 'spin'],
    stale: ['Checks have stopped', `The last check was ${s?.result ? ago(s.result.at) : ''} ago. The service may be stuck: see journalctl -u lab-tunnel-manager.`, 'alert'],
    offline: ["Can't reach Lab Tunnel Manager", 'Retrying every few seconds. Is the service running? (systemctl status lab-tunnel-manager)', 'dots'],
    idle: ['Checking…', 'Running the first leak check', 'dots'],
  }[lvl];
  $('#status').dataset.level = lvl;
  $('#ks-alert').hidden = !s || ksOn;
  setHTML($('#status-icon'), icon(text[2]));
  $('#status-title').textContent = text[0];
  $('#status-sub').textContent = text[1];
  const pub = s?.result?.publicIp;
  $('#pub-ip').textContent = pub ? pub.ip : '—';
  $('#pub-ip').classList.toggle('long', !!pub && pub.ip.length > 15);  // IPv6: smaller, so it fits
  $('#pub-where').textContent = pub ? (pub.where ? `exit in ${pub.where}` : ' ') : (s?.result ? 'no internet' : ' ');
  $('#copy-ip').hidden = !pub;
}

function renderVpns() {
  const s = ui.status;
  const lvl = level();
  const stateLabel = { leak: 'Leaking', down: 'Not working', stale: 'Active' };
  const switching = s.switching || ui.connecting;
  const cards = s.vpns.map((v) => {
    const active = !switching && s.active === v.id;
    const connecting = switching === v.id;
    let foot;
    if (v.error) foot = '<span class="p-state" data-level="fail"><i class="dot"></i>Config problem</span>';
    else if (connecting) foot = `<span class="p-state" data-level="busy">${icon('spin')} Connecting…</span>`;
    else if (active) foot = `<span class="p-state"><i class="dot"></i>${stateLabel[lvl] || 'Active'}</span>`;
    else foot = `<button class="btn sm" data-connect="${esc(v.id)}" ${switching || ui.busy ? 'disabled' : ''}>Connect</button>`;
    const cls = ['profile', active && 'is-active', connecting && 'is-connecting'].filter(Boolean).join(' ');
    return `<article class="${cls}" ${active ? `data-level="${lvl}"` : ''}>
      <div class="p-name" title="${esc(v.name)}">${esc(v.name)}</div>
      <div class="p-meta"><span>WireGuard</span><span class="mono p-server" title="${esc(v.server || '')}">${esc(v.server || 'cannot be read')}</span></div>
      <div class="p-foot">${foot}<button class="link" data-details="${esc(v.id)}">Details</button></div>
    </article>`;
  });
  cards.push(`<button class="profile add" data-add>
      <span class="add-icon">${icon('plus')}</span>
      <span class="p-name">Add VPN</span>
      <span class="muted small">Paste a WireGuard config</span>
    </button>`);
  setHTML($('#profiles'), cards.join(''));
}

function renderChecks() {
  const s = ui.status;
  const checks = s.switching ? [] : (s.result?.checks || []);
  const iconFor = { ok: 'check', warn: 'alert', fail: 'x' };
  setHTML($('#checks'), checks.length ? checks.map((c) => `
    <li class="check" data-level="${esc(c.level)}">
      <span class="c-icon">${icon(iconFor[c.level])}</span>
      <span class="c-name">${esc(c.name)}</span>
      <span class="c-text">${esc(c.text)}${c.id === 'killswitch' ? (s.killswitch === false
        ? ' <button class="link" data-ks="on">Turn on</button>'
        : ' <button class="link danger" data-ks="off">Turn off</button>') : ''}</span>
      <span class="c-how" title="How it's checked: ${esc(c.how)}">${esc(c.how)}</span>
    </li>`).join('') : `<li class="check muted">${s.switching ? 'Waiting for the switch to finish…' : 'Waiting for the first check…'}</li>`);

  const btn = $('#check-now');
  btn.disabled = ui.checking || !!s.switching;
  setHTML(btn, ui.checking ? `${icon('spin')} Checking…` : 'Check now');
  setHTML($('#interval'), s.intervals.map((v) =>
    `<button role="radio" data-interval="${v}" aria-checked="${v === s.interval}">${v}s</button>`).join(''));
}

function renderMeta() {
  const s = ui.status;
  if (!s) return;
  const parts = [];
  if (ui.checking) parts.push('Checking…');
  else if (s.result) parts.push(`Last check ${ago(s.result.at)} ago`);
  parts.push(`every ${s.interval}s`);
  if (s.switching) parts.push('paused while switching');
  $('#check-meta').textContent = parts.join(' · ');
}

/** Duration in minutes, as "45 min", "2 h" or "1 h 30 min". */
function duration(min) {
  const h = Math.floor(min / 60);
  const m = Math.round(min % 60);
  return h ? `${h} h${m ? ` ${m} min` : ''}` : `${m} min`;
}

/** The last 30 hours as bars of 30 minutes (sizes come from the service), each showing the worst
 *  result in it. An empty bar means no checks ran then: the service or the VM wasn't running. */
function renderHistory() {
  const s = ui.status;
  const size = s.historySlot;
  if (!size || !Array.isArray(s.history)) return;
  const bySlot = new Map(s.history.map((h) => [h.slot, h]));
  const last = Math.floor(now() / 1000 / size);
  const first = s.history.length ? s.history[0].slot : last;
  const label = { ok: 'All good', leak: 'Leak', down: 'VPN not working', none: 'No VPN' };
  const bars = [];
  let leaks = 0;
  let gaps = 0;
  for (let slot = last - s.historyLen + 1; slot <= last; slot++) {
    const h = bySlot.get(slot);
    const when = `${stamp(slot * size, false)}–${clock((slot + 1) * size).slice(0, 5)}`;
    if (!h) {
      const gap = slot > first && slot < last;  // nothing ran although the service had been running
      if (gap) gaps++;
      const why = slot < first ? 'No history yet' : gap ? 'No checks: the service or the VM was not running'
        : `No checks yet in these ${duration(size / 60)}`;
      bars.push(`<i ${gap ? 'data-gap ' : ''}data-tip="${esc(`${when}\n${why}`)}"></i>`);
      continue;
    }
    if (h.level === 'leak') leaks++;
    const detail = h.level === 'leak' && h.fails ? `\nLeaking: ${h.fails}` : '';
    const tip = `${when}\n${label[h.level] || h.level}${detail}\n${h.checks} check${h.checks === 1 ? '' : 's'}`;
    bars.push(`<i data-level="${esc(h.level)}" data-tip="${esc(tip)}"></i>`);
  }
  setHTML($('#strip'), bars.join(''));
  $('#history-label').textContent = `Last ${duration(s.historyLen * size / 60)} · ${duration(size / 60)} per bar`;
  const parts = [leaks ? `<span class="fail-text">Leaks in ${leaks} of ${s.historyLen} bars</span>` : 'No leaks'];
  if (gaps) parts.push(`<span class="fail-text">no checks for ${duration(gaps * size / 60)}</span>`);
  setHTML($('#history-summary'), parts.join(' · '));
}

/* Tooltip for the history bars: shown at once on hover (or tap), unlike the browser's own. */
function showTip(bar) {
  const tip = $('#tip');
  if (!bar) { tip.hidden = true; return; }
  tip.textContent = bar.dataset.tip;
  tip.hidden = false;
  const r = bar.getBoundingClientRect();
  const w = tip.offsetWidth;
  tip.style.left = `${Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8)}px`;
  const above = r.top - tip.offsetHeight - 8;
  tip.style.top = `${above >= 8 ? above : r.bottom + 8}px`;  // below the bar if there's no room above
}

function renderIfaces() {
  setHTML($('#ifaces'), ui.status.interfaces.map((i) => `
    <tr class="${i.up ? '' : 'is-down'}">
      <td><span class="if-name">${esc(i.name)}</span>${i.internet ? '<span class="badge">internet route</span>' : ''}</td>
      <td>${esc(i.role)}</td>
      <td class="mono">${i.addrs.length ? i.addrs.map(esc).join('<br>') : '—'}</td>
      <td><span class="if-state" data-level="${i.up ? 'ok' : 'idle'}"><i class="dot"></i>${i.up ? 'up' : 'down'}</span></td>
    </tr>`).join('') || '<tr><td colspan="4" class="muted">No interfaces found</td></tr>');
}

function renderEvents() {
  const ev = ui.status.events;
  setHTML($('#events'), ev.length
    ? ev.map((e) => `<li><time>${stamp(e.at)}</time><i class="dot" data-level="${esc(e.level)}"></i><span>${esc(e.text)}</span></li>`).join('')
    : '<li class="empty">Nothing yet</li>');
}

function renderTab() {
  const lvl = level();
  const name = { ok: 'Protected', leak: 'LEAK', down: 'VPN not working', none: 'No VPN', busy: 'Connecting…', stale: 'Checks stopped', offline: 'Offline', idle: 'Checking…' }[lvl];
  const ksOff = ui.status?.killswitch === false;
  const tab = `${lvl === 'leak' || ksOff ? '⚠ ' : ''}${name}${ksOff ? ' · kill switch OFF' : ''} · Lab Tunnel Manager`;
  if (tab === ui.lastTab) return;
  ui.lastTab = tab;
  document.title = tab;
  const color = getComputedStyle($('#status')).getPropertyValue('--lvl').trim() || '#888';
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="7" fill="${color}"/></svg>`;
  $('#favicon').href = `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

/* ───────────── actions ───────────── */

let toastTimer;
function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3000);
}

function showMessage(text) {
  $('#vpn-msg-text').textContent = text;
  $('#vpn-msg').hidden = !text;
}

async function connect(id) {
  const vpn = vpnById(id);
  ui.busy = true;
  ui.connecting = id;
  showMessage('');
  render();
  try {
    takeStatus(await api('/api/connect', { id }));
    const pub = ui.status.result?.publicIp;
    toast(`Connected to ${vpn?.name}${pub ? ` · ${pub.ip}` : ''}`);
  } catch (e) {
    if (!e.auth) showMessage(e.message);
  } finally {
    ui.busy = false;
    ui.connecting = null;
    poll();
  }
}

async function disconnect() {
  const vpn = activeVpn();
  if (!vpn || !confirm(`Disconnect ${vpn.name}?\n\nThe kill switch stays on, so this VM has no internet until you connect a VPN again.`)) return;
  ui.busy = true;
  showMessage('');
  try {
    takeStatus(await api('/api/disconnect', {}));
    toast(`Disconnected from ${vpn.name}`);
  } catch (e) {
    if (!e.auth) showMessage(e.message);
  } finally {
    ui.busy = false;
    poll();
  }
}

async function checkNow() {
  ui.checking = true;
  render();
  try {
    takeStatus(await api('/api/check', {}));
  } catch (e) {
    if (!e.auth) toast(e.message);
  } finally {
    ui.checking = false;
    render();
  }
}

async function setKillswitch(on) {
  if (!on && !confirm('Turn the kill switch off?\n\nThen nothing blocks this VM\'s traffic when the VPN is down: '
    + 'if the VPN drops, everything goes out directly through your normal connection, with your real IP.')) return;
  try {
    takeStatus(await api('/api/killswitch', { on }));
    toast(on ? 'Kill switch on' : 'Kill switch OFF');
  } catch (e) {
    if (!e.auth) toast(e.message);
  }
  render();
}

async function setIntervalTo(seconds) {
  try {
    takeStatus(await api('/api/settings', { interval: seconds }));
    render();
  } catch (e) {
    if (!e.auth) toast(e.message);
  }
}

async function copy(text) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text); // only on https or localhost
    ok = true;
  } catch {
    // plain http: the old way. Inside an open dialog, because the rest of the page is inert then.
    const t = Object.assign(document.createElement('textarea'), { value: text, readOnly: true });
    t.style.cssText = 'position:fixed;opacity:0';
    (document.querySelector('dialog[open]') || document.body).append(t);
    t.select();
    try { ok = document.execCommand('copy'); } catch { /* not supported */ }
    t.remove();
  }
  toast(!ok ? 'Could not copy: select the text instead' : text.length > 24 ? 'Copied' : `Copied ${text}`);
}

/* ── details dialog ── */

function openDetails(id) {
  if (!vpnById(id)) return;
  ui.detailsId = id;
  renderDetails();
  $('#details').showModal();
}

/** Fill the details dialog from the latest status; runs again on every refresh while it's open. */
function renderDetails() {
  const v = vpnById(ui.detailsId);
  if (!v) { $('#details').close(); return; } // removed meanwhile
  const s = ui.status;
  const isActive = s.active === v.id;
  const kv = (rows) => `<dl class="kv">${rows.map(([k, val]) => `<dt>${esc(k)}</dt><dd>${esc(val)}${
    /public key$/i.test(k) ? ` <button class="icon-btn inline" data-copy="${esc(val)}" title="Copy" aria-label="Copy ${esc(k)}">${icon('copy')}</button>` : ''}</dd>`).join('')}</dl>`;
  $('#d-title').textContent = v.name;
  $('#d-sub').textContent = v.error ? 'This config cannot be used' : `WireGuard · ${v.server}`;
  let body = '';
  if (v.error) {
    body += `<p class="form-error">${esc(v.error)}</p>`;
  } else {
    const l = v.live;
    const live = l ? [
      ['Last handshake', l.handshake ? `${ago(l.handshake)} ago` : 'never'],
      ...(l.endpoint ? [['Connected to', l.endpoint]] : []),
      ['Received', l.received], ['Sent', l.sent],
    ] : [['State', isActive ? 'the tunnel is down' : 'not connected']];
    body += `<h4>${isActive ? 'Live' : 'State'}</h4>${kv(live)}`;
    body += `<h4>Settings</h4>${kv(v.settings)}`;
  }
  body += `<p class="d-note small muted">Stored on the VM in <code>${esc(v.file)}</code>. The private key is never shown.</p>`;
  setHTML($('#d-body'), body);
  const busy = !!(s.switching || ui.busy);
  $('#d-connect').textContent = isActive ? 'Reconnect' : 'Connect';
  $('#d-connect').hidden = !!v.error;
  $('#d-connect').disabled = busy;
  $('#d-disconnect').hidden = !isActive;
  $('#d-disconnect').disabled = busy;
  $('#d-remove').disabled = busy;
}

async function removeVpn(id) {
  const v = vpnById(id);
  const inUse = ui.status.active === id;
  if (!v || !confirm(`Remove ${v.name}? Its config is deleted from the VM.${inUse
    ? '\n\nIt is in use: it gets disconnected first, and the kill switch blocks the internet until you connect another VPN.' : ''}`)) return;
  try {
    takeStatus(await api('/api/vpn/remove', { id }));
    $('#details').close();
    toast(`Removed ${v.name}`);
    render();
  } catch (e) {
    if (!e.auth) toast(e.message);
  }
}

/* ── add / replace dialog ── */

function openEditor(replaceId = null) {
  const v = replaceId ? vpnById(replaceId) : null;
  ui.editing = replaceId;
  $('#e-title').textContent = v ? `Edit ${v.name}` : 'Add VPN';
  $('#e-sub').textContent = v
    ? 'Change the name, or paste a new config to replace the current one.'
    : 'Paste the WireGuard config from your provider or server, or drop the .conf file here.';
  $('#e-config').placeholder = v ? 'Leave empty to keep the current config.' : $('#e-config').dataset.placeholder;
  $('#e-name').value = v ? v.name : '';
  $('#e-config').value = '';
  $('#e-file').value = '';
  $('#e-error').textContent = '';
  const replacingActive = v && ui.status.active === v.id;
  $('#e-connect-row').hidden = replacingActive; // the active VPN reconnects anyway
  $('#e-connect').checked = !ui.status.active;
  $('#e-fields').hidden = false;
  $('#e-result').hidden = true;
  $('#e-cancel').hidden = false;
  $('#e-save').textContent = 'Save';
  $('#e-save').disabled = false;
  $('#editor').showModal();
  $('#e-name').focus();
}

async function saveEditor(e) {
  e.preventDefault();
  if (!$('#e-result').hidden) return $('#editor').close(); // "Done"
  const save = $('#e-save');
  $('#e-error').textContent = '';
  save.disabled = true;
  save.innerHTML = `${icon('spin')} Saving…`;
  try {
    const res = await api('/api/vpn/add', {
      name: $('#e-name').value,
      config: $('#e-config').value,
      replace: ui.editing,
      connect: !$('#e-connect-row').hidden && $('#e-connect').checked,
    });
    takeStatus(res.status);
    render();
    const name = vpnById(res.id)?.name || 'VPN';
    const notes = res.notes || [];
    if (!notes.length && !res.connectError) {
      $('#editor').close();
      toast(`Saved ${name}`);
      return;
    }
    $('#e-result').innerHTML = `<p><strong>Saved ${esc(name)}.</strong></p>`
      + (res.connectError ? `<p class="form-error">${esc(res.connectError)}</p>` : '')
      + (notes.length ? `<p class="muted small">Changes made to the config:</p><ul class="notes">${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : '');
    $('#e-fields').hidden = true;
    $('#e-result').hidden = false;
    $('#e-cancel').hidden = true;
    save.textContent = 'Done';
    save.disabled = false;
  } catch (err) {
    if (!err.auth) $('#e-error').textContent = err.message;
    save.textContent = 'Save';
    save.disabled = false;
  }
}

async function loadFile(file = $('#e-file').files[0]) {
  if (!file) return;
  if (file.size > 32000) {
    $('#e-error').textContent = 'That file is too big to be a WireGuard config.';
    return;
  }
  $('#e-config').value = await file.text();
  if (!$('#e-name').value.trim()) $('#e-name').value = file.name.replace(/\.conf$/i, '').slice(0, 40);
  $('#e-error').textContent = '';
}

/* ───────────── wiring ───────────── */

function bind() {
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('#login-form button');
    $('#login-error').textContent = '';
    btn.disabled = true;
    try {
      await api('/api/login', { password: $('#password').value });
      $('#password').value = '';
      await poll();
    } catch (err) {
      $('#login-error').textContent = err.message;
      $('#password').select();
    } finally {
      btn.disabled = false;
    }
  });
  $('#logout').addEventListener('click', async () => {
    try { await api('/api/logout', {}); } catch { /* logged out either way */ }
    showLogin();
  });

  $('#profiles').addEventListener('click', (e) => {
    const c = e.target.closest('[data-connect]');
    const d = e.target.closest('[data-details]');
    if (c) connect(c.dataset.connect);
    else if (d) openDetails(d.dataset.details);
    else if (e.target.closest('[data-add]')) openEditor();
  });
  $('#vpn-msg-close').addEventListener('click', () => showMessage(''));
  $('#check-now').addEventListener('click', checkNow);
  $('#ks-on').addEventListener('click', () => setKillswitch(true));
  $('#checks').addEventListener('click', (e) => {
    const b = e.target.closest('[data-ks]');
    if (b) setKillswitch(b.dataset.ks === 'on');
  });
  $('#strip').addEventListener('mouseover', (e) => showTip(e.target.closest('[data-tip]')));
  $('#strip').addEventListener('mouseleave', () => showTip(null));
  $('#strip').addEventListener('click', (e) => showTip(e.target.closest('[data-tip]')));  // touch screens
  addEventListener('scroll', () => showTip(null), { passive: true });
  document.addEventListener('click', (e) => { if (!e.target.closest('#strip')) showTip(null); });
  $('#interval').addEventListener('click', (e) => {
    const b = e.target.closest('[data-interval]');
    if (b) setIntervalTo(Number(b.dataset.interval));
  });
  $('#copy-ip').addEventListener('click', () => {
    const pub = ui.status?.result?.publicIp;
    if (pub) copy(pub.ip);
  });

  $('#d-connect').addEventListener('click', () => {
    $('#details').close();
    connect(ui.detailsId);
  });
  $('#d-edit').addEventListener('click', () => {
    $('#details').close();
    openEditor(ui.detailsId);
  });
  $('#d-disconnect').addEventListener('click', () => {
    $('#details').close();
    disconnect();
  });
  $('#d-remove').addEventListener('click', () => removeVpn(ui.detailsId));
  $('#d-body').addEventListener('click', (e) => {
    const b = e.target.closest('[data-copy]');
    if (b) copy(b.dataset.copy);
  });
  $('#e-form').addEventListener('submit', saveEditor);
  $('#e-file').addEventListener('change', () => loadFile());
  $('#e-config').dataset.placeholder = $('#e-config').placeholder;
  // dropping a .conf file anywhere on the editor loads it
  $('#editor').addEventListener('dragover', (e) => { e.preventDefault(); $('#e-config').classList.add('drop'); });
  $('#editor').addEventListener('dragleave', (e) => { if (!$('#editor').contains(e.relatedTarget)) $('#e-config').classList.remove('drop'); });
  $('#editor').addEventListener('drop', (e) => {
    e.preventDefault();
    $('#e-config').classList.remove('drop');
    if (!$('#e-fields').hidden) loadFile(e.dataTransfer.files[0]);
  });

  for (const dialog of document.querySelectorAll('dialog')) {
    dialog.addEventListener('click', (e) => {
      // a click outside closes the read-only details, but never the editor (it would lose the pasted config)
      if (e.target.closest('[data-close]') || (e.target === dialog && dialog.id === 'details')) dialog.close();
    });
  }
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { ui.lastTab = ''; renderTab(); });
  // a tab in the background may have been throttled: catch up as soon as it's visible again
  document.addEventListener('visibilitychange', () => { if (!document.hidden && !$('#main').hidden) poll(); });
  setInterval(() => { renderMeta(); if (level() === 'stale') renderStatus(); }, 1000);
}

bind();
poll();
