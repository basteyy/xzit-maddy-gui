// Small building blocks: DOM, server calls, dialogs, formatting.
const App = { me: null, route: '', cleanup: [] };

// h('div', {class: 'x', onclick: f}, child, …) builds an element. Text always
// ends up in text nodes, never in HTML.
function h(tag, attrs, ...kids) {
  const svg = tag === 'svg' || tag === 'use' || (attrs && attrs.ns);
  const el = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false || k === 'ns') continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  add(el, kids);
  return el;
}
function add(el, kids) {
  for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined && k !== false && k !== '') el.append(k);
  return el;
}
const icon = (name, cls) => h('svg', { class: 'ico ' + (cls || ''), 'aria-hidden': 'true' }, h('use', { href: '/img/icons.svg#' + name }));

function btn(label, onclick, opt = {}) {
  const b = h('button', { type: opt.type || 'button', class: 'btn ' + (opt.cls || 'btn-plain'), title: opt.title, 'aria-label': opt.title, disabled: opt.disabled },
    opt.icon && icon(opt.icon), opt.icon && label ? ' ' : null, label);
  if (onclick) b.addEventListener('click', () => during(b, onclick));
  return b;
}
const iconBtn = (name, title, onclick, danger) => btn('', onclick, { icon: name, title, cls: 'btn-icon' + (danger ? ' danger' : '') });

// during blocks a button while its action runs and reports errors.
async function during(b, f) {
  if (b.disabled) return;
  b.disabled = true;
  b.setAttribute('aria-busy', 'true');
  try { await f(); } catch (e) { fail(e); } finally { b.disabled = false; b.removeAttribute('aria-busy'); }
}

class ApiError extends Error {
  constructor(code, detail, status) { super(code); this.code = code; this.detail = detail || ''; this.status = status; }
}
const errText = (e) => (e instanceof ApiError ? (TEXTS['err_' + e.code] ? T('err_' + e.code, { d: e.detail }).trim() : T('err_generic', { d: (e.code + ' ' + e.detail).trim() })) : T('err_generic', { d: e.message }));

async function api(method, path, body, opt = {}) {
  const headers = {};
  if (App.me) headers['X-CSRF-Token'] = App.me.csrf;
  if (opt.background) headers['X-Background'] = '1';
  if (body !== undefined && !opt.raw) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch('/api/' + path, { method, headers, body: body === undefined ? undefined : opt.raw ? body : JSON.stringify(body), credentials: 'same-origin' });
  } catch { throw new ApiError('network'); }
  let data = {};
  try { data = await res.json(); } catch { /* empty answer */ }
  if (res.ok) return data;
  const err = new ApiError(data.error || 'network', data.detail, res.status);
  if (res.status === 401 && data.error === 'login_required' && App.me) { App.me = null; start(); }
  throw err;
}
const get = (p, opt) => api('GET', p, undefined, opt);
const post = (p, b) => api('POST', p, b || {});

function toast(text, bad) {
  const el = h('div', { class: 'toast align-items-center' + (bad ? ' is-bad' : ''), role: bad ? 'alert' : 'status' },
    h('div', { class: 'd-flex' }, h('div', { class: 'toast-body' }, text),
      h('button', { type: 'button', class: 'btn-close me-2 m-auto', 'data-bs-dismiss': 'toast', 'aria-label': T('close') })));
  document.getElementById('toasts').append(el);
  el.addEventListener('hidden.bs.toast', () => el.remove());
  new bootstrap.Toast(el, { delay: bad ? 10000 : 4000 }).show();
}
const fail = (e) => { if (!(e instanceof ApiError && e.code === 'login_required')) toast(errText(e), true); };

// dialog shows a modal. submit may throw; the error then appears in the form.
function dialog({ title, body, submit, label, danger, size, cancel, onclose }) {
  const box = h('div', { class: 'note bad-note', role: 'alert', hidden: true });
  const ok = submit && h('button', { type: 'submit', class: 'btn ' + (danger ? 'btn-danger' : 'btn-primary') }, label || T('save'));
  const form = h('form', { class: 'modal-content', autocomplete: 'off', novalidate: true },
    h('div', { class: 'modal-header' }, h('h2', { class: 'modal-title' }, title), h('button', { type: 'button', class: 'btn-close', 'data-bs-dismiss': 'modal', 'aria-label': T('close') })),
    h('div', { class: 'modal-body' }, box, body),
    h('div', { class: 'modal-footer' }, cancel === null ? null : h('button', { type: 'button', class: 'btn btn-plain', 'data-bs-dismiss': 'modal' }, cancel || (submit ? T('cancel') : T('close'))), ok));
  const el = h('div', { class: 'modal fade', tabindex: '-1', 'aria-label': title }, h('div', { class: 'modal-dialog ' + (size || '') }, form));
  document.body.append(el);
  const m = new bootstrap.Modal(el, { backdrop: submit ? 'static' : true });
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (!submit) return;
    during(ok, async () => {
      box.hidden = true;
      try { if ((await submit()) !== false) m.hide(); } catch (e) { box.textContent = errText(e); box.hidden = false; }
    });
  });
  el.addEventListener('shown.bs.modal', () => { const f = form.querySelector('[autofocus], .modal-body input:not([type=checkbox]), .modal-body textarea, .modal-footer button'); if (f) f.focus(); });
  el.addEventListener('hidden.bs.modal', () => { m.dispose(); el.remove(); if (onclose) onclose(); });
  m.show();
  return { hide: () => m.hide(), el, form };
}
const ask = (title, text, label, submit, extra) => dialog({ title, body: [h('p', { class: 'mb-0' }, text), extra], label, danger: true, submit });

// Form fields
let fieldNo = 0;
function field(label, input, hint) {
  const id = 'f' + ++fieldNo;
  const target = input.matches('input,select,textarea') ? input : input.querySelector('input,select,textarea');
  target.id = id;
  if (hint) target.setAttribute('aria-describedby', id + 'h');
  return h('div', { class: 'mb-3' }, h('label', { class: 'form-label', for: id }, label), input, hint && h('div', { class: 'form-text', id: id + 'h' }, hint));
}
const input = (attrs) => h('input', { type: 'text', class: 'form-control', ...attrs });
const select = (options, value, attrs) => h('select', { class: 'form-select', ...attrs }, options.map(([v, t]) => h('option', { value: v, selected: v === value }, t)));
function check(label, checked, hint) {
  const id = 'f' + ++fieldNo;
  const i = h('input', { type: 'checkbox', class: 'form-check-input', id, checked });
  const el = h('div', { class: 'form-check mb-3' }, i, h('label', { class: 'form-check-label', for: id }, label), hint && h('div', { class: 'form-text' }, hint));
  el.input = i;
  return el;
}
function unit(inputEl, text) { return h('div', { class: 'input-group' }, inputEl, h('span', { class: 'input-group-text' }, text)); }

const randomPassword = (n = 18) => {
  const set = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  while (s.length < n) for (const x of crypto.getRandomValues(new Uint8Array(32))) if (x < set.length * 4 && s.length < n) s += set[x % set.length];
  return s;
};
// Password field with a button to show it and, if wanted, one to create it.
function password(attrs = {}, withGenerate) {
  const i = input({ type: 'password', autocomplete: 'new-password', ...attrs });
  const eye = btn('', () => show(i.type === 'password'), { icon: 'eye', title: T('show') });
  const show = (v) => { i.type = v ? 'text' : 'password'; i.classList.toggle('mono', v); eye.replaceChildren(icon(v ? 'eye-slash' : 'eye')); };
  const el = h('div', { class: 'input-group' }, i, eye, withGenerate && btn('', () => { i.value = randomPassword(); show(true); }, { icon: 'shuffle', title: T('generate') }));
  el.input = i;
  return el;
}

async function copy(text) {
  try { await navigator.clipboard.writeText(text); } catch {
    // The clipboard API is missing on plain http pages.
    const t = h('textarea', { class: 'visually-hidden' }, text);
    (document.querySelector('.modal.show') || document.body).append(t);
    t.select();
    document.execCommand('copy');
    t.remove();
  }
  toast(T('copied'));
}
const copyBtn = (text) => iconBtn('clipboard', T('copy'), () => copy(text));

// Formatting
const num = (n) => new Intl.NumberFormat(locale()).format(n || 0);
function bytes(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1024; i++; }
  return new Intl.NumberFormat(locale(), { maximumFractionDigits: n < 10 && i > 0 ? 1 : 0 }).format(n) + ' ' + u[i];
}
const isZero = (t) => !t || String(t).startsWith('0001-');
const dateTime = (t) => (isZero(t) ? T('never') : new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(t)));
const day = (s, opt) => new Intl.DateTimeFormat(locale(), opt || { day: 'numeric', month: 'short' }).format(new Date(s + 'T12:00:00'));

// Page parts
function pagehead(title, ...tools) {
  document.title = title + ' – xzit maddy gui';
  return h('div', { class: 'pagehead' }, h('h1', {}, title), tools.length ? h('div', { class: 'tools' }, tools) : null);
}
const panel = (...kids) => h('section', { class: 'panel panel-pad' }, kids);
const empty = (text, ...actions) => h('div', { class: 'empty' }, h('p', {}, text), actions);
const note = (cls, ...kids) => h('div', { class: 'note ' + cls }, kids);

// table builds a table that turns into stacked rows on small screens. Every
// column is [heading, class].
function table(cols, rows) {
  return h('div', { class: 'table-responsive' }, h('table', { class: 'table stack' },
    h('thead', {}, h('tr', {}, cols.map(([t, c]) => h('th', { scope: 'col', class: c }, t || h('span', { class: 'visually-hidden' }, T('edit')))))),
    h('tbody', {}, rows.map((r) => h('tr', {}, r.map((c, i) => h('td', { class: cols[i][1], 'data-l': cols[i][0] }, c)))))));
}

// Switch for receiving or sending. key is "*", a domain or an address.
function mailSwitch(dir, key, on, opt = {}) {
  const i = h('input', { type: 'checkbox', role: 'switch', class: 'form-check-input', checked: on, disabled: opt.disabled,
    'aria-label': (dir === 'recv' ? T('recv') : T('send')) + ' ' + (key === '*' ? T('st_all') : key) });
  const run = async (v) => {
    await post('switch', { dir, key, on: v });
    i.checked = v;
    toast(T(v ? 'sw_on_done' : 'sw_off_done', { d: T(dir), k: key === '*' ? T('whole_server') : key }));
    if (opt.done) await opt.done(v);
  };
  i.addEventListener('change', async () => {
    const want = i.checked;
    i.checked = !want;
    if (want) { i.disabled = true; try { await run(true); } catch (e) { fail(e); } finally { i.disabled = false; } return; }
    const all = key === '*' ? '_all' : '';
    ask(T('off_' + dir + all + '_q', { k: key }), T('off_' + dir + all + '_t'), T('off_do'), () => run(false),
      dir === 'send' && opt.email2fa && !key.includes('@') ? note('warn-note mt-3 mb-0', T('off_code_warn')) : null);
  });
  return h('div', { class: 'form-check form-switch m-0 d-inline-block' }, i);
}
