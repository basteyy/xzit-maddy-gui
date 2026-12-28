// Frame, navigation and sign-in.
const NAV = [
  ['overview', 'speedometer2'], null,
  ['mailboxes', 'mailbox'], ['aliases', 'at'], ['domains', 'globe2'], null,
  ['stats', 'bar-chart'], ['queue', 'hourglass-split'], ['dns', 'patch-check'], ['sts', 'shield-check'], ['log', 'terminal'], null,
  ['firewall', 'bricks', true], ['backups', 'archive', true], ['admins', 'people', true], ['settings', 'sliders', true],
];
const stored = (k) => { try { return localStorage.getItem(k) || ''; } catch { return ''; } };
const store = (k, v) => { try { if (v) localStorage.setItem(k, v); else localStorage.removeItem(k); } catch { /* private mode */ } };

// A mailbox that signed in itself only has its own area. The server enforces this,
// here it only decides what is shown.
const isBox = () => App.me && App.me.role === 'mailbox';

function setLang(l) {
  LANG = l;
  store('mxg-lang', l);
  document.documentElement.lang = l;
  if (App.me && !isBox()) { App.me.lang = l; post('me', { lang: l }).catch(fail); }
  start();
}
function setTheme(t) {
  store('mxg-theme', t);
  window.mxgTheme();
  if (App.me && !isBox()) { App.me.theme = t; post('me', { theme: t }).catch(fail); }
}
function menus() {
  const drop = (ic, title, items) => h('div', { class: 'dropdown' }, h('button', { type: 'button', class: 'btn btn-icon', 'data-bs-toggle': 'dropdown', 'aria-expanded': 'false', title, 'aria-label': title }, icon(ic)),
    h('ul', { class: 'dropdown-menu dropdown-menu-end' }, items.map(([t, f, on]) => h('li', {}, h('button', { type: 'button', class: 'dropdown-item' + (on ? ' active' : ''), onclick: f }, t)))));
  const theme = stored('mxg-theme');
  const redo = (t) => () => { setTheme(t); start(); };
  return [h('div', { class: 'btn-group', role: 'group', 'aria-label': T('language') }, Object.keys(LANG_NAMES).map((l) => h('button', { type: 'button', class: 'btn btn-icon' + (l === LANG ? ' fw-bold text-body' : ''), 'aria-pressed': String(l === LANG), title: LANG_NAMES[l], onclick: () => setLang(l) }, l.toUpperCase()))),
    drop({ light: 'sun', dark: 'moon' }[theme] || 'circle-half', T('theme'), [[T('theme_auto'), redo(''), !theme], [T('theme_light'), redo('light'), theme === 'light'], [T('theme_dark'), redo('dark'), theme === 'dark']])];
}

const version = () => ['Version ' + App.me.version, App.me.build && [h('br'), T('built', { t: dateTime(App.me.build) })]];
const logoutBtn = () => iconBtn('box-arrow-right', T('logout'), async () => { await post('logout'); App.me = null; start(); });

// frameBox is the page around the own area of a mailbox, without navigation.
function frameBox() {
  document.getElementById('app').replaceChildren(h('div', { class: 'solo' },
    h('header', { class: 'topbar' }, h('div', { class: 'brand me-auto' }, h('img', { src: '/img/favicon.svg', alt: '' }), h('span', {}, 'maddy xzitgui')), menus(), logoutBtn()),
    h('main', { class: 'main', id: 'main' })));
}

function frame() {
  if (isBox()) return frameBox();
  const nav = h('nav', { 'aria-label': 'maddy xzitgui' });
  if (!App.me.must) {
    for (const n of NAV) {
      if (!n) { nav.append(h('hr')); continue; }
      if (n[2] && !isSuper()) continue;
      nav.append(h('a', { href: '#/' + n[0], 'data-page': n[0] }, icon(n[1]), T('nav_' + n[0])));
    }
    if (nav.lastChild.tagName === 'HR') nav.lastChild.remove();
  }
  const brand = () => h('a', { class: 'brand', href: '#/overview' }, h('img', { src: '/img/favicon.svg', alt: '' }), h('span', {}, 'maddy xzitgui'));
  const rail = h('aside', { class: 'rail offcanvas-lg offcanvas-start', id: 'rail', tabindex: '-1', 'aria-label': T('menu') }, h('div', { class: 'rail-in' }, brand(), nav, h('div', { class: 'rail-foot' }, version(), h('br'), h('a', { href: 'https://maddy.xzit.de', target: '_blank', rel: 'noopener' }, 'maddy.xzit.de'))));
  const top = h('header', { class: 'topbar' }, h('button', { type: 'button', class: 'btn btn-icon d-lg-none', 'data-bs-toggle': 'offcanvas', 'data-bs-target': '#rail', 'aria-label': T('menu') }, icon('list')), h('div', { class: 'd-lg-none me-auto' }, brand()), menus(),
    h('a', { class: 'btn btn-icon', href: '#/profile', title: T('nav_profile') }, icon('person-circle'), h('span', { class: 'd-none d-sm-inline ms-2' }, App.me.name)),
    logoutBtn());
  const main = h('main', { class: 'main', id: 'main' });
  document.getElementById('app').replaceChildren(h('div', { class: 'frame' }, rail, h('div', {}, top, main)));
  nav.addEventListener('click', () => { const o = bootstrap.Offcanvas.getInstance(rail); if (o) o.hide(); });
}

function cleanup() { App.cleanup.forEach((f) => f()); App.cleanup = []; }

let visit = 0;
async function route(keep) {
  if (!App.me) return;
  let [, name, sub] = (location.hash || '#/overview').split('/');
  if (App.me.must) name = 'profile';
  if (isBox()) [name, sub] = ['mybox', name]; else if (name === 'mybox') name = 'overview';
  const entry = NAV.find((n) => n && n[0] === name);
  if (!Pages[name] || (entry && entry[2] && !isSuper())) name = 'overview';
  const my = ++visit;
  const main = document.getElementById('main');
  document.querySelectorAll('.rail nav a').forEach((a) => { const on = a.dataset.page === name; a.classList.toggle('on', on); if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  if (keep) main.classList.add('busy'); else main.replaceChildren(h('div', { class: 'loading' }, T('loading')));
  cleanup();
  const el = h('div');
  const reload = () => { if (my === visit) return route(true); };
  try {
    // Pages fill el first, so the old content stays until the new one is ready.
    await Pages[name](el, reload, sub);
    if (my !== visit) return;
    main.replaceChildren(el);
  } catch (e) {
    if (my !== visit || !App.me) return;
    main.replaceChildren(pagehead(T('nav_' + name)), note('bad-note', errText(e), h('div', {}, btn(T('retry'), () => route()))));
  } finally { if (my === visit) main.classList.remove('busy'); }
  if (!keep) scrollTo(0, 0);
}

// --- sign-in ---
function gate(body) {
  cleanup();
  document.querySelectorAll('.modal, .modal-backdrop').forEach((m) => m.remove());
  document.body.removeAttribute('style');
  document.body.classList.remove('modal-open');
  document.title = T('login') + ' – maddy xzitgui';
  // Routes of mail between servers, drawn as plain lines.
  const S = (t, a) => h(t, { ns: true, ...a });
  const lanes = h('svg', { viewBox: '0 0 600 800', preserveAspectRatio: 'xMidYMid slice', 'aria-hidden': 'true' });
  const P = [['M-20 130H190L330 270H640', .55], ['M-20 190H170L390 410H640', 1], ['M-20 560H210L300 470H640', .55], ['M-20 640H250L420 470', .3], ['M-20 710H400L640 470', .3], ['M-20 60H260L470 270', .3]];
  P.forEach(([d, o]) => lanes.append(S('path', { d, fill: 'none', stroke: '#7cc3de', 'stroke-width': 5, 'stroke-opacity': o, 'stroke-linejoin': 'round' })));
  [[330, 270], [390, 410], [300, 470], [420, 470]].forEach(([cx, cy]) => lanes.append(S('circle', { cx, cy, r: 10, fill: '#fff' })));
  document.getElementById('app').replaceChildren(h('div', { class: 'gate' }, h('div', { class: 'gate-form position-relative' }, h('div', { class: 'gate-tools' }, menus()), h('main', {}, h('img', { src: '/img/favicon.svg', alt: '', width: 48, height: 48, class: 'mb-3' }), body)), h('div', { class: 'gate-side' }, lanes)));
  const f = document.querySelector('.gate [autofocus]');
  if (f) f.focus();
}
function gateForm(title, fields, label, submit, extra) {
  const err = h('div', { class: 'note bad-note', role: 'alert', hidden: true });
  const b = h('button', { class: 'btn btn-primary w-100' }, label);
  const f = h('form', {}, h('h1', { class: 'mb-4' }, title), err, fields, b, extra);
  const showErr = (e) => { err.textContent = errText(e); err.hidden = false; };
  f.addEventListener('submit', (ev) => { ev.preventDefault(); during(b, async () => { err.hidden = true; try { await submit(); } catch (e) { showErr(e); } }); });
  f.showErr = showErr;
  return f;
}
function loginView() {
  const name = idn(input({ autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', autofocus: true, required: true })), pw = password({ autocomplete: 'current-password' });
  gate(gateForm(T('login_title'), [field(T('login_who'), name), field(T('password'), pw)], T('login'), async () => {
    const r = await post('login', { name: toAscii(name.value.trim()), password: pw.input.value });
    if (r.step === '2fa') codeView(r, r.methods[0]); else signedIn(r);
  }));
}
function codeView(p, method) {
  const code = input({ class: 'form-control' + (method === 'recovery' ? ' mono' : ' code-input'), autocomplete: method === 'recovery' ? 'off' : 'one-time-code', inputmode: method === 'recovery' ? 'text' : 'numeric', maxlength: method === 'recovery' ? 24 : 7, autofocus: true });
  const status = h('p', { class: 'soft', role: 'status' });
  let form;
  const send = btn(T('code_send'), async () => { try { await post('login/send', { token: p.token }); status.textContent = T('code_sent'); send.textContent = T('code_resend'); p.sent = true; } catch (e) { form.showErr(e); } }, { cls: 'btn-plain w-100 mb-3' });
  const others = p.methods.filter((m) => m !== method).map((m) => h('div', {}, h('button', { type: 'button', class: 'btn btn-link px-0', onclick: () => codeView(p, m) }, T('use_' + m))));
  form = gateForm(T('code_title'), [method === 'email' && [status, send], field(T('code_' + method, { to: p.email }), code)], T('code_check'), async () => {
    try { signedIn(await post('login/verify', { token: p.token, method, code: code.value })); } catch (e) { code.value = ''; code.focus(); throw e; }
  }, h('div', { class: 'mt-3' }, others, h('button', { type: 'button', class: 'btn btn-link px-0', onclick: loginView }, T('back'))));
  gate(form);
  if (method === 'email' && !p.sent) send.click();
}
function signedIn(me) {
  App.me = me;
  if (me.lang && !stored('mxg-lang')) { LANG = me.lang; document.documentElement.lang = LANG; }
  if (me.theme && !stored('mxg-theme')) { store('mxg-theme', me.theme); window.mxgTheme(); }
  // The language of the page is also the language of login mails.
  if (!isBox() && (!me.lang || me.lang !== LANG)) post('me', { lang: LANG }).catch(() => {});
  start();
}

async function start() {
  if (!App.me) {
    try { App.me = await get('me'); } catch (e) {
      if (e.code !== 'login_required') { document.getElementById('app').replaceChildren(h('div', { class: 'main pt-5' }, note('bad-note', errText(e), h('div', {}, btn(T('retry'), start))))); return; }
      loginView();
      return;
    }
  }
  frame();
  await route();
}
addEventListener('hashchange', () => route());
start();
