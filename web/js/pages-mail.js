// Pages about mail: overview, mailboxes, aliases, domains, statistics, queue,
// DNS check and log.
const Pages = {};
const isSuper = () => App.me.role === 'superadmin';

Pages.overview = async (el, reload) => {
  const d = await get('overview');
  const st = d.status, c = st.conf;
  const n = d.stats.days[d.stats.days.length - 1];
  const act = (a) => async () => { await post('service', { action: a }); toast(T('srv_done', { a: T('srv_' + a) })); setTimeout(reload, 1200); };
  const tools = !st.installed ? [] : st.active
    ? [btn(T('srv_restart'), act('restart'), { icon: 'arrow-clockwise' }), btn(T('srv_stop'), () => { ask(T('srv_stop_q'), T('srv_stop_t'), T('srv_stop'), act('stop')); }, { icon: 'stop-fill' })]
    : [btn(T('srv_start'), act('start'), { icon: 'play-fill', cls: 'btn-primary' })];

  const pipe = (dir, cls, off, count) => {
    const label = h('b', {}, T(off ? dir + '_is_off' : dir + '_on'));
    return h('div', { class: 'pipe ' + cls + (off || !st.active ? ' off' : '') },
      h('div', { class: 'pipe-line' }, mailSwitch(dir, '*', !off, { disabled: !c.integrated, done: reload, email2fa: d.email_2fa })), label, h('span', { class: 'soft' }, T('today', { n: num(count) })));
  };
  const dns = d.dns;
  const dnsText = isZero(dns.time) ? h('small', {}, T('dns_never')) : dns.fail ? h('span', { class: 'bad' }, T('dns_problems', { n: dns.fail })) : dns.warn ? h('span', { class: 'warn' }, T('dns_warns', { n: dns.warn })) : h('span', { class: 'good' }, T('dns_fine'));
  const fig = (label, value, href) => h(href ? 'a' : 'div', { href }, h('dl', {}, h('dt', {}, label), h('dd', {}, value)));

  add(el, [pagehead(T('nav_overview'), tools),
    st.conf_error && note('bad-note', T('conf_bad', { e: st.conf_error })),
    !st.conf_error && !c.integrated && note('warn-note', T('need_int'), ' ', isSuper() ? h('div', {}, h('a', { class: 'btn btn-primary', href: '#/settings/server' }, T('need_int_btn'))) : T('need_int_super')),
    c.integrated && !(c.app_passwords && c.filters && c.senders) && isSuper() && note('warn-note', T('need_int_some'), h('div', {}, h('a', { class: 'btn btn-primary', href: '#/settings/server' }, T('need_int_btn')))),
    st.stale && note('warn-note', T('conf_stale'), h('div', {}, btn(T('srv_restart'), act('restart'), { cls: 'btn-primary' }))),
    !d.stats.online && note('warn-note', T('journal_off')),
    h('section', { class: 'panel flow' },
      h('div', { class: 'flow-end' }, icon('cloud'), T('internet')), pipe('recv', 'in', d.recv_off, n.recv),
      h('div', { class: 'flow-server' + (st.active ? '' : ' down') }, h('strong', {}, c.hostname || 'maddy'),
        h('div', { class: st.active ? 'good' : 'bad' }, !st.installed ? T('srv_missing') : st.active ? T('srv_running', { v: st.version }) : T('srv_stopped')), st.active && st.since && h('small', { class: 'soft' }, T('since', { t: dateTime(st.since) }))),
      pipe('send', 'out', d.send_off, n.sent), h('div', { class: 'flow-end' }, icon('cloud'), T('internet'))),
    h('div', { class: 'figures' }, fig(T('fig_mailboxes'), num(d.mailboxes), '#/mailboxes'), fig(T('fig_queue'), num(d.queue), '#/queue'), fig(T('fig_rejected'), num(n.rejected), '#/stats'),
      fig(T('fig_dns'), dnsText, '#/dns'), fig(T('fig_disk'), st.disk_total ? bytes(st.disk_free) : '–')),
    panel(h('h2', {}, T('last14')), columnChart(buckets(d.stats.days, ['recv', 'sent']), [T('received'), T('sent')]))]);
};

// --- mailboxes ---
function clientTable(address, host, pw) {
  const row = (l, v, extra) => h('tr', {}, h('td', { class: 'soft ps-0' }, l), h('td', {}, h('span', { class: 'mono' }, v), extra && h('div', { class: 'soft' }, extra)), h('td', { class: 'text-end pe-0' }, copyBtn(v)));
  return h('table', { class: 'table client' }, h('tbody', {}, row(T('login_name'), address), pw && row(T('password'), pw), row(T('mb_imap'), host, T('mb_client_ssl', { p: 993 })), row(T('mb_smtp'), host, T('mb_client_ssl', { p: 465 }))));
}
function clientInfo(address, host, pw) {
  dialog({ title: T('mb_client') + ' ' + address, body: [h('p', {}, T('mb_client_t')), pw && note('warn-note', T('mb_pw_once')), clientTable(address, host, pw)] });
}

// App passwords: one per device, each can be removed on its own. The list works
// for administrators and for the owner of the mailbox; on.create and on.remove
// make the difference.
function appPanel(m, d, on) {
  const own = App.me.role === 'mailbox';
  const body = h('div', {});
  const box = h('div', { class: 'note bad-note', role: 'alert', hidden: true });
  const run = async (f) => { box.hidden = true; try { await f(); if (on.changed) on.changed(); } catch (e) { box.textContent = errText(e); box.hidden = false; } };
  const row = (p) => {
    const el = h('li', {});
    const plain = () => el.replaceChildren(h('div', { class: 'grow' }, h('strong', { class: 'text-break' }, p.name), h('div', { class: 'soft small' }, T(!p.by || p.by === m.address ? 'app_since_own' : 'app_since', { t: dateTime(p.created), n: p.by }))), iconBtn('trash', T('app_del', { n: p.name }), confirm, true));
    const confirm = () => {
      const yes = btn(T('del'), () => run(async () => { await on.remove(p); m.apps = m.apps.filter((x) => x !== p); draw(); toast(T('app_deleted', { n: p.name })); }), { cls: 'btn-danger' });
      el.replaceChildren(h('div', { class: 'grow' }, T('app_del_q', { n: p.name })), btn(T('cancel'), plain, { cls: 'btn-plain' }), yes);
      yes.focus();
    };
    plain();
    return el;
  };
  const draw = (fresh) => {
    const name = input({ maxlength: 60, placeholder: T('app_name_ph'), autofocus: !own });
    const make = btn(T('app_new'), () => run(async () => { const p = await on.create(name.value); m.apps.push(p); draw(p); }), { cls: 'btn-primary' });
    name.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); make.click(); } });
    body.replaceChildren(...[
      fresh ? note('', h('strong', {}, T('app_made', { n: fresh.name })), h('div', { class: 'app-pw' }, h('span', { class: 'mono' }, fresh.password), copyBtn(fresh.password)), h('div', {}, T('app_once'))) : h('p', {}, T(own ? 'app_t_own' : 'app_t')),
      m.apps.length > 0 && h('ul', { class: 'app-list' }, m.apps.map(row)), box,
      fresh ? [!own && [h('h3', { class: 'h6 mt-4' }, T('app_rest')), clientTable(m.address, d.hostname)], h('div', { class: 'mb-3' }, btn(T('app_more'), () => draw(), { icon: 'plus-lg' }))]
        : m.apps.length < 10 ? field(T('app_name'), h('div', { class: 'input-group' }, name, make)) : h('p', { class: 'soft' }, T('err_app_limit')),
      h('p', { class: 'soft small mb-0' }, T('app_when')),
    ].flat(2).filter(Boolean));
  };
  if (d.apps_ready && m.login !== false) draw();
  else if (d.apps_ready) body.append(note('warn-note', T('app_nologin')));
  else body.append(note('warn-note', T('app_need'), own ? h('div', {}, T('app_need_own')) : isSuper() ? h('div', {}, h('a', { class: 'btn btn-primary', href: '#/settings/server', onclick: on.leave }, T('need_int_btn'))) : h('div', {}, T('need_int_super'))));
  return body;
}
function appPasswords(m, d, reload) {
  let changed = false;
  const dlg = dialog({ title: T('app_title') + ' ' + m.address, onclose: () => { if (changed) reload(); },
    body: appPanel(m, d, { create: (name) => post('mailboxes/apps', { address: m.address, name }), remove: (p) => post('mailboxes/apps/delete', { id: p.id }), changed: () => { changed = true; }, leave: () => dlg.hide() }) });
}

Pages.mailboxes = async (el, reload) => {
  const d = await get('mailboxes');
  const doms = d.domains || [];
  const create = () => {
    const name = input({ autofocus: true, autocapitalize: 'none', spellcheck: 'false', value: d.mailboxes.length ? '' : 'postmaster' });
    const dom = select(doms.map((x) => [x, '@' + x]), filterDom.value || doms[0], { 'aria-label': T('do_name') });
    const pw = password({}, true);
    dialog({ title: T('mb_new'), label: T('mb_new'), body: [field(T('mb_name'), h('div', { class: 'input-group' }, name, dom)), field(T('password'), pw, T('mb_pw_hint'))],
      submit: async () => {
        const address = name.value.trim().toLowerCase() + '@' + dom.value;
        await post('mailboxes', { address, password: pw.input.value });
        toast(T('mb_created', { a: address }));
        clientInfo(address, d.hostname, pw.input.value);
        reload();
      } });
  };
  const changePw = (m) => {
    const pw = password({ autofocus: true }, true);
    dialog({ title: T('mb_pw'), body: [h('p', {}, h('strong', {}, m.address)), field(T('pr_new'), pw, T('mb_pw_hint')), h('p', { class: 'soft mb-0' }, T('mb_pw_t'))],
      submit: async () => { await post('mailboxes/password', { address: m.address, password: pw.input.value }); toast(T('mb_pw_done', { a: m.address })); if (!m.login) reload(); } });
  };
  const remove = (m) => {
    const conf = input({ autocomplete: 'off', spellcheck: 'false', placeholder: m.address });
    const keep = check(T('mb_del_keep'), false);
    const dlg = dialog({ title: T('mb_del_q', { a: m.address }), danger: true, label: T('del'),
      body: [h('p', {}, T('mb_del_t', { n: d.usage ? num(m.messages) : '' })), m.storage && keep, field(T('mb_del_confirm'), conf)],
      submit: async () => { await post('mailboxes/delete', { address: m.address, keep_mail: keep.input.checked }); toast(T('mb_deleted', { a: m.address })); reload(); } });
    const ok = dlg.form.querySelector('[type=submit]');
    ok.disabled = true;
    conf.addEventListener('input', () => { ok.disabled = conf.value.trim().toLowerCase() !== m.address; });
  };

  const search = input({ type: 'search', placeholder: T('search'), 'aria-label': T('search'), class: 'form-control grow' });
  const filterDom = select([['', T('mb_domain')], ...doms.map((x) => [x, x])], '', { 'aria-label': T('do_name') });
  const list = h('section', { class: 'panel' });
  const off = (l, key) => (l || []).includes(key);
  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const rows = d.mailboxes.filter((m) => (!q || (m.address + ' ' + m.aliases.join(' ')).includes(q)) && (!filterDom.value || m.address.endsWith('@' + filterDom.value)));
    if (!d.mailboxes.length) return list.replaceChildren(empty(T('mb_none'), btn(T('mb_new'), create, { cls: 'btn-primary', icon: 'plus-lg' })));
    if (!rows.length) return list.replaceChildren(empty(T('mb_nohit')));
    const sw = (dir, m) => {
      const l = d[dir + '_blocked'], dom = m.address.split('@')[1];
      const above = off(l, '*') ? T('by_server') : off(l, dom) ? T('by_domain') : '';
      return h('div', {}, mailSwitch(dir, m.address, m[dir], { disabled: !d.integrated, done: reload }), above && h('div', { class: 'tag warn' }, above));
    };
    list.replaceChildren(table([[T('address'), ''], [T('mb_msgs'), 'num'], [T('mb_size'), 'num'], [T('recv'), ''], [T('send'), ''], ['', 'acts']],
      rows.map((m) => [
        [h('strong', { class: 'text-break' }, m.address), m.aliases.length ? h('div', { class: 'soft small' }, T('mb_aliases', { l: m.aliases.join(', ') })) : null,
          h('div', { class: 'small' }, h('button', { type: 'button', class: 'btn btn-link btn-line', onclick: () => appPasswords(m, d, reload) }, m.apps.length ? T('app_count', { n: m.apps.length }) : T('app_count0'))),
          m.forward && h('div', { class: 'small text-break' }, T(m.forward.enabled ? (m.forward.keep ? 'mb_fw_copy' : 'mb_fw') : 'mb_fw_off', { l: m.forward.targets.join(', ') })),
          m.totp && h('div', { class: 'small' }, h('button', { type: 'button', class: 'btn btn-link btn-line', onclick: () => ask(T('mb_2fa_q', { a: m.address }), T('mb_2fa_t'), T('mb_2fa_do'), async () => { await post('mailboxes/2fa-off', { address: m.address }); toast(T('pr_2fa_off')); reload(); }) }, T('mb_2fa'))),
          !m.login && h('div', { class: 'tag warn' }, T('mb_nologin')), !m.storage && h('div', { class: 'tag warn' }, T('mb_nostore'))],
        d.usage ? num(m.messages) : '–', d.usage ? bytes(m.bytes) : '–', sw('recv', m), sw('send', m),
        [iconBtn('info-circle', T('mb_client'), () => clientInfo(m.address, d.hostname)), iconBtn('key', T('mb_pw'), () => changePw(m)), iconBtn('phone', T('app_title'), () => appPasswords(m, d, reload)), iconBtn('trash', T('del'), () => remove(m), true)],
      ])));
  };
  search.addEventListener('input', draw);
  filterDom.addEventListener('change', draw);
  add(el, [pagehead(T('nav_mailboxes'), btn(T('mb_new'), create, { cls: 'btn-primary', icon: 'plus-lg', disabled: !doms.length })),
    !d.integrated && note('warn-note', T('need_int')), d.mailboxes.length > 0 && h('div', { class: 'filters' }, search, doms.length > 1 ? filterDom : null), list]);
  draw();
};

// --- aliases ---
Pages.aliases = async (el, reload) => {
  const d = await get('aliases');
  const doms = d.domains || [];
  const edit = (a) => {
    const [loc, dom] = a ? a.address.split('@') : ['', doms[0]];
    const name = input({ value: loc, autofocus: true, autocapitalize: 'none', spellcheck: 'false' });
    const sel = select(doms.map((x) => [x, '@' + x]), dom, { 'aria-label': T('do_name') });
    const targets = idn(h('textarea', { class: 'form-control mono', rows: 4, spellcheck: 'false', autocapitalize: 'none' }));
    targets.value = a ? a.targets.join('\n') : '';
    const noteIn = input({ value: a ? a.note || '' : '', maxlength: 200 });
    const on = check(T('al_enabled'), a ? a.enabled : true), own = a && a.own, as = check(T('al_sendas'), a ? !a.no_send_as : true, T('al_sendas_h'));
    dialog({ title: a ? T('al_edit') : T('al_new'), body: [field(T('address'), h('div', { class: 'input-group' }, name, sel), T('al_copy_h')), field(T('al_targets'), targets, T('al_targets_h')), field(T('al_note') + ' (' + T('optional') + ')', noteIn), !own && d.senders && as, on],
      submit: async () => {
        const address = name.value.trim().toLowerCase() + '@' + sel.value;
        await post('aliases', { address, old: a ? a.address : '', targets: addrList(targets.value), note: noteIn.value.trim(), enabled: on.input.checked, no_send_as: !own && !as.input.checked });
        toast(T('al_saved', { a: address }));
        reload();
      } });
  };
  const local = (t) => !t.includes('@') || doms.includes(t.split('@')[1]);
  const targetList = (ts) => ts.map((t) => h('div', { class: 'text-break' }, t, ' ', !local(t) && h('span', { class: 'tag' }, T('al_ext'))));
  const add1 = btn(T('al_new'), () => edit(), { cls: 'btn-primary', icon: 'plus-lg', disabled: !d.integrated });
  const manual = Object.entries(d.manual || {});
  add(el, [pagehead(T('nav_aliases'), add1), !d.integrated && note('warn-note', T('need_int')),
    h('section', { class: 'panel' }, d.aliases.length ? table([[T('address'), ''], [T('al_targets'), 'wide'], [T('al_note'), ''], [T('state'), ''], ['', 'acts']],
      d.aliases.map((a) => [h('strong', { class: 'text-break' }, a.address), targetList(a.targets), [a.note, a.own && h('div', { class: 'soft small' }, T('al_own')), a.no_send_as && h('div', { class: 'soft small' }, T('al_nosendas'))], h('span', { class: 'tag ' + (a.enabled ? 'good' : 'warn') }, a.enabled ? T('on') : T('off')),
        [iconBtn('pencil', T('edit'), () => edit(a)), iconBtn('trash', T('del'), () => ask(T('al_del_q', { a: a.address }), T('al_del_t'), T('del'), async () => { await post('aliases/delete', { address: a.address }); toast(T('al_deleted', { a: a.address })); reload(); }), true)]]))
      : empty(T('al_none'))),
    d.aliases.some((a) => a.targets.some((t) => !local(t))) && h('p', { class: 'soft narrow' }, T('al_fwd_note')),
    manual.length > 0 && [h('h2', {}, T('al_manual')), h('p', { class: 'soft' }, T('al_manual_t', { f: d.manual_file })), h('section', { class: 'panel' }, table([[T('address'), ''], [T('al_targets'), 'wide']], manual.map(([k, v]) => [h('span', { class: 'text-break' }, k), targetList(v)])))]]);
};

// --- domains ---
Pages.domains = async (el, reload) => {
  const d = await get('domains');
  const create = () => {
    const name = idn(input({ autofocus: true, placeholder: 'example.org', autocapitalize: 'none', spellcheck: 'false' }));
    dialog({ title: T('do_new'), label: T('do_new'), body: [h('p', {}, T('do_new_t')), field(T('do_name'), name, T('do_idn'))],
      submit: async () => { const n = toAscii(name.value.trim().toLowerCase()); await post('domains', { name: n }); toast(T('do_added', { d: n })); reload(); } });
  };
  const dkim = (x) => {
    const name = x.selector + '._domainkey.' + x.name;
    const parts = (x.dkim.match(/.{1,250}/g) || []).map((s) => '"' + s + '"').join(' ');
    const rec = (l, v) => h('div', { class: 'mb-3' }, h('div', { class: 'form-label' }, l), h('div', { class: 'd-flex gap-2' }, h('div', { class: 'mono flex-fill diff' }, v), copyBtn(v)));
    const dlg = dialog({ title: T('do_dkim') + ' ' + x.name, size: 'modal-lg', body: x.dkim ? [h('p', {}, T('do_dkim_t')), rec(T('do_rec_name'), name), rec(T('do_rec_value'), x.dkim),
      h('details', { class: 'mb-3' }, h('summary', {}, T('do_rec_bind')), rec('', `${name}. IN TXT ( ${parts} )`)),
      btn(T('do_rotate'), () => { dlg.hide(); ask(T('do_rotate_q', { d: x.name }), T('do_rotate_t'), T('do_rotate'), async () => { await post('domains/dkim', { name: x.name }); toast(T('do_rotated')); reload(); }); }, { icon: 'arrow-clockwise' })] : h('p', { class: 'mb-0' }, T('do_nokey')) });
  };
  add(el, [pagehead(T('nav_domains'), h('a', { class: 'btn btn-plain', href: '#/dns' }, icon('patch-check'), ' ', T('do_check')), btn(T('do_new'), create, { cls: 'btn-primary', icon: 'plus-lg', disabled: !d.can_edit })),
    !d.can_edit && note('warn-note', T('do_noedit')), !d.integrated && note('warn-note', T('need_int')),
    h('section', { class: 'panel' }, table([[T('do_name'), ''], [T('nav_mailboxes'), 'num'], [T('nav_aliases'), 'num'], [T('recv'), ''], [T('send'), ''], ['', 'acts']],
      d.domains.map((x) => [[h('strong', { class: 'text-break' }, x.name), ' ', x.primary && h('span', { class: 'tag' }, T('do_primary'))], num(x.mailboxes), num(x.aliases),
        mailSwitch('recv', x.name, x.recv, { disabled: !d.integrated, done: reload }), mailSwitch('send', x.name, x.send, { disabled: !d.integrated, done: reload, email2fa: d.email_2fa }),
        [btn(T('do_dkim'), () => dkim(x), { icon: 'key' }), ' ', h('a', { class: 'btn btn-plain', href: '#/sts/' + x.name, title: 'MTA-STS', 'aria-label': 'MTA-STS ' + x.name }, icon('shield-check'), h('span', { class: 'd-md-none d-xl-inline' }, ' MTA-STS')), ' ', !x.primary && d.can_edit && iconBtn('trash', T('do_remove'), () => ask(T('do_del_q', { d: x.name }), T('do_del_t'), T('do_remove'), async () => { await post('domains/delete', { name: x.name }); toast(T('do_removed', { d: x.name })); reload(); }), true)]])))]);
};

// --- statistics ---
const KINDS = { received: 'good', delivered: 'good', sent: '', deferred: 'warn', spam: 'warn', bounced: 'bad', rejected: 'bad', aborted: 'warn' };
// rcptStates lists recipients whose mail ended differently.
const rcptStates = (l) => h('div', {}, l.map((x) => h('div', { class: 'mb-1 text-break' }, x.to, ' ', h('span', { class: 'tag ' + (KINDS[x.state] || '') }, T('k_' + x.state)), x.why && h('div', { class: 'soft small why' }, x.why))));
Pages.stats = async (el) => {
  const range = select([['7', T('st_7')], ['30', T('st_30')], ['90', T('st_90')], ['365', T('st_365')]], '30', { 'aria-label': T('st_range') });
  const scope = select([['', T('st_all')]], '', { 'aria-label': T('st_scope') });
  const out = h('div');
  const meta = await get('mailboxes').catch(() => ({ domains: [], mailboxes: [] }));
  add(scope, [(meta.domains || []).map((x) => h('option', { value: x }, x)), meta.mailboxes.map((m) => h('option', { value: m.address }, m.address))]);
  const load = async () => {
    out.classList.add('busy');
    const r = await get(`stats?days=${range.value}&scope=${encodeURIComponent(scope.value)}`);
    const t = r.total, whole = !scope.value;
    const fig = (l, v) => h('div', {}, h('dl', {}, h('dt', {}, l), h('dd', {}, num(v))));
    const bars = (map, title) => {
      const rows = Object.entries(map).sort((a, b) => (b[1].recv || 0) + (b[1].sent || 0) - (a[1].recv || 0) - (a[1].sent || 0)).slice(0, 15);
      const top = Math.max(1, ...rows.map(([, x]) => Math.max(x.recv || 0, x.sent || 0)));
      if (!rows.length) return null;
      const bar = (v, c) => { const b = h('div', { class: 'bar ' + c, hidden: !v }); b.style.width = (100 * (v || 0)) / top + '%'; return b; };
      return [h('h2', {}, title), h('section', { class: 'panel' }, table([[T('address'), ''], ['', 'barcell'], [T('received'), 'num'], [T('sent'), 'num'], [T('st_rejected'), 'num'], [T('st_auth'), 'num']],
        rows.map(([k, x]) => [h('span', { class: 'text-break' }, k), h('div', {}, bar(x.recv, ''), bar(x.sent, 's2')), num(x.recv), num(x.sent), num(x.rejected), num(x.auth_fail)])))];
    };
    out.replaceChildren();
    add(out, [!r.online && note('warn-note', T('journal_off')),
      h('div', { class: 'figures' + (whole ? ' four' : '') }, fig(T('received'), t.recv), fig(T('sent'), t.sent), whole && fig(T('st_delivered'), t.delivered), whole && fig(T('st_deferred'), t.deferred), whole && fig(T('st_bounced'), t.bounced), fig(T('st_rejected'), t.rejected), whole && fig(T('st_spam'), t.spam), fig(T('st_auth'), t.auth_fail)),
      panel(h('h2', {}, T('st_mail')), t.recv || t.sent ? columnChart(buckets(r.days, ['recv', 'sent']), [T('received'), T('sent')]) : h('p', { class: 'soft mb-0' }, T('st_empty'))),
      (t.rejected || t.auth_fail) && panel(h('h2', {}, T('st_guard')), columnChart(buckets(r.days, ['rejected', 'auth_fail']), [T('st_rejected'), T('st_auth')])),
      whole && bars(r.domains, T('st_domains')), whole && bars(r.mailboxes, T('st_boxes'))]);
    out.classList.remove('busy');
  };
  const hist = h('section', { class: 'panel' });
  const q = input({ type: 'search', placeholder: T('hi_search'), 'aria-label': T('hi_search'), class: 'form-control grow' });
  const kind = select([['', T('all')], ['in', T('k_in')], ['out', T('k_out')], ...Object.keys(KINDS).map((k) => [k, T('k_' + k)])], '', { 'aria-label': T('state') });
  const keep = h('span', { class: 'soft align-self-center' });
  let shown = 25;
  const loadHist = async () => {
    const r = await get(`history?q=${encodeURIComponent(q.value)}&kind=${kind.value}`);
    keep.textContent = r.days ? T('hi_keep', { n: r.days }) : '';
    const more = r.mails.splice(shown);
    hist.replaceChildren(r.days === 0 ? empty(T('hi_offmsg')) : !r.mails.length ? empty(T('hi_none')) : table([[T('time'), 'text-nowrap'], [T('hi_from'), ''], [T('hi_to'), ''], [T('state'), '']],
      r.mails.map((m) => [dateTime(m.t), h('span', { class: 'text-break' }, m.from || T('nullsender')), m.each && m.k === 'out' ? rcptStates(m.each) : (m.to || []).map((x) => h('div', { class: 'text-break' }, x)),
        h('div', {}, h('span', { class: 'tag ' + (KINDS[m.state] || '') }, T('k_' + m.state)), m.state === 'aborted' && h('div', { class: 'small why' }, T('hi_aborted')), m.k === 'in' && m.each && [h('div', { class: 'soft small' }, T('hi_forward')), rcptStates(m.each)], !m.each && m.why && h('div', { class: 'soft small text-break why' }, m.why))])));
    if (more.length) hist.append(h('div', { class: 'p-3 text-center border-top' }, btn(T('hi_more'), () => { shown += 75; return loadHist(); })));
  };
  let timer;
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => loadHist().catch(fail), 300); });
  kind.addEventListener('change', () => loadHist().catch(fail));
  range.addEventListener('change', () => load().catch(fail));
  scope.addEventListener('change', () => { q.value = scope.value; load().catch(fail); loadHist().catch(fail); });
  await Promise.all([load(), loadHist()]);
  add(el, [pagehead(T('nav_stats')), h('div', { class: 'filters' }, range, scope), out, h('h2', { class: 'mt-4' }, T('hi_title')), h('div', { class: 'filters' }, q, kind, keep), hist]);
};

// --- queue ---
Pages.queue = async (el, reload) => {
  const { queue } = await get('queue');
  const act = (op, id, msg) => async () => { await post('queue/' + op, { id }); toast(T(msg)); setTimeout(reload, op === 'retry' ? 14000 : 300); };
  const now = Date.now();
  add(el, [pagehead(T('nav_queue'), btn(T('refresh'), reload, { icon: 'arrow-clockwise' }), queue.length > 1 && [btn(T('qu_retry_all'), act('retry', '*', 'qu_retried'), { icon: 'play-fill' }), btn(T('qu_del_all'), () => ask(T('qu_del_all_q', { n: queue.length }), T('qu_del_t'), T('del'), act('delete', '*', 'qu_deleted')), { icon: 'trash' })]),
    h('section', { class: 'panel' }, !queue.length ? empty(T('qu_none')) : table([[T('qu_subject'), ''], [T('hi_from'), ''], [T('qu_rcpt'), 'wide'], [T('qu_size'), 'num'], [T('qu_next'), ''], ['', 'acts']],
      queue.map((m) => [[h('strong', { class: 'text-break' }, m.subject || '–'), h('div', { class: 'soft small' }, dateTime(m.first))], h('span', { class: 'text-break' }, m.from || T('nullsender')),
        m.rcpts.map((r) => h('div', { class: 'mb-1' }, h('div', { class: 'text-break' }, r.address), r.error && h('div', { class: 'soft small text-break' }, r.error))), bytes(m.size),
        [new Date(m.next) <= now ? T('qu_soon') : dateTime(m.next), h('div', { class: 'soft small' }, T('qu_tries', { n: m.attempts }))],
        [iconBtn('play-fill', T('retry'), act('retry', m.id, 'qu_retried')), iconBtn('trash', T('del'), () => ask(T('qu_del_q'), T('qu_del_t'), T('del'), act('delete', m.id, 'qu_deleted')), true)]])))]);
};

// --- DNS ---
const DNS_NAME = { spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC', mtasts: 'MTA-STS', stsfile: 'HTTPS', tlsrpt: 'TLS-RPT', port25: 'Port 25' };
const DNS_ICON = { ok: ['check-circle-fill', 'good'], warn: ['exclamation-triangle-fill', 'warn'], fail: ['x-octagon-fill', 'bad'], info: ['info-circle', 'soft'] };
// dnsRow shows one result of a check. With full, the value for the DNS appears
// even if everything is fine, but never next to a correct value of another form.
function dnsRow(i, full, ...more) {
  const [ic, cls] = DNS_ICON[i.state];
  const found = i.id === 'cert' && i.found.length ? [T('dn_until', { d: day(i.found[0], { dateStyle: 'medium' }) }) + (i.detail ? ' (' + i.detail + ')' : '')] : i.found;
  const detail = i.detail && i.id !== 'cert';
  const wantRow = i.expected && (i.state !== 'ok' || (full && i.found.includes(i.expected)));
  return h('div', { class: 'dns-row' }, h('div', { class: cls }, icon(ic), h('span', { class: 'visually-hidden' }, i.state)), h('div', {}, h('strong', {}, DNS_NAME[i.id] || i.type), DNS_NAME[i.id] && i.type === 'TXT' && h('div', { class: 'soft small' }, 'TXT')), h('div', {},
    full && i.expected ? h('div', { class: 'dns-rec mt-0' }, h('span', { class: 'mono' }, i.name), copyBtn(i.name)) : h('div', { class: 'mono' }, i.name), h('div', {}, T('dns_' + i.code), detail && h('span', { class: 'soft' }, ' ' + i.detail)),
    wantRow && h('div', { class: 'dns-rec' }, h('span', { class: 'soft' }, T('dn_want')), h('span', { class: 'mono' }, i.expected), copyBtn(i.expected)),
    (found.length || (i.expected && i.state !== 'ok')) && i.type !== 'TCP 25' ? h('div', { class: 'dns-rec' }, h('span', { class: 'soft' }, T('dn_have')), h('div', { class: 'mono' }, found.length ? found.map((f) => h('div', {}, f)) : h('span', { class: 'soft' }, T('dn_nothing')))) : null, more));
}
Pages.dns = async (el) => {
  const out = h('div');
  const show = (d) => {
    const res = d.results.slice().sort((a, b) => a.domain.localeCompare(b.domain));
    out.replaceChildren();
    add(out, [!d.ips.length && note('warn-note', T('dn_noip')), !res.length && h('section', { class: 'panel' }, empty(T('dn_none'))),
      res.map((r) => [h('div', { class: 'd-flex flex-wrap align-items-baseline gap-2 mb-2' }, h('h2', { class: 'm-0' }, r.domain || T('dn_server', { h: (r.items[0] || {}).name || '' })), h('span', { class: 'soft small' }, T('dn_last', { t: dateTime(r.time) }))),
        h('section', { class: 'panel' }, r.items.map((i) => dnsRow(i, false, i.id === 'mtasts' && i.state !== 'ok' && h('a', { class: 'd-inline-block mt-1', href: '#/sts/' + r.domain }, T(i.expected ? 'edit' : 'sts_set')))))])]);
  };
  const run = btn(T('dn_run'), async () => {
    run.lastChild.textContent = T('dn_running');
    out.classList.add('busy');
    try { show(await post('dns')); } finally { out.classList.remove('busy'); run.lastChild.textContent = T('dn_run'); }
  }, { cls: 'btn-primary', icon: 'patch-check' });
  show(await get('dns'));
  add(el, [pagehead(T('nav_dns'), run), out]);
};

// --- log ---
Pages.log = async (el) => {
  const box = h('div', { class: 'log', tabindex: 0, role: 'log' });
  const q = input({ type: 'search', placeholder: T('lo_filter'), 'aria-label': T('lo_filter'), class: 'form-control grow' });
  const only = check(T('lo_errors'), false);
  only.classList.replace('mb-3', 'align-self-center');
  only.classList.add('mb-0');
  let lines = [], paused = false;
  const hit = (l) => (!only.input.checked || l.l !== 'info') && (!q.value || (l.m + ' ' + l.x + ' ' + JSON.stringify(l.f || '')).toLowerCase().includes(q.value.toLowerCase()));
  const row = (l) => h('div', { class: l.l }, h('time', {}, new Intl.DateTimeFormat(locale(), { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date(l.t))), ' ',
    l.m ? h('b', {}, l.m + ': ') : null, l.x, l.f ? h('span', { class: 'soft' }, ' ' + Object.entries(l.f).map(([k, v]) => k + '=' + (typeof v === 'string' ? v : JSON.stringify(v))).join(' ')) : null);
  const draw = () => { const hits = lines.filter(hit); box.replaceChildren(...(hits.length ? hits.map(row) : [h('div', { class: 'soft' }, T(lines.length ? 'hi_none' : 'lo_wait'))])); box.scrollTop = box.scrollHeight; };
  q.addEventListener('input', draw);
  only.input.addEventListener('change', draw);
  const pause = btn(T('lo_pause'), () => { paused = !paused; pause.replaceChildren(icon(paused ? 'play-fill' : 'pause-fill'), ' ' + T(paused ? 'lo_resume' : 'lo_pause')); if (!paused) draw(); }, { icon: 'pause-fill' });
  add(el, [pagehead(T('nav_log'), pause), h('div', { class: 'filters' }, q, only), h('section', { class: 'panel' }, box)]);
  draw();
  let fresh = true, queued = false;
  const es = new EventSource('/api/log');
  es.onopen = () => { fresh = true; };
  es.onmessage = (ev) => {
    if (fresh) { lines = []; fresh = false; } // a new connection repeats the last lines
    lines.push(JSON.parse(ev.data));
    if (lines.length > 2000) lines.splice(0, 500);
    if (paused || queued) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; const end = box.scrollHeight - box.scrollTop - box.clientHeight < 60 || lines.length < 5; const pos = box.scrollTop; draw(); if (!end) box.scrollTop = pos; });
  };
  es.onerror = () => { if (es.readyState === 2) get('me').catch(() => {}); };
  App.cleanup.push(() => es.close());
};
