// The own area of a mailbox that signed in itself. Every tab is a page of its
// own; the server only ever acts on the mailbox of the session.
const BOX_TABS = [['mail', 'bx_mail'], ['security', 'bx_security'], ['forward', 'bx_forward'], ['filters', 'bx_filters'], ['history', 'bx_history']];
let newRule = null; // rule to start with, set by the tab with disposable addresses

Pages.mybox = async (el, reload, sub) => {
  const cur = BOX_TABS.some(([k]) => k === sub) ? sub : 'mail';
  const d = await get('box');
  const body = h('div', {});
  await BoxTabs[cur](body, d, reload);
  add(el, [pagehead(T('nav_mybox')), h('p', { class: 'own-address' }, d.address),
    h('ul', { class: 'nav nav-underline settings-nav' }, BOX_TABS.map(([k, t]) => h('li', { class: 'nav-item' }, h('a', { class: 'nav-link' + (k === cur ? ' active' : ''), href: '#/' + k, 'aria-current': k === cur ? 'page' : undefined }, T(t))))), body]);
};

const BoxTabs = {};
const missing = (key) => note('warn-note', T(key), ' ', T('bx_ask'));

BoxTabs.mail = (el, d) => {
  const [name, dom] = d.address.split('@');
  const fig = (l, v) => h('div', {}, h('dl', {}, h('dt', {}, l), h('dd', {}, v)));
  const tag = input({ value: 'shop', maxlength: 40, autocapitalize: 'none', spellcheck: 'false', class: 'form-control mono' });
  const full = h('span', { class: 'mono' });
  const word = () => tag.value.trim().toLowerCase().replace(/[äöüß]/g, (c) => ({ ä: 'ae', ö: 'oe', ü: 'ue', ß: 'ss' }[c])).replace(/[^a-z0-9._-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '') || 'shop';
  const show = () => { full.textContent = name + '+' + word() + '@' + dom; };
  tag.addEventListener('input', show);
  show();
  add(el, [!d.recv && note('warn-note', T('bx_recv_off')), !d.send && note('warn-note', T('bx_send_off')),
    d.usage && h('div', { class: 'figures' }, fig(T('bx_used'), bytes(d.usage.bytes)), fig(T('mb_msgs'), num(d.usage.messages))),
    panel(h('h2', {}, T('own_client')), h('p', {}, T('own_client_t')), clientTable(d.address, d.hostname)),
    d.plus && panel(h('h2', {}, T('bx_plus')), h('p', {}, T('bx_plus_t')), field(T('bx_plus_word'), tag),
      h('div', { class: 'app-pw' }, full, iconBtn('clipboard', T('copy'), () => copy(full.textContent))),
      h('p', { class: 'mt-3' }, T('bx_plus_why')), d.filters_ready && h('p', {}, btn(T('bx_plus_rule'), () => { newRule = { field: 'to', value: name + '+' + word(), folder: 'Junk' }; location.hash = '#/filters'; }, { icon: 'plus-lg' })),
      h('p', { class: 'soft small mb-0' }, T('bx_plus_limits'))),
    panel(h('h2', {}, T('bx_send')), h('p', {}, T(d.senders.length ? 'bx_send_t' : 'bx_send_none')),
      d.senders.length > 0 && h('ul', { class: 'app-list' }, [d.address, ...d.senders].map((a) => h('li', {}, h('span', { class: 'grow text-break' }, a), copyBtn(a)))),
      d.senders.length > 0 && h('p', { class: 'soft small mb-0' }, T('bx_send_how')))]);
};

BoxTabs.security = async (el, d, reload) => {
  const { sessions, current } = await get('me/sessions');
  const cur = password({ autocomplete: 'current-password' }), neu = password({}, true), rep = password();
  const b = h('button', { class: 'btn btn-primary' }, T('pr_password'));
  const form = h('form', { class: 'panel panel-pad' }, h('h2', {}, T('own_pw')), h('p', {}, T('own_pw_t')), h('input', { type: 'text', autocomplete: 'username', value: d.address, hidden: true }),
    field(T('cur_password'), cur), field(T('pr_new'), neu, T('mb_pw_hint')), field(T('pr_repeat'), rep), b);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); during(b, async () => {
    if (neu.input.value !== rep.input.value) { toast(T('pr_mismatch'), true); return; }
    await post('box/password', { current: cur.input.value, new: neu.input.value });
    [cur, neu, rep].forEach((p) => { p.input.value = ''; });
    toast(T('own_pw_done'));
  }); });
  const done = (r) => (r.codes ? showCodes(r.codes, reload) : reload());
  add(el, [panel(h('h2', {}, T('app_title')), appPanel({ address: d.address, apps: d.apps }, d, { create: (name) => post('box/apps', { name }), remove: (p) => post('box/apps/delete', { id: p.id }) })),
    form,
    panel(h('h2', {}, T('pr_2fa')), h('p', {}, T('bx_2fa_t')),
      factor('phone', T('pr_totp'), T('pr_totp_t'), d.totp, () => setupTOTP('box/2fa/', done), () => withPassword(T('bx_2fa_off'), async (pw) => { await post('box/2fa/off', { password: pw }); toast(T('pr_2fa_off')); reload(); })),
      d.totp && recoveryRow(d.recovery, (pw) => post('box/2fa/recovery', { password: pw }).then(done))),
    h('h2', {}, T('pr_sessions')), sessionTable(sessions, current, reload)]);
};

BoxTabs.forward = (el, d, reload) => {
  const f = d.forward;
  if (!f.ready) return add(el, [missing('bx_fw_need')]);
  const goal = (t) => h('li', {}, h('span', { class: 'grow text-break' }, t));
  if (f.admin && f.targets.length) return add(el, [panel(h('h2', {}, T('bx_forward')), h('p', {}, T(f.enabled ? (f.keep ? 'bx_fw_admin_copy' : 'bx_fw_admin') : 'bx_fw_admin_off')), h('ul', { class: 'app-list mb-0' }, f.targets.map(goal)))]);
  const targets = idn(h('textarea', { class: 'form-control mono', rows: 3, spellcheck: 'false', autocapitalize: 'none' }));
  targets.value = f.targets.join('\n');
  const keep = check(T('bx_fw_keep'), f.keep, T('bx_fw_keep_h'));
  const pw = password({ autocomplete: 'current-password' });
  const send = async (list, msg) => {
    if (msg !== 'bx_fw_ended' && !list.length) { toast(T('err_no_target'), true); return; }
    await post('box/forward', { password: pw.input.value, targets: list, keep: keep.input.checked });
    toast(T(msg));
    reload();
  };
  const b = h('button', { class: 'btn btn-primary' }, T('save'));
  const form = h('form', { class: 'panel panel-pad' }, h('h2', {}, T('bx_forward'), ' ', f.targets.length > 0 && h('span', { class: 'tag ' + (f.enabled ? 'good' : 'warn') }, T(f.enabled ? 'on' : 'off'))), h('p', {}, T('bx_fw_t')),
    f.targets.length > 0 && !f.enabled && note('warn-note', T('bx_fw_paused')), !f.foreign && note('', T('bx_fw_local')),
    field(T('al_targets'), targets, T('bx_fw_targets_h')), keep, h('input', { type: 'text', autocomplete: 'username', value: d.address, hidden: true }), field(T('cur_password'), pw, T('bx_fw_pw_h')),
    h('div', { class: 'd-flex flex-wrap gap-2' }, b, f.targets.length > 0 && btn(T('bx_fw_end'), () => send([], 'bx_fw_ended'))));
  form.addEventListener('submit', (ev) => { ev.preventDefault(); during(b, () => send(addrList(targets.value), 'bx_fw_saved')); });
  add(el, [form, h('p', { class: 'soft narrow' }, T('bx_fw_note'))]);
};

BoxTabs.filters = async (el, d) => {
  if (!d.filters_ready) return add(el, [missing('bx_fl_need')]);
  let f = await get('box/filters');
  const box = h('div', {});
  const save = async (blocked, rules) => { f = await post('box/filters', { blocked, rules }); draw(); };
  const gone = (name) => name !== 'INBOX' && !f.folders.includes(name);

  const edit = (r, i) => {
    const kind = select([['from', T('fl_from')], ['to', T('fl_to')], ['subject', T('fl_subject')]], r ? r.field : 'from');
    const value = input({ value: r ? r.value : '', maxlength: 200, autofocus: true, spellcheck: 'false', autocapitalize: 'none' });
    const other = '\n';
    const names = f.folders.filter((n) => n !== 'INBOX');
    const known = !r || !r.folder || names.includes(r.folder);
    const folder = select([...names.map((n) => [n, n]), [other, T('fl_newfolder')]], r && r.folder && known ? r.folder : known && names.length ? names[0] : other);
    const name = input({ value: known ? '' : r.folder, maxlength: 100 });
    const nameField = field(T('fl_foldername'), name, T('fl_folder_h'));
    const upd = () => { nameField.hidden = folder.value !== other; };
    folder.addEventListener('change', upd);
    upd();
    const seen = check(T('fl_seen'), r ? !!r.seen : false);
    dialog({ title: T(i === undefined ? 'fl_new' : 'fl_edit'), body: [field(T('fl_where'), kind), field(T('fl_has'), value, T('fl_has_h')), field(T('fl_folder'), folder), nameField, seen],
      submit: async () => {
        const x = { field: kind.value, value: value.value, folder: folder.value === other ? name.value : folder.value, seen: seen.input.checked };
        const rules = f.rules.slice();
        if (i === undefined) rules.push(x); else rules[i] = x;
        await save(f.blocked, rules);
        toast(T('fl_saved'));
      } });
  };

  const draw = () => {
    const who = idn(input({ placeholder: 'werbung@example.net', autocapitalize: 'none', spellcheck: 'false' }));
    const block = btn(T('fl_block'), async () => {
      const l = addrList(who.value);
      if (!l.length) { who.focus(); return; }
      await save([...f.blocked, ...l], f.rules);
      toast(T('fl_blocked', { a: l.join(', ') }));
    }, { cls: 'btn-primary' });
    who.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); block.click(); } });
    box.replaceChildren();
    add(box, [panel(h('h2', {}, T('fl_senders')), h('p', {}, T('fl_senders_t', { f: f.junk || 'Junk' })),
      f.blocked.length > 0 && h('ul', { class: 'app-list' }, f.blocked.map((a) => h('li', {}, h('span', { class: 'grow text-break' }, a, !a.includes('@') && h('span', { class: 'soft' }, ' ' + T('fl_domain'))), iconBtn('trash', T('fl_unblock', { a }), async () => { await save(f.blocked.filter((x) => x !== a), f.rules); toast(T('fl_unblocked', { a })); }, true)))),
      field(T('fl_sender'), h('div', { class: 'input-group' }, who, block), T('fl_sender_h'))),
    panel(h('h2', {}, T('fl_rules')), h('p', {}, T('fl_rules_t')),
      f.rules.length > 0 && h('ul', { class: 'app-list' }, f.rules.map((r, i) => h('li', {}, h('div', { class: 'grow text-break' }, T('fl_' + r.field), ' ', T('fl_contains'), ' ', h('strong', {}, r.value),
        h('div', { class: 'soft small' }, T('fl_goes', { f: r.folder === 'INBOX' ? T('fl_inbox') : r.folder }), r.seen && ', ' + T('fl_seen_s')),
        gone(r.folder) && h('div', { class: 'small' }, h('span', { class: 'tag warn' }, T('fl_gone')), ' ', h('button', { type: 'button', class: 'btn btn-link btn-line', onclick: (ev) => during(ev.currentTarget, async () => { await save(f.blocked, f.rules); toast(T('fl_made', { f: r.folder })); }) }, T('fl_make')))),
      h('div', { class: 'text-nowrap' }, i > 0 && iconBtn('arrow-up', T('fl_up'), async () => { const l = f.rules.slice(); l.splice(i - 1, 0, l.splice(i, 1)[0]); await save(f.blocked, l); }),
        iconBtn('pencil', T('edit'), () => edit(r, i)), iconBtn('trash', T('del'), async () => { await save(f.blocked, f.rules.filter((x) => x !== r)); toast(T('fl_deleted')); }, true))))),
      btn(T('fl_new'), () => edit(), { icon: 'plus-lg' }), h('p', { class: 'soft small mt-3 mb-0' }, T('fl_order')))]);
    add(box, [h('p', { class: 'soft narrow' }, T('fl_note'), ' ', T('fl_subscribe'))]);
  };
  draw();
  add(el, [box]);
  if (newRule) { const r = newRule; newRule = null; setTimeout(() => edit({ ...r, folder: f.junk || r.folder }), 0); }
};

BoxTabs.history = async (el, d) => {
  const r = await get('box/history');
  if (r.days === 0) return add(el, [h('section', { class: 'panel' }, empty(T('bx_hi_off')))]);
  const q = input({ type: 'search', placeholder: T('search'), 'aria-label': T('search'), class: 'form-control grow' });
  const dir = select([['', T('all')], ['in', T('k_in')], ['out', T('k_out')]], '', { 'aria-label': T('state') });
  const list = h('section', { class: 'panel' });
  let shown = 25;
  const state = (m) => [h('span', { class: 'tag ' + (KINDS[m.state] || '') }, T('k_' + m.state)), m.state === 'spam' && h('div', { class: 'small why' }, T('bx_hi_spam')), m.state === 'aborted' && h('div', { class: 'small why' }, T('bx_hi_aborted')),
    !m.each && m.why && h('div', { class: 'soft small text-break why' }, m.why),
    (m.failed || []).map((x) => h('div', { class: 'small why' }, h('span', { class: 'tag ' + KINDS[x.state] }, T('bx_hi_fw')), ' ', x.to, ': ', T('k_' + x.state), x.why && h('div', { class: 'soft text-break' }, x.why)))];
  // One side is always this mailbox, so only the other one is shown, plus the
  // alias or disposable address if one was used.
  const mail = (m) => {
    const own = (m.out ? [m.from] : m.to).filter((x) => x && x !== d.address);
    return [h('div', { class: 'text-break' }, h('span', { class: 'soft' }, T(m.out ? 'hi_to' : 'hi_from'), ' '), m.out ? !m.each && m.to.join(', ') : m.from || T('nullsender')), m.each && rcptStates(m.each),
      own.length > 0 && h('div', { class: 'soft small text-break' }, T(m.out ? 'bx_hi_as' : 'bx_hi_at', { a: own.join(', ') }))];
  };
  const draw = () => {
    const w = q.value.trim().toLowerCase();
    const hits = r.mails.filter((m) => (!dir.value || (dir.value === 'out') === m.out) && (!w || (m.from + ' ' + m.to.join(' ')).toLowerCase().includes(w)));
    if (!hits.length) return list.replaceChildren(empty(T(r.mails.length ? 'hi_none' : 'bx_hi_none')));
    list.replaceChildren(table([[T('time'), 'text-nowrap'], [T('bx_hi_mail'), 'wide'], [T('state'), '']], hits.slice(0, shown).map((m) => [dateTime(m.t), mail(m), h('div', {}, state(m))])));
    if (hits.length > shown) list.append(h('div', { class: 'p-3 text-center border-top' }, btn(T('hi_more'), () => { shown += 75; draw(); })));
  };
  q.addEventListener('input', draw);
  dir.addEventListener('change', draw);
  draw();
  add(el, [h('p', { class: 'narrow' }, T('bx_hi_t', { n: r.days })), h('div', { class: 'filters' }, q, dir), list]);
};
