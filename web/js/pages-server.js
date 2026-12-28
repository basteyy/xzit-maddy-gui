// Pages about the server and the accounts of this interface.

// --- firewall ---
const MAIL_PORTS = [25, 465, 587, 993, 143];
Pages.firewall = async (el, reload) => {
  const d = await get('firewall');
  if (!d.installed) { add(el, [pagehead(T('nav_firewall')), note('warn-note', T('fw_missing'))]); return; }
  const inRule = (r, p) => r.port && r.port.split(',').some((x) => { const [a, b] = x.split(':').map(Number); return a <= p && p <= (b || a); });
  const openFor = (p) => { const l = d.rules.filter((r) => ['allow', 'limit'].includes(r.action) && !r.other && r.proto !== 'udp' && inRule(r, p)); return l.some((r) => !r.from) ? 'open' : l.length ? 'partly' : ''; };
  const post1 = async (op, body, msg) => { await post('firewall/' + op, body); if (msg) toast(T(msg)); reload(); };
  const addRule = () => {
    const action = select(['allow', 'deny', 'reject', 'limit'].map((a) => [a, T('fw_' + a)]), 'allow');
    const port = input({ autofocus: true, inputmode: 'numeric' });
    const proto = select([['tcp', 'TCP'], ['udp', 'UDP'], ['', T('fw_both')]], 'tcp');
    const from = input({ spellcheck: 'false' }), comment = input({ maxlength: 60 });
    dialog({ title: T('fw_add'), label: T('fw_add'), body: [h('div', { class: 'row' }, h('div', { class: 'col-sm-4' }, field(T('fw_action'), action)), h('div', { class: 'col-sm-4' }, field(T('fw_port'), port, T('fw_port_h'))), h('div', { class: 'col-sm-4' }, field(T('fw_proto'), proto))),
      field(T('fw_from') + ' (' + T('optional') + ')', from, T('fw_from_h')), field(T('fw_comment') + ' (' + T('optional') + ')', comment)],
      submit: () => post1('add', { action: action.value, port: port.value.trim(), proto: proto.value, from: from.value.trim(), comment: comment.value.trim() }, 'fw_added') });
  };
  add(el, [pagehead(T('nav_firewall'), btn(T('fw_add'), addRule, { icon: 'plus-lg' }), d.active
    ? btn(T('fw_disable'), () => ask(T('fw_off_q'), T('fw_off_t'), T('fw_disable'), () => post1('disable', {})), {})
    : btn(T('fw_enable'), () => post1('enable', {}), { cls: 'btn-primary' })),
    note(d.active ? '' : 'warn-note', h('strong', {}, T(d.active ? 'fw_on' : 'fw_off')), d.active ? h('div', {}, T('fw_policy', { i: T('fw_' + d.incoming), o: T('fw_' + d.outgoing) })) : h('div', {}, T('fw_safe', { s: d.ssh_ports.join(', '), g: d.gui_port }))),
    h('h2', {}, T('fw_mail')), h('p', { class: 'soft' }, T('fw_mail_t')),
    h('section', { class: 'panel' }, table([[T('se_port'), ''], ['', 'wide'], [T('state'), ''], ['', 'acts']], MAIL_PORTS.map((p) => {
      const s = openFor(p);
      return [h('strong', {}, p), T('fw_p' + p), h('span', { class: 'tag ' + (s === 'open' ? 'good' : 'warn') }, T(s === 'open' ? 'fw_open' : s ? 'fw_partly' : 'fw_closed')), s ? '' : btn(T('fw_open_do'), () => post1('add', { action: 'allow', port: String(p), proto: 'tcp', comment: 'maddy' }, 'fw_added'))];
    }))),
    h('h2', {}, T('fw_rules')),
    h('section', { class: 'panel' }, !d.rules.length ? empty(T('fw_none')) : table([[T('fw_action'), ''], [T('fw_port'), ''], [T('fw_from'), ''], [T('fw_comment'), ''], ['', 'acts']], d.rules.map((r) => [
      h('span', { class: 'tag ' + (['allow', 'limit'].includes(r.action) ? 'good' : 'bad') }, T('fw_' + r.action)), h('strong', {}, r.app || (r.port ? r.port + (r.proto ? '/' + r.proto : '') : T('all'))), [r.from || T('fw_any'), r.other && h('div', { class: 'soft small' }, r.other)], r.comment || '',
      r.protect ? h('span', { class: 'soft', title: T('fw_guard_' + r.protect) }, icon('lock'), h('span', { class: 'visually-hidden' }, T('fw_guard_' + r.protect))) : iconBtn('trash', T('del'), () => ask(T('fw_del_q'), r.raw.replace(/^ufw /, ''), T('del'), () => post1('delete', { raw: r.raw }, 'fw_deleted')), true)])))]);
};

// --- backups ---
Pages.backups = async (el, reload) => {
  const d = await get('backups');
  const watch = (kind) => {
    const t = setInterval(async () => {
      try {
        const x = await get('backups', { background: true });
        if (x.job) return;
        clearInterval(t);
        if (x.job_error) toast(T('ba_failed', { e: x.job_error }), true); else toast(T(kind === 'restore' ? 'ba_restored' : 'ba_done'));
        reload();
      } catch { /* the service may restart during a restore */ }
    }, 1500);
    App.cleanup.push(() => clearInterval(t));
  };
  const create = () => {
    const mail = check(T('ba_mail'), true, T('ba_mail_h'));
    dialog({ title: T('ba_new'), label: T('ba_new'), body: [mail, h('p', { class: 'soft mb-0' }, T('ba_secret'))], submit: async () => { await post('backups', { with_mail: mail.input.checked }); reload(); } });
  };
  const restore = (b) => {
    const gui = check(T('ba_restore_gui'), false), pw = password({ autocomplete: 'current-password' });
    dialog({ title: T('ba_restore_q'), danger: true, label: T('ba_restore'), body: [h('p', {}, h('strong', {}, dateTime(b.created))), h('p', {}, T('ba_restore_t')), b.with_mail && note('warn-note', T('ba_restore_mail')), gui, field(T('cur_password'), pw)],
      submit: async () => { await post('backups/restore', { name: b.name, gui: gui.input.checked, password: pw.input.value }); reload(); } });
  };
  const file = h('input', { type: 'file', accept: '.gz', hidden: true });
  const up = btn(T('ba_upload'), () => file.click(), { icon: 'upload' });
  file.addEventListener('change', () => { const f = file.files[0]; file.value = ''; if (f) during(up, async () => { await api('PUT', 'backups', f, { raw: true }); toast(T('ba_uploaded')); reload(); }); });
  const auto = select([['off', T('ba_plan_off')], ['daily', T('ba_plan_daily')], ['weekly', T('ba_plan_weekly')]], d.auto);
  const keep = input({ type: 'number', min: 1, max: 365, value: d.keep });
  const mail = check(T('ba_mail'), d.mail);
  const plan = h('form', { class: 'panel panel-pad' }, h('h2', {}, T('ba_plan')), h('div', { class: 'row' }, h('div', { class: 'col-sm-6 col-lg-4' }, field(T('ba_plan'), auto)), h('div', { class: 'col-sm-6 col-lg-3' }, field(T('ba_keep'), unit(keep, T('ba_keep_n'))))), mail, h('button', { class: 'btn btn-primary' }, T('save')));
  plan.addEventListener('submit', (ev) => { ev.preventDefault(); during(plan.querySelector('button'), async () => { await post('settings', { backup_auto: auto.value, backup_keep: +keep.value, backup_mail: mail.input.checked }); toast(T('saved')); }); });
  if (d.job) watch(d.job);
  add(el, [pagehead(T('nav_backups'), file, up, btn(T('ba_new'), create, { cls: 'btn-primary', icon: 'plus-lg', disabled: !d.supported || !!d.job })),
    !d.supported && note('warn-note', T('ba_unsupported')), d.job && note('', h('span', { class: 'spinner-border spinner-border-sm me-2', 'aria-hidden': 'true' }), T(d.job === 'restore' ? 'ba_restoring' : 'ba_running')),
    h('section', { class: 'panel' }, !d.backups.length ? empty(T('ba_none')) : table([[T('created'), ''], [T('contents'), ''], [T('qu_size'), 'num'], ['', 'acts']], d.backups.map((b) => [
      h('strong', {}, dateTime(b.created)), [h('span', { class: 'tag' }, T(b.with_mail ? 'ba_kind_mail' : 'ba_kind_conf')), ' ', b.auto && h('span', { class: 'tag' }, T('ba_auto'))], bytes(b.size),
      [h('a', { class: 'btn btn-icon', href: '/api/backups/' + b.name, download: b.name, title: b.name, 'aria-label': 'Download ' + b.name }, icon('download')), iconBtn('arrow-counterclockwise', T('ba_restore'), () => restore(b)),
        iconBtn('trash', T('del'), () => ask(T('ba_del_q'), b.name, T('del'), async () => { await post('backups/delete', { id: b.name }); reload(); }), true)]]))),
    h('p', { class: 'soft' }, T('ba_secret'), ' ', T('ba_free', { s: bytes(d.free) })), plan]);
};

// --- administrators ---
Pages.admins = async (el, reload) => {
  const [{ admins }, { entries }] = await Promise.all([get('admins'), get('audit')]);
  const roles = [['admin', T('role_admin')], ['superadmin', T('role_superadmin')]];
  const create = () => {
    const name = input({ autofocus: true, autocapitalize: 'none', spellcheck: 'false' }), email = input({ type: 'email' }), role = select(roles, 'admin');
    const pw = password({}, true), must = check(T('ad_must'), true);
    dialog({ title: T('ad_new'), label: T('ad_new'), body: [field(T('login_name'), name), field(T('ad_email') + ' (' + T('optional') + ')', email), field(T('ad_role'), role, T('ad_role_h')), field(T('password'), pw, T('ad_pw_hint')), must],
      submit: async () => { await post('admins', { name: name.value, email: email.value, role: role.value, password: pw.input.value, must_change: must.input.checked }); toast(T('ad_created', { n: name.value })); reload(); } });
  };
  const edit = (a) => {
    const own = a.id === App.me.id;
    const name = input({ value: a.name, autocapitalize: 'none', spellcheck: 'false' }), email = input({ type: 'email', value: a.email }), role = select(roles, a.role, { disabled: own });
    const pw = password({}, true), off = check(T('ad_disabled'), a.disabled), reset = check(T('ad_reset2'), false);
    dialog({ title: T('ad_edit', { n: a.name }), body: [field(T('login_name'), name), field(T('ad_email'), email), field(T('ad_role'), role, T('ad_role_h')), !own && [field(T('ad_newpw'), pw, T('ad_newpw_h')), (a.totp || a.email_code) && reset, off]],
      submit: async () => { await post('admins/update', { id: a.id, name: name.value, email: email.value, role: role.value, password: pw.input.value, disabled: off.input.checked, reset_2fa: reset.input.checked }); toast(T('ad_saved', { n: name.value })); if (own) App.me = await get('me'); reload(); } });
  };
  const two = (a) => [a.totp && T('ad_app'), a.email_code && T('ad_mail')].filter(Boolean).join(', ') || h('span', { class: 'soft' }, T('ad_none'));
  add(el, [pagehead(T('nav_admins'), btn(T('ad_new'), create, { cls: 'btn-primary', icon: 'plus-lg' })),
    h('section', { class: 'panel' }, table([[T('login_name'), ''], [T('ad_role'), ''], [T('ad_2fa'), ''], [T('ad_last'), ''], ['', 'acts']], admins.map((a) => [
      [h('strong', {}, a.name), a.id === App.me.id && ' (' + T('ad_you') + ')', ' ', a.disabled && h('span', { class: 'tag bad' }, T('ad_locked')), a.must_change && h('span', { class: 'tag warn' }, T('ad_pwdue')), h('div', { class: 'soft small' }, a.email)], T('role_' + a.role), two(a),
      [dateTime(a.last_login), a.last_ip && h('div', { class: 'soft small' }, a.last_ip)],
      [iconBtn('pencil', T('edit'), () => edit(a)), a.id !== App.me.id && iconBtn('trash', T('del'), () => ask(T('ad_del_q', { n: a.name }), T('ad_del_t'), T('del'), async () => { await post('admins/delete', { id: a.id }); toast(T('ad_deleted', { n: a.name })); reload(); }), true)]]))),
    h('h2', {}, T('ad_audit')), h('section', { class: 'panel' }, !entries.length ? empty('–') : table([[T('time'), 'text-nowrap'], [T('ad_who'), ''], [T('ad_what'), ''], [T('ad_target'), ''], ['IP', '']],
      entries.map((e) => [dateTime(e.t), e.admin, h('span', { class: 'mono' }, e.action), h('span', { class: 'text-break' }, e.target === '*' ? T('st_all') : e.target || ''), e.ip])))]);
};

// --- settings ---
const splitList = (s) => s.split(/[\s,;]+/).filter(Boolean);
Pages.settings = async (el, reload, sub) => {
  const tabs = [['access', 'se_access'], ['codes', 'se_codes'], ['server', 'se_server'], ['look', 'se_look']];
  const cur = tabs.some(([k]) => k === sub) ? sub : 'access';
  const d = await get('settings');
  const c = d.config;
  const box = h('div', { class: 'narrow' });
  add(el, [pagehead(T('nav_settings')), h('ul', { class: 'nav nav-underline settings-nav' }, tabs.map(([k, t]) => h('li', { class: 'nav-item' }, h('a', { class: 'nav-link' + (k === cur ? ' active' : ''), href: '#/settings/' + k, 'aria-current': k === cur ? 'page' : undefined }, T(t))))), box]);
  const form = (submit, ...kids) => {
    const b = h('button', { class: 'btn btn-primary' }, T('save'));
    const f = h('form', { class: 'panel panel-pad' }, kids, b);
    f.addEventListener('submit', (ev) => { ev.preventDefault(); during(b, submit); });
    return f;
  };
  const save = async (x) => { const r = await post('settings', x); toast(T('saved')); return r; };

  if (cur === 'access') {
    const listen = input({ value: c.listen, spellcheck: 'false' }), port = input({ type: 'number', min: 1, max: 65535, value: c.port });
    const tls = select(['auto', 'selfsigned', 'files', 'off'].map((k) => [k, T('se_tls_' + k)]), c.tls);
    const cert = input({ value: c.cert_file, placeholder: '/etc/ssl/gui.crt' }), key = input({ value: c.key_file, placeholder: '/etc/ssl/gui.key' });
    const files = h('div', {}, field(T('se_cert'), cert), field(T('se_key'), key)), warn = note('warn-note', T('se_tls_warn'));
    const upd = () => { files.hidden = tls.value !== 'files'; warn.hidden = tls.value !== 'off'; };
    tls.addEventListener('change', upd);
    upd();
    const proxies = input({ value: c.trusted_proxies.join(', ') });
    const idle = input({ type: 'number', min: 5, max: 1440, value: c.idle_minutes }), max = input({ type: 'number', min: 1, max: 168, value: c.max_hours }), req = check(T('se_req'), c.require_2fa), boxes = check(T('se_boxlogin'), c.mailbox_login, T('se_boxlogin_h')), foreign = check(T('se_foreign'), c.forward_external, T('se_foreign_h'));
    add(box, [form(async () => {
      const r = await save({ listen: listen.value.trim(), port: +port.value, tls: tls.value, cert_file: cert.value.trim(), key_file: key.value.trim(), trusted_proxies: splitList(proxies.value), idle_minutes: +idle.value, max_hours: +max.value, require_2fa: req.input.checked, mailbox_login: boxes.input.checked, forward_external: foreign.input.checked });
      if (!r.restart) return;
      const url = (tls.value === 'off' ? 'http' : 'https') + '://' + location.hostname + ':' + port.value + '/';
      dialog({ title: T('se_restart_q'), body: h('p', { class: 'mb-0' }, T('se_restart_t', { u: url })), label: T('se_restart'), cancel: T('se_later'), submit: async () => { await post('settings/restart'); toast(T('se_restarting', { u: url })); setTimeout(() => { location.href = url; }, 4000); } });
    }, h('div', { class: 'row' }, h('div', { class: 'col-sm-8' }, field(T('se_listen'), listen, T('se_listen_h'))), h('div', { class: 'col-sm-4' }, field(T('se_port'), port))),
    field(T('se_tls'), tls, d.cert_kind && c.tls !== 'off' ? T('se_cert_kind', { k: T('ck_' + d.cert_kind) }) : ''), files, warn, field(T('se_proxies'), proxies, T('comma_hint')),
    h('div', { class: 'row' }, h('div', { class: 'col-sm-6' }, field(T('se_idle'), unit(idle, T('se_minutes')))), h('div', { class: 'col-sm-6' }, field(T('se_max'), unit(max, T('se_hours'))))), req, boxes, foreign)]);
  }

  if (cur === 'codes') {
    const m = c.smtp;
    const host = input({ value: m.host, spellcheck: 'false' }), port = input({ type: 'number', value: m.port || 587 }), sec = select([['starttls', 'STARTTLS'], ['tls', 'SSL/TLS'], ['none', T('se_sec_none')]], m.security);
    const user = input({ value: m.username, autocomplete: 'off' }), pw = password(), from = input({ type: 'email', value: m.from });
    const to = input({ type: 'email', value: App.me.email });
    add(box, [h('p', {}, T('se_codes_t')), panel(h('h2', {}, T('se_smtp_auto')), h('p', {}, T('se_smtp_auto_t')), btn(T('se_smtp_auto'), async () => { const r = await post('settings/smtp-auto'); toast(T('se_smtp_auto_done', { a: r.address })); App.me = await get('me'); reload(); })),
      form(async () => { await save({ smtp: { host: host.value, port: +port.value, security: sec.value, username: user.value.trim(), password: pw.input.value, from: from.value.trim() } }); App.me = await get('me'); reload(); },
        h('div', { class: 'row' }, h('div', { class: 'col-sm-6' }, field(T('se_host'), host)), h('div', { class: 'col-sm-3' }, field(T('se_port'), port)), h('div', { class: 'col-sm-3' }, field(T('se_sec'), sec))),
        field(T('se_user'), user), field(T('password'), pw, d.smtp_has_password ? T('se_pw_keep') : ''), field(T('se_from'), from)),
      m.host && panel(h('h2', {}, T('se_test')), field(T('address'), h('div', { class: 'input-group' }, to, btn(T('se_test'), async () => { await post('settings/smtp-test', { to: to.value }); toast(T('se_test_done', { a: to.value })); }, { icon: 'envelope' }))))]);
  }

  if (cur === 'server') {
    const i = await get('integration').catch((e) => { box.append(note('bad-note', errText(e))); return null; });
    const ips = input({ value: c.public_ips.join(', ') }), res = input({ value: c.resolvers.join(', ') }), hist = input({ type: 'number', min: 0, max: 3650, value: c.history_days });
    // The blocks to insert by hand, by missing part.
    const parts = { rules: ['tables', 'recv', 'send', 'forward', 'aliases'], apps: ['app', 'app_use'], filters: ['filter'], senders: ['senders', 'sender_use'] };
    const lacks = i ? i.missing : [], some = lacks.length && !lacks.includes('rules'), list = lacks.map((k) => T('se_part_' + k)).join(', ');
    add(box, [i && panel(h('h2', {}, T('se_int')), !lacks.length ? h('p', { class: 'mb-0 good' }, icon('check-circle-fill'), ' ', T('se_int_done')) : i.possible
      ? [h('p', {}, T(some ? 'se_int_some' : 'se_int_t', { l: list })), h('details', { class: 'mb-3' }, h('summary', {}, T('se_diff')), h('pre', { class: 'diff mt-2' }, i.diff)), btn(T('se_int_do'), async () => { await post('integration'); toast(T('se_int_ok')); reload(); }, { cls: 'btn-primary' })]
      : [h('p', {}, T(some ? 'se_int_someno' : 'se_int_no', { l: list })), lacks.flatMap((k) => parts[k]).map((k) => h('div', { class: 'mb-3' }, h('div', { class: 'd-flex align-items-center' }, h('strong', { class: 'me-auto' }, T('sn_' + k)), copyBtn(i.snippets[k])), h('pre', { class: 'diff' }, i.snippets[k])))]),
      form(() => save({ public_ips: splitList(ips.value), resolvers: splitList(res.value), history_days: +hist.value }), field(T('se_ips'), ips, T('se_ips_h')), field(T('se_res'), res, T('comma_hint')), field(T('se_hist'), unit(hist, T('se_days')), T('se_hist_h')))]);
  }

  if (cur === 'look') {
    const { css } = await get('settings/css');
    const min = check(T('se_min'), c.minified, T('se_min_h'));
    min.input.addEventListener('change', () => { min.input.disabled = true; save({ minified: min.input.checked }).then(() => toast(T('se_reload')), (e) => { min.input.checked = !min.input.checked; fail(e); }).finally(() => { min.input.disabled = false; }); });
    const area = h('textarea', { class: 'form-control mono', rows: 10, spellcheck: 'false', placeholder: ':root { --x-key: #7a1f5c; }' });
    area.value = css;
    add(box, [panel(min, d.stale && note('warn-note', T('se_stale')), d.built && [table([[T('se_file'), ''], [T('se_src'), 'num'], [T('se_mini'), 'num'], [T('se_gz'), 'num']], Object.entries(d.build.files).map(([n, f]) => [h('span', { class: 'mono' }, n), bytes(f.source), bytes(f.min), bytes(f.gzip)])), h('p', { class: 'soft mt-2' }, T('se_when', { t: dateTime(d.build.built) }))],
      btn(T('se_build'), async () => { await post('settings/minify'); toast(T('se_built')); reload(); }, { icon: 'file-earmark-code' })),
      form(async () => { await post('settings/css', { css: area.value }); toast(T('saved') + '. ' + T('se_reload')); }, field(T('se_css'), area, T('se_css_h')))]);
  }
};

// --- own account ---
function showCodes(codes, then) {
  const text = codes.join('\n');
  dialog({ title: T('pr_codes'), body: [h('p', {}, T('pr_codes_t')), h('ul', { class: 'codes' }, codes.map((c) => h('li', {}, c))), btn(T('copy'), () => copy(text), { icon: 'clipboard' }), ' ',
    h('a', { class: 'btn btn-plain', download: 'maddy-xzitgui-recovery.txt', href: 'data:text/plain;charset=utf-8,' + encodeURIComponent(text + '\n') }, icon('download'), ' ', T('save'))], submit: () => {}, label: T('pr_codes_ok'), cancel: null, onclose: then });
}

// The parts of an account that administrators and mailboxes share.
const withPassword = (title, f, extra) => { const pw = password({ autocomplete: 'current-password', autofocus: true }); dialog({ title, label: T('pr_next'), body: [extra, field(T('cur_password'), pw)], submit: () => f(pw.input.value) }); };
const codeField = () => input({ class: 'form-control code-input', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, autofocus: true });
// setupTOTP connects an authenticator app. path is the group of routes.
const setupTOTP = (path, done) => withPassword(T('pr_totp'), async (pw) => {
  const s = await post(path + 'start', { password: pw });
  const code = codeField();
  const qr = h('div', { class: 'qr mb-3' });
  qr.append(new DOMParser().parseFromString(s.svg, 'image/svg+xml').documentElement);
  dialog({ title: T('pr_totp'), label: T('pr_activate'), body: [h('p', {}, T('pr_scan')), qr, h('details', { class: 'mb-3' }, h('summary', {}, T('pr_secret')), h('div', { class: 'd-flex align-items-center' }, h('span', { class: 'mono' }, s.secret.replace(/(.{4})/g, '$1 ').trim()), copyBtn(s.secret))), field(T('pr_code'), code)],
    submit: async () => { const r = await post(path + 'confirm', { code: code.value }); toast(T('pr_2fa_on')); done(r); } });
});
const factor = (ic, title, text, on, setup, disable, opt = {}) => h('div', { class: 'd-flex flex-wrap gap-3 align-items-center py-3 border-top' }, icon(ic), h('div', { class: 'flex-fill w-50' }, h('strong', {}, title), ' ', on && h('span', { class: 'tag good' }, T('pr_active')), h('div', { class: 'soft' }, opt.blocked || text)),
  on ? btn(T('pr_disable'), disable) : btn(T('pr_setup'), setup, { disabled: !!opt.blocked, cls: opt.due ? 'btn-primary' : 'btn-plain' }));
const recoveryRow = (n, renew) => h('div', { class: 'd-flex flex-wrap gap-3 align-items-center pt-3 border-top' }, icon('key'), h('div', { class: 'flex-fill w-50' }, h('strong', {}, T('pr_codes')), h('div', { class: n < 3 ? 'bad' : 'soft' }, T('pr_codes_left', { n }))), btn(T('pr_codes_new'), () => withPassword(T('pr_codes_new'), renew)));
const sessionTable = (sessions, current, reload) => {
  const end = (key) => async () => { await post('me/sessions/drop', { key }); toast(T('pr_ended')); reload(); };
  return [h('section', { class: 'panel' }, table([[T('time'), ''], ['IP', ''], ['', 'acts']], sessions.map((s) => [[dateTime(s.seen), h('div', { class: 'soft small text-break' }, s.agent)], s.ip, s.key === current ? h('span', { class: 'tag' }, T('pr_this')) : btn(T('pr_end'), end(s.key))]))),
    sessions.length > 2 && h('p', {}, btn(T('pr_end_all'), end('')))];
};

Pages.profile = async (el, reload) => {
  const me = App.me = await get('me');
  const { sessions, current } = await get('me/sessions');
  const finish = (r) => { App.me = r.me || r; const go = () => { if (!App.me.must) start(); else reload(); }; if (r.codes) showCodes(r.codes, go); else go(); };

  const cur = password({ autocomplete: 'current-password' }), neu = password({}, true), rep = password();
  const pwBtn = h('button', { class: 'btn btn-primary' }, T('pr_password'));
  const pwForm = h('form', { class: 'panel panel-pad' }, h('h2', {}, T('pr_password')), h('input', { type: 'text', autocomplete: 'username', value: me.name, hidden: true }), field(T('cur_password'), cur), field(T('pr_new'), neu, T('ad_pw_hint')), field(T('pr_repeat'), rep), pwBtn);
  pwForm.addEventListener('submit', (ev) => { ev.preventDefault(); during(pwBtn, async () => {
    if (neu.input.value !== rep.input.value) { toast(T('pr_mismatch'), true); return; }
    const r = await post('me/password', { current: cur.input.value, new: neu.input.value });
    toast(T('pr_pw_done'));
    finish(r);
  }); });

  const mail = () => {
    const to = input({ type: 'email', value: me.email });
    withPassword(T('pr_mail'), async (pw) => {
      await post('me/email/start', { password: pw, email: to.value });
      const code = codeField();
      dialog({ title: T('pr_mail'), label: T('pr_activate'), body: [h('p', {}, T('code_sent')), field(T('pr_code'), code)], submit: async () => { const r = await post('me/email/confirm', { code: code.value }); toast(T('pr_2fa_on')); finish(r); } });
    }, field(T('pr_mail_to'), to, T('pr_mail_to_h')));
  };
  const off = (m, t) => () => withPassword(t, async (pw) => { const r = await post('me/2fa/off', { password: pw, method: m }); toast(T('pr_2fa_off')); finish(r); });
  const lang = select([['de', LANG_NAMES.de], ['en', LANG_NAMES.en]], LANG), theme = select([['', T('theme_auto')], ['light', T('theme_light')], ['dark', T('theme_dark')]], stored('mxg-theme'));
  lang.addEventListener('change', () => setLang(lang.value));
  theme.addEventListener('change', () => setTheme(theme.value));

  const two = h('section', { class: 'panel panel-pad' }, h('h2', {}, T('pr_2fa')), h('p', { class: 'soft' }, T('pr_2fa_t')),
    factor('phone', T('pr_totp'), T('pr_totp_t'), me.totp, () => setupTOTP('me/totp/', finish), off('totp', T('pr_totp')), { due: me.must === '2fa' }), factor('envelope', T('pr_mail'), T('pr_mail_t'), me.email_code, mail, off('email', T('pr_mail')), { due: me.must === '2fa', blocked: !me.email_code && !me.mail_ready ? T('pr_mail_nr') : '' }),
    (me.totp || me.email_code) && recoveryRow(me.recovery, async (pw) => finish(await post('me/recovery', { password: pw }))));

  add(el, [pagehead(T('nav_profile')), h('div', { class: 'narrow' }, me.must && note('warn-note', T('must_' + me.must)),
    me.must === 'password' ? pwForm : me.must === '2fa' ? two : [two, pwForm, panel(h('h2', {}, T('pr_look')), h('div', { class: 'row' }, h('div', { class: 'col-sm-6' }, field(T('language'), lang)), h('div', { class: 'col-sm-6' }, field(T('theme'), theme)))),
      h('h2', {}, T('pr_sessions')), sessionTable(sessions, current, reload)])]);
};
