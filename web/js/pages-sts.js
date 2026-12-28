// MTA-STS: edit the policy of a domain, publish it, check the DNS records.
const STS_MODE = { testing: 'warn', enforce: 'good', none: '' };
const STS_AGES = [86400, 604800, 2592000, 15552000, 31557600];
const stsDays = (n) => (n % 86400 ? T('sts_sec', { n: num(n) }) : n === 86400 ? T('sts_day') : T('sts_days', { n: num(n / 86400) }));
const stsText = (p) => ['version: STSv1', 'mode: ' + p.mode, ...p.mx.map((m) => 'mx: ' + m), 'max_age: ' + p.age, ''].join('\n');
// stsRead takes from a file what the fields can show. The server checks it.
function stsRead(text) {
  const p = { mode: '', mx: [], age: '' };
  for (const l of text.split('\n')) {
    const [, k, v] = l.match(/^\s*([a-z_]+)\s*:\s*(.*?)\s*$/) || [];
    if (k === 'mode') p.mode = v; else if (k === 'mx') p.mx.push(v); else if (k === 'max_age') p.age = v;
  }
  return p;
}

Pages.sts = async (el, reload, name) => {
  const d = await get('mta-sts');
  const x = d.domains.find((v) => v.name === name);
  if (x) return stsDomain(el, reload, d, x);
  const cert = (v) => (!v.policy ? '' : d.proxy ? T('sts_byproxy') : v.until ? T('dn_until', { d: day(v.until.slice(0, 10), { dateStyle: 'medium' }) }) : h('span', { class: 'tag ' + (v.problem === 'sts_c_busy' ? '' : 'warn') }, T(v.problem === 'sts_c_busy' ? 'sts_soon' : 'sts_nocert')));
  add(el, [pagehead(T('nav_sts')), h('p', {}, T('sts_what')), stsServer(d, reload, false),
    h('section', { class: 'panel' }, table([[T('do_name'), ''], [T('sts_mode'), ''], [T('sts_cert'), ''], ['', 'acts']],
      d.domains.map((v) => [h('strong', { class: 'text-break' }, v.name), h('span', { class: 'tag ' + (v.policy ? STS_MODE[v.policy.mode] : '') }, T(v.policy ? 'sts_m_' + v.policy.mode : 'sts_off')), cert(v),
        h('a', { class: 'btn btn-plain', href: '#/sts/' + v.name }, T(v.policy ? 'edit' : 'sts_set'))]))), stsWho(d, reload)]);
};

// stsServer lists what is in the way on the server itself.
function stsServer(d, reload) {
  const used = d.domains.some((v) => v.policy), ask1 = !d.agreed && !d.proxy;
  if (!used) return null;
  const agree = async () => { await post('settings', { acme_agreed: true }); toast(T('sts_agreed')); reload(); };
  return [d.error && !d.proxy && note('bad-note', T(d.error)),
    ask1 && note('warn-note', T('sts_agree'), ' ', h('a', { href: 'https://letsencrypt.org/repository/', target: '_blank', rel: 'noopener' }, T('sts_terms')), h('div', {}, isSuper() ? btn(T('sts_agree_do'), agree, { cls: 'btn-primary' }) : T('sts_super'))),
    !d.port_open && note('warn-note', T('sts_ufw'), h('div', {}, isSuper() ? btn(T('sts_ufw_do'), async () => { await post('firewall/add', { action: 'allow', port: '443', proto: 'tcp', from: '', comment: 'MTA-STS' }); toast(T('fw_added')); reload(); }) : T('sts_super')))];
}

// stsWho chooses who answers on port 443.
function stsWho(d, reload) {
  const by = select([['', T('sts_by_self')], ['proxy', T('sts_by_proxy')]], d.proxy ? 'proxy' : '', { disabled: !isSuper() });
  by.addEventListener('change', () => { by.disabled = true; post('settings', { sts_proxy: by.value === 'proxy' }).then(() => { toast(T('saved')); return reload(); }).catch((e) => { fail(e); reload(); }); });
  const one = (d.domains.find((v) => v.policy) || d.domains[0] || { name: 'example.org' }).name, host = 'mta-sts.' + one, path = '/.well-known/mta-sts.txt', tls = d.backend.startsWith('https');
  const code = (t, v) => h('div', { class: 'mb-3' }, h('div', { class: 'd-flex align-items-center' }, h('strong', { class: 'me-auto' }, t), copyBtn(v)), h('pre', { class: 'diff mb-0' }, v));
  return panel(h('h2', {}, T('sts_by')), h('div', { class: 'narrow' }, field(T('sts_by_l'), by, T(d.proxy ? 'sts_by_proxy_h' : 'sts_by_self_h'))), d.proxy && [
    code('nginx', `server {\n    listen 443 ssl;\n    listen [::]:443 ssl;\n    server_name ${host};\n\n    ssl_certificate     /etc/letsencrypt/live/${host}/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/${host}/privkey.pem;\n\n    location = ${path} {\n        proxy_pass ${d.backend};\n        proxy_set_header Host $host;\n    }\n}\n`),
    code('Caddy', `${host} {\n    reverse_proxy ${path} ${d.backend} {\n        header_up Host {host}\n${tls ? '        transport http {\n            tls_insecure_skip_verify\n        }\n' : ''}    }\n}\n`)]);
}

async function stsDomain(el, reload, d, x) {
  const file = idn(h('textarea', { class: 'form-control mono', rows: 9, spellcheck: 'false', autocapitalize: 'none' }));
  file.value = x.text;
  const mode = select(['testing', 'enforce', 'none'].map((k) => [k, T('sts_o_' + k)]), 'testing');
  const mx = idn(h('textarea', { class: 'form-control mono', rows: 3, spellcheck: 'false', autocapitalize: 'none' })), age = select([], '');
  const why = h('div', { class: 'form-text mb-3' });
  // Fields and file show the same thing, whichever one is edited.
  const toFields = () => {
    const p = stsRead(file.value), n = +p.age;
    mode.value = p.mode;
    mx.value = p.mx.join('\n');
    age.replaceChildren(...(STS_AGES.includes(n) || !(n > 0) ? STS_AGES : [n, ...STS_AGES]).map((v) => h('option', { value: String(v) }, stsDays(v))));
    age.value = String(n || '');
    why.textContent = p.mode && TEXTS['sts_h_' + p.mode] ? T('sts_h_' + p.mode) : '';
  };
  const toFile = () => { file.value = stsText({ mode: mode.value, mx: mx.value.split(/[\s,]+/).filter(Boolean), age: age.value }); why.textContent = T('sts_h_' + mode.value); };
  file.addEventListener('input', toFields);
  [mode, age].forEach((f) => f.addEventListener('change', toFile));
  mx.addEventListener('input', toFile);
  toFields();

  const done = (r) => { toast(T(!r.changed ? 'sts_same' : x.policy ? 'sts_saved' : 'sts_first')); return reload(); };
  const save = async () => {
    const q = { domain: x.name, text: file.value }, r = await post('mta-sts', q);
    if (r.saved) return done(r);
    ask(T('sts_force_q'), T('sts_force_t'), T('sts_force'), async () => done(await post('mta-sts', { ...q, force: true })), h('ul', { class: 'mt-3 mb-0' }, r.problems.map((p) => h('li', {}, T(p.error, { d: p.detail || '' })))));
  };
  const p = x.policy, ok = h('button', { class: 'btn btn-primary' }, T(p ? 'save' : 'sts_publish'));
  const form = h('form', { class: 'panel panel-pad' }, h('div', { class: 'row' },
    h('div', { class: 'col-lg-6' }, field(T('sts_mode'), mode), why, field(T('sts_mx'), mx, T('sts_mx_h')), field(T('sts_age'), age, T('sts_age_h'))),
    h('div', { class: 'col-lg-6' }, field('mta-sts.txt', file, T('sts_file_h')))), ok);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); during(ok, save); });

  const drop = p && btn(T('sts_drop'), () => ask(T('sts_drop_q', { d: x.name }), T(p.mode === 'enforce' ? 'sts_drop_enforce' : 'sts_drop_t', { n: stsDays(p.max_age), d: x.name }), T('sts_drop'), async () => { await post('mta-sts/delete', { domain: x.name }); toast(T('sts_dropped')); reload(); }), { icon: 'trash' });
  const steps = h('section', { class: 'panel', 'aria-live': 'polite' }, h('div', { class: 'panel-pad soft' }, T('dn_running')));
  const old = x.until && new Date(x.until) < new Date();
  const certRow = () => dnsRow({ id: 'stscert', type: T('sts_cert'), name: 'mta-sts.' + x.name, state: old ? 'fail' : x.until ? 'ok' : x.problem === 'sts_c_busy' ? 'info' : 'warn', code: old ? 'cert_expired' : x.until ? 'ok' : x.problem, found: x.until ? [T('dn_until', { d: day(x.until.slice(0, 10), { dateStyle: 'medium' }) })] : [] }, false,
    x.problem && x.until && h('div', { class: 'warn' }, T('dns_' + x.problem)), x.detail && h('div', { class: 'soft small text-break' }, x.detail),
    (x.problem === 'sts_c_dns' || x.problem === 'sts_c_acme') && h('div', { class: 'mt-2' }, btn(T('retry'), async () => { await post('mta-sts/cert', { domain: x.name }); toast(T('sts_trying')); again(5000); }, { icon: 'arrow-clockwise' })));
  const again = (ms) => { const t = setTimeout(reload, ms); App.cleanup.push(() => clearTimeout(t)); };
  const look = async () => {
    steps.classList.add('busy');
    try {
      const { items } = await get('mta-sts/check?domain=' + encodeURIComponent(x.name));
      steps.replaceChildren(dnsRow(items[0], true), ...(d.proxy ? [] : [certRow()]), dnsRow(items[1]), dnsRow(items[2], true), dnsRow(items[3], true));
      if (x.problem === 'sts_c_dns' && items[0].state !== 'fail') again(5000);
    } catch (e) { steps.replaceChildren(h('div', { class: 'panel-pad' }, errText(e))); } finally { steps.classList.remove('busy'); }
  };
  add(el, [h('a', { class: 'd-inline-block mb-2', href: '#/sts' }, T('sts_back')), pagehead('MTA-STS ' + x.name, drop), stsServer(d, reload), !p && h('p', {}, T('sts_start')), form,
    p && [h('div', { class: 'd-flex flex-wrap align-items-center gap-2 mb-2' }, h('h2', { class: 'm-0 me-auto' }, T('sts_steps')), btn(T('dn_run'), reload, { icon: 'patch-check' })), h('p', {}, T('sts_steps_t')), steps, h('p', { class: 'soft' }, T('sts_id', { t: dateTime(p.changed) }))]]);
  if (p) look();
  if (p && x.problem === 'sts_c_busy') again(10000);
}
