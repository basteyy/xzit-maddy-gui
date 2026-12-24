// Column chart for one or two series with tooltip, keyboard access and table.
function columnChart(points, series) {
  // points: [{label, long, values: […]}], series: [name, …]
  const root = h('div', { class: 'chart' });
  const legend = series.length > 1 ? h('div', { class: 'legend' }, series.map((s, i) => h('span', {}, h('i', { class: 's' + (i + 1) }), s))) : null;
  const plot = h('div', { class: 'position-relative' });
  const tip = h('div', { class: 'tip', hidden: true });
  const S = (t, a, ...k) => h(t, { ns: true, ...a }, ...k);
  const top = Math.max(1, ...points.flatMap((p) => p.values));
  const step = niceStep(top / 4);
  const max = Math.ceil(top / step) * step;

  function draw() {
    const W = plot.clientWidth;
    if (!W) return;
    const H = 220, padB = 26, padT = 8;
    const labels = [];
    for (let v = 0; v <= max; v += step) labels.push(v);
    const padL = 14 + 8 * Math.max(...labels.map((v) => num(v).length));
    const y = (v) => padT + (H - padT - padB) * (1 - v / max);
    const slot = (W - padL) / points.length;
    const bw = Math.max(1.5, Math.min(24, (slot * 0.72 - 2 * (series.length - 1)) / series.length));
    const every = Math.ceil(points.length / Math.max(1, Math.floor((W - padL) / 62)));
    const svg = S('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'group', 'aria-label': series.join(', ') },
      labels.map((v) => [S('line', { class: 'grid', x1: padL, x2: W, y1: y(v), y2: y(v) }), S('text', { x: padL - 8, y: y(v) + 4, 'text-anchor': 'end' }, num(v))]),
      points.map((p, i) => {
        const x = padL + i * slot;
        const w = bw * series.length + 2 * (series.length - 1);
        const hit = S('rect', { class: 'hit', x, y: padT, width: slot, height: H - padT - padB, tabindex: 0, role: 'img',
          'aria-label': p.long + ': ' + series.map((s, k) => s + ' ' + num(p.values[k])).join(', ') });
        const open = () => showTip(p, x + slot / 2, W);
        hit.addEventListener('pointerenter', open);
        hit.addEventListener('focus', open);
        hit.addEventListener('blur', () => { tip.hidden = true; });
        return S('g', { class: 'slot' }, hit, p.values.map((v, k) => v > 0 && S('path', { class: 's' + (k + 1), 'pointer-events': 'none', d: column(x + (slot - w) / 2 + k * (bw + 2), y(v), bw, y(0)) })),
          i % every === 0 && S('text', { x: x + slot / 2, y: H - 6, 'text-anchor': 'middle' }, p.label));
      }));
    svg.addEventListener('pointerleave', () => { tip.hidden = true; });
    plot.replaceChildren(svg, tip);
  }
  function showTip(p, x, W) {
    tip.replaceChildren(h('div', { class: 'soft' }, p.long), ...series.map((s, i) => h('div', {}, h('i', { class: 's' + (i + 1) }), h('strong', {}, num(p.values[i])), ' ', h('span', { class: 'soft' }, s))));
    tip.hidden = false;
    const w = tip.offsetWidth;
    tip.style.left = Math.max(0, Math.min(W - w, x - w / 2)) + 'px';
    tip.style.top = '-1.5rem';
  }
  const ro = new ResizeObserver(draw);
  ro.observe(plot);
  App.cleanup.push(() => ro.disconnect());
  const details = h('details', { class: 'mt-2' }, h('summary', { class: 'soft' }, T('table_view')),
    h('div', { class: 'table-responsive' }, h('table', { class: 'table table-sm' }, h('thead', {}, h('tr', {}, h('th', {}, T('time')), series.map((s) => h('th', { class: 'num' }, s)))),
      h('tbody', {}, points.map((p) => h('tr', {}, h('td', {}, p.long), p.values.map((v) => h('td', { class: 'num' }, num(v)))))))));
  root.append(...[legend, plot, details].filter(Boolean));
  return root;
}
function column(x, y, w, base) {
  const r = Math.min(4, w / 2, base - y);
  return `M${x} ${base}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + w - r}Q${x + w} ${y} ${x + w} ${y + r}V${base}Z`;
}
function niceStep(v) {
  if (v <= 1) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 5, 10].map((m) => m * p).find((s) => s >= v);
}
// buckets joins days to weeks or months, so long periods stay readable.
function buckets(days, keys) {
  const out = [];
  const val = (d) => keys.map((k) => d[k] || 0);
  const join = (id, label, long, d) => {
    const last = out[out.length - 1];
    if (last && last.id === id) val(d).forEach((v, i) => { last.values[i] += v; });
    else out.push({ id, label, long, values: val(d) });
  };
  days.forEach((d, i) => {
    if (days.length > 120) join(d.date.slice(0, 7), day(d.date, { month: 'short' }), day(d.date, { month: 'long', year: 'numeric' }), d);
    else if (days.length > 45) { const s = days[Math.max(0, i - ((i + 7 - (days.length % 7)) % 7))].date; join(s, day(s), T('st_week', { d: day(s) }), d); }
    else join(d.date, day(d.date), day(d.date, { weekday: 'long', day: 'numeric', month: 'long' }), d);
  });
  return out;
}
