/* Графики SOC-консоли на чистом SVG, без внешних библиотек (стенд работает офлайн).
   Все подписи вставляются как текстовые узлы — данные событий считаются недоверенными. */
'use strict';

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'css') Object.assign(el.style, v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  append(el, kids);
  return el;
}
function s(tag, attrs, ...kids) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  append(el, kids);
  return el;
}
function append(el, kids) {
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
}

const Tip = {
  el: null,
  show(evt, title, rows) {
    const el = this.el || (this.el = document.getElementById('tooltip'));
    el.replaceChildren(h('div', { class: 'tt-title' }, title),
      ...rows.map(r => h('div', { class: 'tt-row' },
        r.color ? h('i', { css: { background: r.color } }) : null, h('span', {}, r.label), h('b', {}, r.value))));
    el.hidden = false;
    const pad = 14, w = el.offsetWidth, ht = el.offsetHeight;
    let x = evt.clientX + pad, y = evt.clientY + pad;
    if (x + w > innerWidth - 8) x = evt.clientX - w - pad;
    if (y + ht > innerHeight - 8) y = evt.clientY - ht - pad;
    el.style.left = Math.max(8, x) + 'px';
    el.style.top = Math.max(8, y) + 'px';
  },
  hide() { if (this.el) this.el.hidden = true; },
};

const SEVERITY = [
  { key: 'low', label: 'Low', color: 'var(--low)' },
  { key: 'medium', label: 'Medium', color: 'var(--medium)' },
  { key: 'high', label: 'High', color: 'var(--high)' },
  { key: 'critical', label: 'Critical', color: 'var(--critical)' },
];

function niceMax(v, floor) {
  v = Math.max(v, floor || 1);
  const pow = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 4, 5, 10]) if (v <= m * pow) return m * pow;
  return 10 * pow;
}
function topRounded(x, y, w, hgt, r) {
  r = Math.min(r, hgt, w / 2);
  return `M${x},${y + hgt}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt}Z`;
}
function yAxis(g, m, W, H, max, ticks) {
  for (let i = 0; i <= ticks; i++) {
    const v = max * i / ticks, y = H - m.b - (H - m.t - m.b) * i / ticks;
    g.appendChild(s('line', { class: i ? 'gridline' : 'axis', x1: m.l, x2: W - m.r, y1: y, y2: y }));
    g.appendChild(s('text', { x: m.l - 6, y: y + 3.5, 'text-anchor': 'end' }, Math.round(v * 10) / 10));
  }
}
function legend(items) {
  return h('div', { class: 'legend' }, items.map(i =>
    h('span', {}, h('i', { class: i.dot ? 'dot' : '', css: { background: i.color } }), i.label)));
}
function tableView(head, rows) {
  return h('details', { class: 'table-view' }, h('summary', {}, 'Данные таблицей'),
    h('div', { class: 'scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, head.map((c, i) => h('th', { class: i ? 'num' : '' }, c)))),
      h('tbody', {}, rows.map(r => h('tr', {}, r.map((c, i) => h('td', { class: i ? 'num' : '' }, c))))))));
}
const pad2 = n => String(n).padStart(2, '0');
function dayLabel(ts) { const d = new Date(ts * 1000); return pad2(d.getDate()) + '.' + pad2(d.getMonth() + 1); }
function hourLabel(ts) { const d = new Date(ts * 1000); return pad2(d.getHours()) + ':00'; }

const Charts = {
  /* Алерты по дням: столбцы с накоплением по критичности. */
  alertsByDay(days) {
    const W = 560, H = 210, m = { l: 30, r: 8, t: 10, b: 24 };
    const max = Math.ceil(niceMax(Math.max(...days.map(d => d.low + d.medium + d.high + d.critical)), 4) / 4) * 4;
    const band = (W - m.l - m.r) / days.length, bw = Math.min(24, band - 8);
    const scale = v => (H - m.t - m.b) * v / max;
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Алерты по дням и критичности' });
    yAxis(svg, m, W, H, max, 4);
    days.forEach((d, i) => {
      const x = m.l + band * i + (band - bw) / 2;
      const total = d.low + d.medium + d.high + d.critical;
      const g = s('g', { class: 'col' });
      let y = H - m.b;
      const present = SEVERITY.filter(sv => d[sv.key] > 0);
      present.forEach((sv, k) => {
        const hgt = Math.max(scale(d[sv.key]) - (k ? 2 : 0), 2);
        y -= hgt + (k ? 2 : 0);
        const last = k === present.length - 1;
        g.appendChild(last
          ? s('path', { class: 'seg-mark', d: topRounded(x, y, bw, hgt, 4), fill: sv.color })
          : s('rect', { class: 'seg-mark', x, y, width: bw, height: hgt, fill: sv.color }));
      });
      const rows = SEVERITY.slice().reverse().map(sv => ({ color: sv.color, label: sv.label, value: d[sv.key] }));
      rows.push({ label: 'Всего', value: total });
      g.appendChild(s('rect', { class: 'hit', x: m.l + band * i, y: m.t, width: band, height: H - m.t - m.b, tabindex: 0,
        onpointermove: e => Tip.show(e, dayLabel(d.day), rows), onpointerleave: () => Tip.hide(),
        onfocus: e => { const r = e.target.getBoundingClientRect(); Tip.show({ clientX: r.right, clientY: r.top }, dayLabel(d.day), rows); },
        onblur: () => Tip.hide() }));
      svg.appendChild(g);
      if (i % 2 === (days.length - 1) % 2) svg.appendChild(s('text', { x: x + bw / 2, y: H - 7, 'text-anchor': 'middle' }, dayLabel(d.day)));
    });
    return h('div', { class: 'chart' }, legend(SEVERITY.slice().reverse()), svg,
      tableView(['День', 'Low', 'Medium', 'High', 'Critical'], days.map(d => [dayLabel(d.day), d.low, d.medium, d.high, d.critical])));
  },

  /* События по часам: одна серия, легенда не нужна — её называет заголовок карточки. */
  eventsByHour(hours) {
    const W = 560, H = 210, m = { l: 34, r: 8, t: 10, b: 24 };
    const max = niceMax(Math.max(...hours.map(x => x.events)), 10);
    const band = (W - m.l - m.r) / hours.length, bw = Math.max(band - 2, 2);
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'События по часам за 48 часов' });
    yAxis(svg, m, W, H, max, 4);
    hours.forEach((d, i) => {
      const hgt = (H - m.t - m.b) * d.events / max, x = m.l + band * i + 1, y = H - m.b - hgt;
      const g = s('g', { class: 'col' });
      if (d.events) g.appendChild(s('path', { class: 'seg-mark', d: topRounded(x, y, bw, hgt, 3), fill: 'var(--accent)' }));
      const title = dayLabel(d.hour) + ' ' + hourLabel(d.hour);
      g.appendChild(s('rect', { class: 'hit', x: m.l + band * i, y: m.t, width: band, height: H - m.t - m.b,
        onpointermove: e => Tip.show(e, title, [{ label: 'Событий', value: d.events }]), onpointerleave: () => Tip.hide() }));
      svg.appendChild(g);
      const date = new Date(d.hour * 1000);
      if (date.getHours() % 12 === 0) svg.appendChild(s('text', { x: x + bw / 2, y: H - 7, 'text-anchor': 'middle' },
        date.getHours() === 0 ? dayLabel(d.hour) : hourLabel(d.hour)));
    });
    return h('div', { class: 'chart' }, svg,
      tableView(['Час', 'Событий'], hours.filter(d => d.events).map(d => [dayLabel(d.hour) + ' ' + hourLabel(d.hour), d.events])));
  },

  /* Скачивания пользователя по суткам: одна серия и опорная линия — 95-й перцентиль его обычного дня.
     Выгрузка малыми порциями выглядит здесь как несколько дней подряд выше линии. */
  dailyDownloads(days, p95) {
    const W = 560, H = 200, m = { l: 30, r: 8, t: 10, b: 24 };
    const max = Math.ceil(niceMax(Math.max(...days.map(d => d.downloads), p95 || 0), 4) / 4) * 4;
    const band = (W - m.l - m.r) / days.length, bw = Math.min(24, band - 8);
    const Y = v => H - m.b - (H - m.t - m.b) * v / max;
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Скачивания по дням за 14 суток' });
    yAxis(svg, m, W, H, max, 4);
    days.forEach((d, i) => {
      const x = m.l + band * i + (band - bw) / 2;
      const g = s('g', { class: 'col' });
      if (d.downloads) g.appendChild(s('path', { class: 'seg-mark', d: topRounded(x, Y(d.downloads), bw, Y(0) - Y(d.downloads), 4), fill: 'var(--accent)' }));
      const rows = [{ color: 'var(--accent)', label: 'Скачиваний', value: d.downloads },
        { label: 'К конфиденциальным ресурсам', value: d.sensitive }, { label: 'Сессий', value: d.sessions }];
      if (p95 != null) rows.push({ label: '95-й перцентиль обычного дня', value: p95 });
      g.appendChild(s('rect', { class: 'hit', x: m.l + band * i, y: m.t, width: band, height: H - m.t - m.b, tabindex: 0,
        onpointermove: e => Tip.show(e, dayLabel(d.day), rows), onpointerleave: () => Tip.hide(),
        onfocus: e => { const r = e.target.getBoundingClientRect(); Tip.show({ clientX: r.right, clientY: r.top }, dayLabel(d.day), rows); },
        onblur: () => Tip.hide() }));
      svg.appendChild(g);
      if (i % 2 === (days.length - 1) % 2) svg.appendChild(s('text', { x: x + bw / 2, y: H - 7, 'text-anchor': 'middle' }, dayLabel(d.day)));
    });
    if (p95 != null) svg.appendChild(s('line', { class: 'refline', x1: m.l, x2: W - m.r, y1: Y(p95), y2: Y(p95) }));
    return h('div', { class: 'chart narrow' }, svg,
      tableView(['День', 'Скачиваний', 'К конфиденциальным', 'Сессий'], days.map(d => [dayLabel(d.day), d.downloads, d.sensitive, d.sessions])));
  },

  /* История риска субъекта: ступенчатая линия 0–100 с границами уровней. */
  riskTimeline(points, now, current) {
    const W = 560, H = 220, m = { l: 30, r: 44, t: 12, b: 24 };
    const t1 = now, t0 = Math.min(now - 2 * 86400, ...(points.length ? [points[0].ts] : []));
    const X = t => m.l + (W - m.l - m.r) * (t - t0) / (t1 - t0);
    const Y = v => H - m.b - (H - m.t - m.b) * v / 100;
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'История риска' });
    for (const [v, label] of [[0, ''], [30, 'Medium'], [60, 'High'], [80, 'Critical'], [100, '']]) {
      svg.appendChild(s('line', { class: v ? 'gridline' : 'axis', x1: m.l, x2: W - m.r, y1: Y(v), y2: Y(v) }));
      svg.appendChild(s('text', { x: m.l - 6, y: Y(v) + 3.5, 'text-anchor': 'end' }, v));
      if (label) svg.appendChild(s('text', { x: m.l + 6, y: Y(v) - 4 }, label + ' — выше ' + v));
    }
    const span = t1 - t0, step = span > 5 * 86400 ? 2 * 86400 : 86400;
    for (let t = Math.ceil(t0 / step) * step; t < t1; t += step)
      svg.appendChild(s('text', { x: X(t), y: H - 7, 'text-anchor': 'middle' }, dayLabel(t)));
    const pts = [{ ts: t0, score: 0 }, ...points, { ts: now, score: current }];
    let d = `M${X(pts[0].ts)},${Y(pts[0].score)}`;
    for (let i = 1; i < pts.length; i++) d += `H${X(pts[i].ts)}V${Y(pts[i].score)}`;
    svg.appendChild(s('path', { d: d + `V${Y(0)}H${X(t0)}Z`, fill: 'var(--accent)', opacity: 0.1 }));
    svg.appendChild(s('path', { d, fill: 'none', stroke: 'var(--accent)', 'stroke-width': 2, 'stroke-linejoin': 'round' }));
    svg.appendChild(s('circle', { cx: X(now), cy: Y(current), r: 4.5, fill: 'var(--accent)', stroke: 'var(--surface)', 'stroke-width': 2 }));
    svg.appendChild(s('text', { class: 'val', x: X(now) + 9, y: Y(current) + 4 }, Math.round(current)));
    const cross = s('line', { class: 'cross', y1: m.t, y2: H - m.b, visibility: 'hidden' });
    svg.appendChild(cross);
    svg.appendChild(s('rect', { class: 'hit', x: m.l, y: m.t, width: W - m.l - m.r, height: H - m.t - m.b,
      onpointermove: e => {
        const box = svg.getBoundingClientRect();
        const t = t0 + (t1 - t0) * ((e.clientX - box.left) / box.width * W - m.l) / (W - m.l - m.r);
        let p = pts[0];
        for (const q of pts) if (q.ts <= t) p = q;
        cross.setAttribute('x1', X(t)); cross.setAttribute('x2', X(t)); cross.setAttribute('visibility', 'visible');
        const dt = new Date(t * 1000);
        Tip.show(e, dayLabel(t) + ' ' + pad2(dt.getHours()) + ':' + pad2(dt.getMinutes()), [{ color: 'var(--accent)', label: 'Риск', value: Math.round(p.score) }]);
      },
      onpointerleave: () => { cross.setAttribute('visibility', 'hidden'); Tip.hide(); } }));
    return h('div', { class: 'chart' }, svg,
      tableView(['Время', 'Риск'], points.slice(-30).map(p => [new Date(p.ts * 1000).toLocaleString('ru-RU'), Math.round(p.score)])));
  },

  /* Профиль активности по часам суток: baseline (столбцы) и последние 24 часа (точки).
     Обе серии — доли от собственного итога, поэтому ось одна. */
  hourProfile(counts, recent) {
    const W = 560, H = 200, m = { l: 34, r: 8, t: 10, b: 24 };
    const sumA = counts.reduce((a, b) => a + b, 0) || 1, sumB = recent.reduce((a, b) => a + b, 0);
    const a = counts.map(c => 100 * c / sumA), b = recent.map(c => sumB ? 100 * c / sumB : 0);
    const max = niceMax(Math.max(...a, ...b), 10);
    const band = (W - m.l - m.r) / 24, bw = Math.min(16, band - 4);
    const Y = v => H - m.b - (H - m.t - m.b) * v / max;
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Профиль активности по часам суток' });
    yAxis(svg, m, W, H, max, 4);
    for (let i = 0; i < 24; i++) {
      const cx = m.l + band * i + band / 2;
      const g = s('g', { class: 'col' });
      if (a[i] > 0) g.appendChild(s('path', { class: 'seg-mark', d: topRounded(cx - bw / 2, Y(a[i]), bw, Y(0) - Y(a[i]), 3), fill: 'var(--accent)' }));
      if (b[i] > 0) g.appendChild(s('circle', { cx, cy: Y(b[i]), r: 4.5, fill: 'var(--series-2)', stroke: 'var(--surface)', 'stroke-width': 2 }));
      g.appendChild(s('rect', { class: 'hit', x: m.l + band * i, y: m.t, width: band, height: H - m.t - m.b,
        onpointermove: e => Tip.show(e, pad2(i) + ':00–' + pad2(i) + ':59', [
          { color: 'var(--accent)', label: 'Профиль (baseline)', value: a[i].toFixed(1) + '%' },
          { color: 'var(--series-2)', label: 'Последние 24 ч', value: sumB ? b[i].toFixed(1) + '% · ' + recent[i] + ' соб.' : 'нет активности' }]),
        onpointerleave: () => Tip.hide() }));
      svg.appendChild(g);
      if (i % 3 === 0) svg.appendChild(s('text', { x: cx, y: H - 7, 'text-anchor': 'middle' }, pad2(i)));
    }
    return h('div', { class: 'chart' },
      legend([{ color: 'var(--accent)', label: 'Профиль за период обучения, % событий' },
        { color: 'var(--series-2)', label: 'Последние 24 часа, % событий', dot: true }]),
      svg,
      tableView(['Час', 'Профиль, %', 'За 24 ч, событий'], a.map((v, i) => [pad2(i) + ':00', v.toFixed(1), recent[i]]).filter(r => r[1] !== '0.0' || r[2])));
  },
};
