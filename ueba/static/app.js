/* SOC-консоль Baqylau UEBA: одностраничное приложение без зависимостей.
   Данные API выводятся только через текстовые узлы (см. h() в charts.js). */
'use strict';

const state = {
  me: null, meta: null, view: null, id: null, sig: null, drawing: false,
  filters: { alerts: { status: 'active', severity: '' }, events: { user: '', action: '', ip: '', q: '', hours: '24' } },
};
const app = document.getElementById('app');

const LEVEL = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
const STATUS = {
  new: 'новый', ack: 'в работе', closed: 'закрыт', false_positive: 'ложный',
  open: 'открыт', investigating: 'расследуется', in_progress: 'в работе',
};
const ACTION = {
  login_success: 'Вход', login_failed: 'Неудачный вход', logout: 'Выход', page_view: 'Просмотр страницы',
  access_denied: 'Отказ в доступе', file_view: 'Просмотр файла', file_download: 'Скачивание файла',
  student_view: 'Карточка студента', students_export: 'Экспорт студентов', grade_update: 'Изменение оценки',
  role_change: 'Смена роли', password_reset: 'Сброс пароля', user_create: 'Создание УЗ',
  account_locked: 'Блокировка УЗ', account_unlocked: 'Разблокировка УЗ',
  device_connect: 'Съёмный носитель подключён', device_disconnect: 'Съёмный носитель отключён',
  access_restricted: 'Ограничено политикой', access_blocked: 'Вход запрещён политикой', session_terminated: 'Сессия завершена политикой',
};
const ROLE = { teacher: 'Преподаватель', dean_office: 'Сотрудник деканата', registrar: 'Офис регистратора', accountant: 'Бухгалтер', hr: 'Отдел кадров', admin: 'Администратор ИС' };
const EVIDENCE = {
  ip: 'IP-адрес', device: 'Устройство', geo: 'Геолокация', net: 'Подсеть', known: 'Известные устройства', failed: 'Неудачных входов',
  observed: 'Наблюдалось', z: 'Отклонение, σ', hour: 'Час входа', weekday: 'День недели (0 — пн)', p_hour: 'Доля активности в этот час',
  target: 'Целевая УЗ', granted_by: 'Кем выданы права', accounts: 'Затронуто УЗ', users: 'Учётные записи',
  period: 'Период', metric: 'Ведущий показатель', sessions: 'Сессий в периоде', typical: 'Обычно за такой период',
  history_max: 'Максимум за историю', exceeded: 'Превышены показатели',
};
const NAV = [
  ['overview', 'Обзор'], ['users', 'Пользователи'], ['entities', 'Сущности'], ['alerts', 'Алерты', 'alerts_new'],
  ['incidents', 'Инциденты', 'incidents_open'], ['cases', 'Расследования', 'cases_open'], ['events', 'События'],
  ['model', 'Модель и симулятор'],
];

// --- Утилиты ---------------------------------------------------------------
async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: { 'X-Requested-With': 'ueba-console' }, credentials: 'same-origin' };
  if (opts.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(opts.body); }
  const r = await fetch('/api/v1' + path, init);
  if (r.status === 401 && !opts.quiet) { state.me = null; renderLogin(); throw new Error('Требуется вход'); }
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail); } catch (e) { /* не JSON */ }
    throw new Error(msg);
  }
  return r.json();
}
function toast(text, err) {
  const el = h('div', { class: 'toast' + (err ? ' err' : '') }, text);
  document.getElementById('toasts').appendChild(el);
  setTimeout(() => el.remove(), err ? 7000 : 4500);
}
async function act(fn, okText) {
  try { const r = await fn(); if (okText) toast(typeof okText === 'function' ? okText(r) : okText); await draw(true); pollStatus(); }
  catch (e) { toast(e.message, true); }
}
const pad = n => String(n).padStart(2, '0');
function fmt(ts, sec) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return `${pad(d.getDate())}.${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}` + (sec ? ':' + pad(d.getSeconds()) : '');
}
function ago(ts) {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return Math.round(s) + ' с назад';
  if (s < 3600) return Math.round(s / 60) + ' мин назад';
  if (s < 86400) return Math.round(s / 3600) + ' ч назад';
  return Math.round(s / 86400) + ' дн назад';
}
const hhmm = v => `${pad(Math.floor(v))}:${pad(Math.round(v % 1 * 60))}`;
const badge = (level, text) => h('span', { class: 'badge ' + level }, text || LEVEL[level] || level);
const plain = text => h('span', { class: 'badge plain' }, text);
function meter(risk, level) {
  return h('div', { class: 'meter' }, h('span', { class: 'n' }, Math.round(risk)),
    h('div', { class: 'track' }, h('div', { class: 'fill ' + level, css: { width: Math.max(2, risk) + '%' } })));
}
function subject(type, id) {
  return type === 'user' ? h('a', { href: '#/users/' + encodeURIComponent(id), onclick: e => e.stopPropagation() }, id)
    : h('span', {}, (type === 'ip' ? 'IP ' : '') + id);
}
function indicatorTitle(key) { return (state.meta.indicators[key] || {}).title || key; }
function mitreChips(list) {
  return list.length ? list.map(t => h('span', { class: 'chip', title: t.tactic }, h('b', {}, t.id), t.name)) : h('span', { class: 'muted' }, '—');
}
function card(title, ...kids) { return h('section', { class: 'card' }, title ? h('h2', {}, title) : null, ...kids); }
function table(head, rows, empty) {
  if (!rows.length) return h('div', { class: 'empty' }, empty || 'Нет данных');
  return h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, head.map(c => typeof c === 'string' ? h('th', {}, c) : h('th', { class: 'num' }, c.num)))), h('tbody', {}, rows)));
}
function go(hash) { location.hash = hash; }
function modal(title, body) {
  const back = h('div', { class: 'modal-back', onclick: e => { if (e.target === back) back.remove(); } },
    h('div', { class: 'modal', role: 'dialog', 'aria-label': title },
      h('div', { class: 'head-row' }, h('h2', {}, title), h('button', { class: 'btn', onclick: () => back.remove() }, 'Закрыть')), body));
  document.body.appendChild(back);
}

// --- Вход ------------------------------------------------------------------
async function renderLogin() {
  stopPolling();
  let hint = { demo: false };
  try { hint = await api('/auth/hint', { quiet: true }); } catch (e) { /* подсказка необязательна */ }
  const err = h('div', { class: 'err', role: 'alert' });
  const user = h('input', { name: 'username', autocomplete: 'username', required: true, value: hint.username || '' });
  const pass = h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  if (hint.demo) pass.value = hint.password;
  const form = h('form', { onsubmit: async e => {
    e.preventDefault();
    try { state.me = await api('/auth/login', { method: 'POST', body: { username: user.value, password: pass.value }, quiet: true }); await start(); }
    catch (ex) { err.textContent = ex.message === 'invalid credentials' ? 'Неверный логин или пароль.' : ex.message; }
  } },
  h('div', { class: 'brand' }, h('span', { class: 'mark' }, 'B'), h('span', {}, h('b', {}, 'Baqylau UEBA'), h('small', {}, 'SOC-консоль'))),
  h('label', {}, 'Аналитик', user), h('label', {}, 'Пароль', pass), err,
  h('button', { class: 'btn primary' }, 'Войти'),
  hint.demo ? h('div', { class: 'callout' }, 'Демо-режим: учётные данные аналитика подставлены автоматически (задаются в .env: SOC_USER / SOC_PASSWORD).') : null);
  app.replaceChildren(h('div', { class: 'login' }, form));
}

// --- Каркас ----------------------------------------------------------------
function renderShell() {
  const nav = NAV.map(([key, label, counter]) => h('a', { class: 'nav', href: '#/' + key, 'data-nav': key }, label,
    counter ? h('span', { class: 'count', 'data-count': counter, hidden: true }) : null));
  const theme = h('button', { onclick: () => {
    const dark = getComputedStyle(document.documentElement).colorScheme === 'dark';
    document.documentElement.dataset.theme = dark ? 'light' : 'dark';
    try { localStorage.setItem('theme', document.documentElement.dataset.theme); } catch (e) { /* хранилище недоступно */ }
    draw(true);
  } }, 'Сменить тему');
  app.replaceChildren(h('div', { class: 'shell' },
    h('aside', { class: 'side' },
      h('div', { class: 'brand' }, h('span', { class: 'mark' }, 'B'), h('span', {}, h('b', {}, 'Baqylau UEBA'), h('small', {}, 'SOC-консоль'))),
      nav, h('div', { class: 'spacer' }),
      h('div', { class: 'foot' }, h('b', {}, state.me.full_name || state.me.username), theme,
        h('a', { href: state.meta.portal_url, target: '_blank', rel: 'noopener', css: { color: '#8fb8ee' } }, 'Открыть портал ↗'),
        h('button', { onclick: async () => { await api('/auth/logout', { method: 'POST' }); state.me = null; renderLogin(); } }, 'Выйти'))),
    h('div', { class: 'main' },
      h('div', { class: 'topbar' }, h('div', {}, h('div', { id: 'crumb' }), h('h1', { id: 'title' }), h('div', { class: 'sub', id: 'sub' })),
        h('div', { class: 'status', id: 'status' })),
      h('div', { id: 'content' }))));
}
async function pollStatus() {
  try {
    const st = await api('/status');
    document.querySelectorAll('[data-count]').forEach(el => { const n = st[el.dataset.count]; el.textContent = n; el.hidden = !n; });
    state.infra = st;
    const kafka = st.bus.kind === 'kafka', os = st.search.backend === 'opensearch';
    const busDown = kafka && !st.bus.connected;
    document.getElementById('status').replaceChildren(...[
      h('span', { class: 'live' + (busDown ? ' down' : '') }, busDown ? 'Kafka недоступна' : 'конвейер активен'),
      h('span', {}, 'обработано ' + st.processed + (kafka ? ' · Kafka, лаг ' : ' · в очереди ') + st.queue),
      os ? h('span', { class: st.search.healthy ? '' : 'down' }, !st.search.healthy ? 'OpenSearch недоступен — поиск по SQLite'
        : 'OpenSearch: ' + (st.search.pending ? 'индексируется, осталось ' + st.search.pending : 'индекс актуален')) : null,
      h('span', {}, st.model_trained_at ? 'модель обучена ' + fmt(st.model_trained_at) : 'модель не обучена')].filter(Boolean));
  } catch (e) { /* следующий опрос повторит */ }
}

// --- Обзор -----------------------------------------------------------------
const views = {};
function alertFeed(list) {
  if (!list.length) return h('div', { class: 'empty' }, 'Алертов нет');
  return h('ul', { class: 'feed' }, list.map(a => h('li', {},
    badge(a.severity), h('a', { class: 't', href: '#/alerts/' + a.id }, a.title), h('time', {}, ago(a.updated)),
    h('div', { class: 'd' }, subject(a.subject_type, a.subject_id), ' · ', a.description))));
}
views.overview = {
  title: 'Обзор', sub: 'Состояние мониторинга поведения пользователей и сущностей',
  load: () => api('/overview'),
  sig: d => { const c = Object.assign({}, d); delete c.now; return c; },
  render(d) {
    const k = d.kpi;
    const kpi = (label, value, note, href) => h('a', { class: 'card kpi', href, css: { color: 'inherit', textDecoration: 'none' } },
      h('div', { class: 'label' }, label), h('div', { class: 'value' }, value.toLocaleString('ru-RU')), h('div', { class: 'note' }, note));
    const top = d.top_risk.length ? table(['Субъект', 'Риск', 'Уровень', 'Ведущие индикаторы'], d.top_risk.map(t =>
      h('tr', { class: 'click', onclick: () => go(t.subject_type === 'user' ? '#/users/' + encodeURIComponent(t.subject_id) : '#/entities') },
        h('td', { class: 'nowrap' }, subject(t.subject_type, t.subject_id), h('span', { class: 'sub' }, t.full_name || 'сетевой адрес')),
        h('td', {}, meter(t.risk, t.level)), h('td', {}, badge(t.level)),
        h('td', { class: 'small' }, t.indicators.slice(0, 2).map(indicatorTitle).join(' · ') + (t.indicators.length > 2 ? ' · ещё ' + (t.indicators.length - 2) : '')))))
      : h('div', { class: 'empty' }, 'Субъектов с активными алертами нет');
    return [
      h('div', { class: 'grid kpis' },
        kpi('События за 24 часа', k.events_24h, 'всего в хранилище ' + k.events_total.toLocaleString('ru-RU'), '#/events'),
        kpi('Новые алерты', k.alerts_new, 'за 24 часа создано ' + k.alerts_24h, '#/alerts'),
        kpi('Открытые инциденты', k.incidents_open, 'риск субъекта ≥ ' + state.meta.risk.incident_threshold, '#/incidents'),
        kpi('Расследования в работе', k.cases_open, 'Investigation Cases', '#/cases'),
        kpi('Пользователи High / Critical', k.users_high, 'из ' + k.users_total + ' · Medium: ' + k.users_medium, '#/users')),
      h('div', { class: 'grid g2' }, card('Субъекты с наибольшим риском', top), card('Последние алерты', alertFeed(d.recent_alerts))),
      h('div', { class: 'grid g2' }, card('Алерты по дням (14 дней)', Charts.alertsByDay(d.alerts_by_day)),
        card('События по часам (48 часов)', Charts.eventsByHour(d.events_by_hour))),
      card('Техники MITRE ATT&CK за 7 дней', d.mitre.length
        ? d.mitre.map(t => h('span', { class: 'chip', title: t.tactic }, h('b', {}, t.id), t.name + ' · ' + t.count))
        : h('div', { class: 'empty' }, 'Срабатываний с привязкой к техникам нет')),
    ];
  },
};

// --- Пользователи ----------------------------------------------------------
views.users = {
  title: 'Пользователи', sub: 'Динамический риск и состояние поведенческих профилей',
  load: () => api('/users'),
  render(list) {
    return card(null, table(['Пользователь', 'Подразделение', 'Риск', 'Уровень', { num: 'Алерты' }, 'Ведущие индикаторы', 'Профиль'], list.map(u =>
      h('tr', { class: 'click', onclick: () => go('#/users/' + encodeURIComponent(u.user)) },
        h('td', {}, h('b', {}, u.full_name || u.user), h('span', { class: 'sub mono' }, u.user)),
        h('td', {}, u.dept || '—', (ROLE[u.role] || u.role) !== u.dept ? h('span', { class: 'sub' }, ROLE[u.role] || u.role || '') : null),
        h('td', {}, meter(u.risk, u.level)), h('td', {}, badge(u.level)), h('td', { class: 'num' }, u.alerts),
        h('td', { class: 'small' }, u.indicators.map(indicatorTitle).join(' · ') || '—'),
        h('td', { class: 'small' }, u.profile === 'mature' ? u.sessions + ' сессий' : 'обучение (профиль отдела)')))));
  },
};
function shareBars(obj, total) {
  const items = Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, 6);
  return items.map(([name, n]) => h('div', { class: 'devbar' }, h('span', { class: 'mono' }, name || '—'),
    h('div', { class: 'track' }, h('div', { class: 'fill', css: { width: Math.max(2, 100 * n / total) + '%' } })),
    h('span', { class: 'v' }, Math.round(100 * n / total) + '%')));
}
function alertsTable(list, withSubject) {
  const head = ['Обновлён', 'Критичность', 'Индикатор'].concat(withSubject ? ['Субъект'] : [], ['Описание', { num: 'Очки' }, 'Статус']);
  return table(head, list.map(a => h('tr', { class: 'click', onclick: () => go('#/alerts/' + a.id) },
    h('td', { class: 'nowrap' }, fmt(a.updated), h('span', { class: 'sub' }, 'событие ' + fmt(a.event_ts))),
    h('td', {}, badge(a.severity)),
    h('td', {}, h('b', {}, a.title), a.count > 1 ? h('span', { class: 'sub' }, '×' + a.count + ' в сессии') : null),
    withSubject ? h('td', {}, subject(a.subject_type, a.subject_id)) : null,
    h('td', { class: 'small' }, a.description), h('td', { class: 'num' }, Math.round(a.points)), h('td', {}, plain(STATUS[a.status])))), 'Алертов нет');
}
function eventsTable(list, hlId) {
  return table(['Время события', 'Пользователь', 'Действие', 'Ресурс', 'Адрес и локация', 'Устройство'], list.map(e =>
    h('tr', { class: 'click' + (e.id === hlId ? ' hl' : ''), onclick: async () => {
      try { const doc = await api('/events/' + e.id); modal('Событие #' + e.id + ' — документ ECS', h('pre', { class: 'json' }, JSON.stringify(doc, null, 2))); }
      catch (ex) { toast(ex.message, true); }
    } },
    h('td', { class: 'nowrap' }, fmt(e.ts, true)), h('td', { class: 'mono' }, e.user),
    h('td', {}, ACTION[e.action] || e.action, e.outcome === 'failure' ? h('span', { class: 'sub' }, 'отказ') : null,
      e.target_user ? h('span', { class: 'sub' }, '→ ' + e.target_user) : null),
    h('td', { class: 'small' }, e.res_name || '—', e.sensitivity === 'confidential' ? h('span', { class: 'sub' }, 'конфиденциально') : null),
    h('td', { class: 'small' }, e.ip || '—', h('span', { class: 'sub' }, [e.city, e.country].filter(Boolean).join(', '))),
    h('td', { class: 'mono small' }, e.device || '—'))), 'Событий нет');
}
function responseButtons(username, caseId) {
  const run = action => act(() => api('/response', { method: 'POST', body: { username, action, case_id: caseId || null } }), r => r.message);
  return [h('button', { class: 'btn danger', onclick: () => run('lock') }, 'Заблокировать УЗ в портале'),
    h('button', { class: 'btn', onclick: () => run('unlock') }, 'Разблокировать')];
}
views.user = {
  crumb: ['#/users', 'Пользователи'],
  load: id => api('/users/' + encodeURIComponent(id)),
  title: d => d.full_name || d.user,
  sub: d => [d.user, d.dept, ROLE[d.role] || d.role].filter((v, i, a) => v && a.indexOf(v) === i).join(' · '),
  render(d) {
    const b = d.baseline, now = Date.now() / 1000;
    const typical = b ? table(['Показатель сессии', { num: 'Обычно' }, { num: '95-й перцентиль' }],
      Object.entries(b.typical).filter(([k]) => k !== 'n_failed').map(([k, v]) =>
        h('tr', {}, h('td', {}, state.model ? state.model.feature_labels['z_' + k] || k : k), h('td', { class: 'num' }, v[0]), h('td', { class: 'num' }, v[1])))) : null;
    return [
      h('div', { class: 'grid g2' },
        card('Текущий риск', h('div', { class: 'hero-risk' }, h('span', { class: 'n' }, Math.round(d.risk)), h('span', { class: 'of' }, 'из 100'), badge(d.level)),
          h('p', { class: 'muted small' }, 'Риск складывается из активных алертов и затухает вдвое каждые ' + state.meta.risk.half_life_hours + ' ч.'),
          state.meta.access.enabled ? h('p', { class: 'small' }, h('b', {}, 'Адаптивный доступ в портале: '),
            { allow: 'без ограничений', restrict: 'ограничен — выгрузка данных и изменения недоступны', deny: 'запрещён — сессии завершаются, вход невозможен' }[d.access_mode],
            h('span', { class: 'muted' }, ` (ограничение с риска ${state.meta.access.restrict}, запрет с ${state.meta.access.deny})`)) : null,
          h('div', { class: 'row' }, responseButtons(d.user))),
        card('История риска', Charts.riskTimeline(d.risk_history, now, d.risk))),
      b ? h('div', { class: 'grid g2' },
        card('Профиль: время активности', Charts.hourProfile(b.hour_counts, d.activity_24h),
          h('p', { class: 'muted small' }, `Типичное время работы ${hhmm(b.work_hours[0])}–${hhmm(b.work_hours[1])} · входов в день ${b.logins_per_day} · сессий в профиле ${b.n_sessions}`)),
        card('Профиль: устройства, сети, локации',
          h('div', { class: 'stack' },
            h('div', {}, h('div', { class: 'muted small' }, 'Устройства'), shareBars(b.devices, b.n_sessions)),
            h('div', {}, h('div', { class: 'muted small' }, 'Подсети'), shareBars(b.nets, b.n_sessions)),
            h('div', {}, h('div', { class: 'muted small' }, 'Геолокации'), shareBars(b.geos, b.n_sessions)),
            h('div', { class: 'muted small' }, 'Известных ресурсов: ' + b.known_resources))))
        : card('Профиль', h('div', { class: 'empty' }, 'Индивидуальный профиль ещё не сформирован — используется профиль подразделения.')),
      d.daily ? card('Скачивания по дням (14 суток)', Charts.dailyDownloads(d.daily, b && b.periods ? b.periods.day.downloads[3] : null),
        h('p', { class: 'muted small' }, b && b.periods
          ? `Пунктир — 95-й перцентиль обычного дня (${b.periods.day.downloads[3]}). За 7 суток обычно ${b.periods.week.downloads[2]} скачиваний, максимум за историю ${b.periods.week.downloads[4]}. Несколько дней подряд выше пунктира — признак выгрузки малыми порциями.`
          : 'История по суткам и неделям ещё не накоплена.')) : null,
      h('div', { class: 'grid' }, b ? card('Профиль: типичная сессия', typical) : null,
        card('Алерты', alertsTable(d.alerts)), card('Последние события', eventsTable(d.events))),
    ];
  },
};

// --- Сущности --------------------------------------------------------------
views.entities = {
  title: 'Сущности', sub: 'Сетевые адреса и устройства за 14 дней: кто ими пользуется и какой у них риск',
  load: () => api('/entities'),
  render(d) {
    return [
      card('Сетевые адреса', table(['Адрес', 'Локация', { num: 'Учётных записей' }, { num: 'Событий' }, { num: 'Неудачных входов' }, 'Риск', 'Уровень', 'Последняя активность'],
        d.ips.map(i => h('tr', { class: 'click', onclick: () => { state.filters.events = { user: '', action: '', ip: i.ip, q: '', hours: '336' }; go('#/events'); } },
          h('td', { class: 'mono' }, i.ip), h('td', {}, [i.city, i.country].filter(Boolean).join(', ')),
          h('td', { class: 'num' }, i.users), h('td', { class: 'num' }, i.events), h('td', { class: 'num' }, i.failed || 0),
          h('td', {}, meter(i.risk, i.level)), h('td', {}, badge(i.level)), h('td', { class: 'nowrap' }, fmt(i.last_seen)))))),
      card('Устройства (сначала новые)', table(['Устройство', { num: 'Учётных записей' }, 'Пользователи', { num: 'Событий' }, 'Впервые замечено', 'Последняя активность'],
        d.devices.map(v => h('tr', {}, h('td', { class: 'mono' }, v.device), h('td', { class: 'num' }, v.users),
          h('td', { class: 'small mono' }, v.user_list), h('td', { class: 'num' }, v.events),
          h('td', { class: 'nowrap' }, fmt(v.first_seen)), h('td', { class: 'nowrap' }, fmt(v.last_seen)))))),
    ];
  },
};

// --- Алерты ----------------------------------------------------------------
function segmented(options, value, onpick) {
  return h('div', { class: 'seg', role: 'group' }, options.map(([v, label]) =>
    h('button', { class: v === value ? 'on' : '', 'aria-pressed': v === value, onclick: () => onpick(v) }, label)));
}
views.alerts = {
  title: 'Алерты', sub: 'Срабатывания индикаторов аномального поведения',
  load: () => { const f = state.filters.alerts; return api(`/alerts?status=${f.status}&severity=${f.severity}`.replace('status=all', 'status=')); },
  render(list) {
    const f = state.filters.alerts;
    const set = (k, v) => { f[k] = v; draw(true); };
    return [h('div', { class: 'filters' },
      segmented([['active', 'Активные'], ['all', 'Все'], ['false_positive', 'Ложные']], f.status, v => set('status', v)),
      segmented([['', 'Любая критичность'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], f.severity, v => set('severity', v))),
    card(null, alertsTable(list, true))];
  },
};
views.alert = {
  crumb: ['#/alerts', 'Алерты'],
  load: id => api('/alerts/' + id),
  title: d => d.title, sub: d => 'Алерт #' + d.id + ' · ' + STATUS[d.status],
  render(d) {
    const ev = d.evidence, setStatus = st => act(() => api('/alerts/' + d.id, { method: 'PATCH', body: { status: st } }), 'Статус алерта обновлён');
    const skip = new Set(['features', 'models', 'user', 'action', 'session_ids', 'window_from', 'window_to', 'totals']);
    const period = ev.window_from != null;
    const rows = Object.entries(ev).filter(([k, v]) => !skip.has(k) && v != null && v !== '').map(([k, v]) =>
      [h('dt', {}, EVIDENCE[k] || k), h('dd', { class: 'mono' }, Array.isArray(v) ? v.join(', ') : String(v))]);
    return [
      h('div', { class: 'grid g2' },
        card('Что произошло', h('p', { css: { marginTop: 0 } }, d.description),
          h('dl', { class: 'kv' },
            h('dt', {}, 'Субъект'), h('dd', {}, subject(d.subject_type, d.subject_id)),
            h('dt', {}, 'Критичность'), h('dd', {}, badge(d.severity), ' ', h('span', { class: 'muted' }, Math.round(d.points) + ' очков риска')),
            h('dt', {}, 'Время события'), h('dd', {}, fmt(d.event_ts, true)),
            h('dt', {}, 'Обнаружено'), h('dd', {}, fmt(d.created, true) + (d.count > 1 ? (ev.window_from != null ? ' · подтверждений за период: ' : ' · повторов в сессии: ') + d.count : '')),
            h('dt', {}, 'Инцидент'), h('dd', {}, d.incident_id ? h('a', { href: '#/incidents/' + d.incident_id }, '#' + d.incident_id) : '—'),
            h('dt', {}, 'MITRE ATT&CK'), h('dd', {}, mitreChips(d.mitre))),
          h('div', { class: 'row', css: { marginTop: '14px' } },
            d.status === 'new' ? h('button', { class: 'btn', onclick: () => setStatus('ack') }, 'Взять в работу') : null,
            d.status !== 'false_positive' ? h('button', { class: 'btn', onclick: () => setStatus('false_positive') }, 'Ложное срабатывание') : null,
            d.status !== 'closed' ? h('button', { class: 'btn', onclick: () => setStatus('closed') }, 'Закрыть') : null,
            d.status !== 'new' ? h('button', { class: 'btn', onclick: () => setStatus('new') }, 'Вернуть в новые') : null)),
        card('Доказательства', h('dl', { class: 'kv' }, rows),
          ev.models ? [h('h2', { css: { marginTop: '16px' } }, 'Оценки моделей (0–1)'),
            Object.entries(ev.models).map(([k, v]) => h('div', { class: 'devbar' },
              h('span', {}, { iforest: 'Isolation Forest', lof: 'Local Outlier Factor', ocsvm: 'One-Class SVM', ensemble: 'Ансамбль' }[k] || k),
              h('div', { class: 'track' }, h('div', { class: 'fill', css: { width: Math.max(2, v * 100) + '%' } })), h('span', { class: 'v' }, v.toFixed(2))))] : null,
          ev.totals ? [h('h2', { css: { marginTop: '16px' } }, 'Накоплено за период'),
            table(['Показатель', { num: 'Значение' }], Object.entries(ev.totals).map(([k, v]) =>
              h('tr', {}, h('td', {}, k), h('td', { class: 'num' }, Math.round(v * 10) / 10)))),
            h('p', { class: 'muted small' }, 'Период: ' + fmt(ev.window_from) + ' — ' + fmt(ev.window_to) + '. Сессии, по которым уже есть свой алерт, в сумму не входят.')] : null,
          ev.features && ev.features.length ? [h('h2', { css: { marginTop: '16px' } }, 'Главные отклонения от профиля'),
            table(['Признак', { num: 'Наблюдалось' }, { num: 'Обычно' }, { num: 'Отклонение, σ' }], ev.features.map(f => h('tr', {},
              h('td', {}, f.label), h('td', { class: 'num' }, f.observed == null ? '—' : f.observed),
              h('td', { class: 'num' }, f.typical == null ? '—' : f.typical), h('td', { class: 'num' }, f.deviation))))] : null)),
      card(period ? 'Выгрузка и доступ к данным за период' : 'События сессии', eventsTable(d.events.slice().reverse(), d.event_id)),
    ];
  },
};

// --- Инциденты и расследования ---------------------------------------------
views.incidents = {
  title: 'Инциденты', sub: 'Группы алертов по субъектам, чей риск достиг уровня High',
  load: () => api('/incidents'),
  render(list) {
    return card(null, table(['№', 'Уровень', 'Инцидент', 'Субъект', { num: 'Пик риска' }, { num: 'Алертов' }, 'Статус', 'Обновлён'], list.map(i =>
      h('tr', { class: 'click', onclick: () => go('#/incidents/' + i.id) },
        h('td', { class: 'num' }, i.id), h('td', {}, badge(i.severity)), h('td', {}, h('b', {}, i.title)),
        h('td', {}, subject(i.subject_type, i.subject_id)), h('td', { class: 'num' }, Math.round(i.risk_peak)), h('td', { class: 'num' }, i.alerts),
        h('td', {}, plain(STATUS[i.status]), i.case ? h('span', { class: 'sub' }, 'расследование #' + i.case.id) : null),
        h('td', { class: 'nowrap' }, fmt(i.updated)))), 'Инцидентов нет'));
  },
};
function incidentBody(d) {
  return [
    card('Алерты инцидента', alertsTable(d.alerts)),
    card('Хронология событий', eventsTable(d.timeline)),
  ];
}
views.incident = {
  crumb: ['#/incidents', 'Инциденты'],
  load: id => api('/incidents/' + id),
  title: d => d.title, sub: d => 'Инцидент #' + d.id + ' · ' + STATUS[d.status],
  render(d) {
    return [
      h('div', { class: 'grid g2' },
        card('Сводка', h('dl', { class: 'kv' },
          h('dt', {}, 'Субъект'), h('dd', {}, subject(d.subject_type, d.subject_id)),
          h('dt', {}, 'Уровень'), h('dd', {}, badge(d.severity), ' ', h('span', { class: 'muted' }, 'пик риска ' + Math.round(d.risk_peak) + ', сейчас ' + Math.round(d.current.risk))),
          h('dt', {}, 'Открыт'), h('dd', {}, fmt(d.created, true)),
          h('dt', {}, 'Обновлён'), h('dd', {}, fmt(d.updated, true))),
        h('div', { class: 'row', css: { marginTop: '14px' } },
          d.case ? h('a', { class: 'btn primary', href: '#/cases/' + d.case.id }, 'Перейти к расследованию #' + d.case.id)
            : h('button', { class: 'btn primary', onclick: async () => {
              try { const r = await api('/incidents/' + d.id + '/case', { method: 'POST', body: {} }); go('#/cases/' + r.case_id); } catch (e) { toast(e.message, true); }
            } }, 'Открыть расследование'))),
        card('Техники MITRE ATT&CK', mitreChips(d.mitre),
          h('h2', { css: { marginTop: '16px' } }, 'Уведомления'),
          d.notifications.length ? table(['Когда', 'Событие', 'Канал', 'Состояние'], d.notifications.map(n =>
            h('tr', { class: 'click', onclick: () => modal('Текст уведомления', h('pre', { class: 'json' }, n.text)) },
              h('td', { class: 'nowrap' }, fmt(n.created, true)), h('td', {}, n.kind === 'escalated' ? 'эскалация до Critical' : 'инцидент открыт'),
              h('td', {}, { webhook: 'Webhook', telegram: 'Telegram', console: 'только журнал' }[n.channel] || n.channel),
              h('td', {}, { sent: 'доставлено', pending: 'в очереди', failed: 'не доставлено', logged: 'канал не настроен' }[n.status] + (n.error ? ' · ' + n.error : '')))))
            : h('p', { class: 'muted small' }, 'Уведомлений по этому инциденту нет (он возник при наполнении стенда или до включения уведомлений).'),
          h('p', { class: 'muted small' }, state.meta.notify_channels.length
            ? 'Настроенные каналы: ' + state.meta.notify_channels.join(', ') + '.'
            : 'Внешние каналы не настроены: уведомления пишутся только в журнал. Каналы задаются в .env (NOTIFY_WEBHOOK_URL, NOTIFY_TELEGRAM_TOKEN и NOTIFY_TELEGRAM_CHAT).'))),
      ...incidentBody(d),
    ];
  },
};
views.cases = {
  title: 'Расследования', sub: 'Investigation Cases: статус, исполнитель, вердикт',
  load: () => api('/cases'),
  render(list) {
    return card(null, table(['№', 'Расследование', 'Субъект', 'Уровень', 'Статус', 'Вердикт', 'Исполнитель', 'Обновлено'], list.map(c =>
      h('tr', { class: 'click', onclick: () => go('#/cases/' + c.id) },
        h('td', { class: 'num' }, c.id), h('td', {}, h('b', {}, c.title)), h('td', {}, subject(c.subject_type, c.subject_id)),
        h('td', {}, badge(c.severity)), h('td', {}, plain(STATUS[c.status].replace('закрыт', 'закрыто').replace('открыт', 'открыто'))),
        h('td', {}, c.verdict ? state.meta.verdicts[c.verdict] : '—'), h('td', {}, c.assignee || '—'), h('td', { class: 'nowrap' }, fmt(c.updated)))),
      'Расследований нет'));
  },
};
views.case = {
  crumb: ['#/cases', 'Расследования'],
  load: id => api('/cases/' + id),
  title: d => d.title, sub: d => 'Расследование #' + d.id + ' по инциденту #' + d.incident_id,
  render(d) {
    const inc = d.incident, closed = d.status === 'closed';
    const patch = body => act(() => api('/cases/' + d.id, { method: 'PATCH', body }), 'Расследование обновлено');
    const note = h('textarea', { placeholder: 'Что проверено, что выяснилось, какие приняты меры…', maxlength: 4000, 'aria-label': 'Заметка' });
    return [
      h('div', { class: 'grid g2' },
        card('Ход расследования',
          h('dl', { class: 'kv' },
            h('dt', {}, 'Статус'), h('dd', {}, plain({ open: 'открыто', in_progress: 'в работе', closed: 'закрыто' }[d.status]),
              d.verdict ? [' ', h('b', {}, state.meta.verdicts[d.verdict])] : null),
            h('dt', {}, 'Субъект'), h('dd', {}, subject(inc.subject_type, inc.subject_id), ' ', badge(inc.severity)),
            h('dt', {}, 'Исполнитель'), h('dd', {}, d.assignee || '—'),
            h('dt', {}, 'Открыто'), h('dd', {}, fmt(d.created, true)),
            d.closed ? [h('dt', {}, 'Закрыто'), h('dd', {}, fmt(d.closed, true))] : null,
            h('dt', {}, 'MITRE ATT&CK'), h('dd', {}, mitreChips(inc.mitre))),
          h('div', { class: 'row', css: { margin: '14px 0 6px' } },
            !closed && d.assignee !== state.me.username ? h('button', { class: 'btn', onclick: () => patch({ assignee: state.me.username, status: 'in_progress' }) }, 'Взять в работу') : null,
            closed ? h('button', { class: 'btn', onclick: () => patch({ status: 'in_progress' }) }, 'Переоткрыть') : null,
            inc.subject_type === 'user' ? responseButtons(inc.subject_id, d.id) : null),
          closed ? null : [h('h2', { css: { marginTop: '14px' } }, 'Закрыть с вердиктом'),
            h('div', { class: 'row' },
              h('button', { class: 'btn danger', onclick: () => patch({ status: 'closed', verdict: 'true_positive' }) }, 'Подтверждённый инцидент'),
              h('button', { class: 'btn', onclick: () => patch({ status: 'closed', verdict: 'benign' }) }, 'Легитимная активность'),
              h('button', { class: 'btn', onclick: () => patch({ status: 'closed', verdict: 'false_positive' }) }, 'Ложное срабатывание')),
            h('p', { class: 'muted small' }, 'Вердикты «легитимная активность» и «ложное срабатывание» снимают вклад алертов в риск и добавляют новые устройство и сеть в профиль пользователя.')]),
        card('Журнал расследования',
          h('ul', { class: 'notes' }, d.notes.map(n => h('li', {}, h('div', { class: 'meta' }, fmt(n.ts, true) + ' · ' + n.author), h('div', {}, n.text)))),
          note, h('div', { class: 'row', css: { marginTop: '8px' } }, h('button', { class: 'btn primary', onclick: () => {
            if (!note.value.trim()) return;
            act(() => api('/cases/' + d.id + '/notes', { method: 'POST', body: { text: note.value } }), 'Заметка добавлена');
          } }, 'Добавить заметку')))),
      ...incidentBody(inc),
    ];
  },
};

// --- События ---------------------------------------------------------------
views.events = {
  title: 'События', sub: 'Поиск по нормализованной телеметрии (ECS) — threat hunting',
  load: () => {
    const f = state.filters.events, p = new URLSearchParams({ limit: '300' });
    for (const k of ['user', 'action', 'ip', 'q', 'hours']) if (f[k]) p.set(k, f[k]);
    return api('/events?' + p);
  },
  render(list) {
    const f = state.filters.events;
    const field = (label, key, attrs) => h('label', {}, label, h('input', Object.assign({ name: key, value: f[key], maxlength: 100 }, attrs)));
    const action = h('select', { name: 'action' }, h('option', { value: '' }, 'Любое'),
      Object.entries(ACTION).map(([k, v]) => h('option', { value: k, selected: f.action === k }, v)));
    const hours = h('select', { name: 'hours' }, [['1', 'час'], ['24', '24 часа'], ['168', '7 дней'], ['336', '14 дней'], ['', 'всё время']].map(([v, l]) =>
      h('option', { value: v, selected: f.hours === v }, l)));
    const form = h('form', { class: 'filters', onsubmit: e => {
      e.preventDefault();
      for (const el of form.elements) if (el.name) f[el.name] = el.value.trim();
      draw(true);
    } },
    h('label', {}, 'Период', hours), field('Пользователь', 'user', { placeholder: 'логин' }), h('label', {}, 'Действие', action),
    field('IP-адрес', 'ip'), field('Текст в событии', 'q', { placeholder: 'имя файла, устройство…' }),
    h('button', { class: 'btn primary' }, 'Найти'),
    h('button', { class: 'btn', type: 'button', onclick: () => { state.filters.events = { user: '', action: '', ip: '', q: '', hours: '24' }; draw(true); } }, 'Сбросить'));
    return [form, card(null, h('div', { class: 'muted small', css: { marginBottom: '8px' } }, 'Показано событий: ' + list.length + (list.length >= 300 ? ' (первые 300)' : '') + '. Нажмите на строку, чтобы открыть документ ECS. Источник поиска: ' + searchSource() + '.'),
      eventsTable(list))];
  },
};

function searchSource() {
  const se = state.infra && state.infra.search;
  if (!se || se.backend !== 'opensearch') return 'оперативное хранилище (SQLite)';
  return se.healthy ? 'OpenSearch, индексы ' + se.indices : 'оперативное хранилище (OpenSearch недоступен)';
}

// --- Модель и симулятор ----------------------------------------------------
views.model = {
  title: 'Модель и симулятор', sub: 'Параметры детекции, переобучение и демонстрационные сценарии атак',
  load: async () => ({ model: await api('/model'), scenarios: state.meta.demo ? await api('/simulate') : [], users: await api('/users'), sigma: await api('/sigma') }),
  sig: d => ({ model: d.model, n: d.scenarios.length }),
  render(d) {
    const m = d.model, r = state.meta.risk;
    const launch = (name, user) => act(() => api('/simulate/' + name, { method: 'POST', body: { user: user || null } }),
      res => `Сценарий запущен: ${res.events} событий` + (res.users.length ? ` (${res.users.join(', ')})` : '') + '. Следите за разделом «Обзор».');
    const scenarioCard = sc => {
      const pick = h('select', { 'aria-label': 'Учётная запись' }, d.users.map(u => h('option', { value: u.user, selected: u.user === sc.default_user }, `${u.user} — ${ROLE[u.role] || u.role}`)));
      return h('section', { class: 'card scenario' }, h('h3', {}, sc.title), h('p', {}, sc.description),
        h('div', {}, sc.mitre.map(t => h('span', { class: 'chip' }, h('b', {}, t), (state.meta.mitre[t] || {}).name || ''))),
        h('div', { class: 'row' }, pick, h('button', { class: 'btn primary', onclick: () => launch(sc.name, pick.value) }, 'Запустить')));
    };
    return [
      state.meta.demo ? [h('h2', {}, 'Симулятор атак'),
        h('div', { class: 'grid g3' }, d.scenarios.map(scenarioCard),
          h('section', { class: 'card scenario' }, h('h3', {}, 'Обычная активность'),
            h('p', {}, 'Шесть случайных сотрудников работают как обычно. Нужен для сравнения: риск при этом расти не должен.'),
            h('div', { class: 'row' }, h('button', { class: 'btn', onclick: () => launch('normal') }, 'Сгенерировать'))),
          h('section', { class: 'card scenario' }, h('h3', {}, 'Сброс стенда'),
            h('p', {}, 'Удаляет события, алерты, инциденты и расследования, появившиеся после первичного наполнения.'),
            h('div', { class: 'row' }, h('button', { class: 'btn danger', onclick: () => {
              if (confirm('Удалить все данные, появившиеся после наполнения стенда?')) act(() => api('/demo/reset', { method: 'POST', body: {} }), 'Стенд возвращён к исходному состоянию');
            } }, 'Сбросить'))))] : null,
      h('div', { class: 'grid g2' },
        card('ML-ансамбль', m.ready ? [h('dl', { class: 'kv' },
          h('dt', {}, 'Обучена'), h('dd', {}, fmt(m.trained_at)),
          h('dt', {}, 'Обучающих примеров'), h('dd', {}, m.n_samples.toLocaleString('ru-RU') + ' (LOF и OCSVM — ' + m.n_distance_samples.toLocaleString('ru-RU') + ' уникальных)'),
          h('dt', {}, 'Профилей'), h('dd', {}, m.profiles + ' индивидуальных, ' + m.peer_profiles + ' групповых (по отделам)'),
          h('dt', {}, 'Окно обучения'), h('dd', {}, m.baseline_days + ' суток'),
          h('dt', {}, 'Модели и веса'), h('dd', {}, Object.entries(m.models).map(([k, v]) => v + ' × ' + m.weights[k]).join(' · ')),
          h('dt', {}, 'Порог алерта'), h('dd', {}, m.threshold + ' (0,5 соответствует квантилю ' + m.calibration_quantile + '% обучающей выборки)')),
        h('div', { class: 'row', css: { marginTop: '14px' } }, h('button', { class: 'btn', onclick: e => {
          e.target.disabled = true;
          act(() => api('/model/retrain', { method: 'POST', body: {} }), res => `Модель переобучена: ${res.samples} примеров, ${res.users} профилей`);
        } }, 'Пересчитать профили и переобучить'))] : h('div', { class: 'empty' }, 'Модель не обучена. Запустите scripts/seed.py.')),
        card('Риск-скоринг',
          h('p', { css: { marginTop: 0 } }, 'Каждый активный алерт вносит очки риска; вклад затухает со временем, сумма переводится в шкалу 0–100.'),
          h('code', { class: 'formula' }, `S = Σ очки · 0.5^(возраст / ${r.half_life_hours} ч)`), h('code', { class: 'formula' }, `риск = 100 · (1 − e^(−S / ${r.saturation}))`),
          h('div', { class: 'row' }, badge('low', '0–30 Low'), badge('medium', '31–60 Medium'), badge('high', '61–80 High'), badge('critical', '81–100 Critical')),
          h('p', { class: 'muted small' }, `Инцидент открывается при риске ≥ ${r.incident_threshold}, расследование создаётся автоматически при риске ≥ ${r.case_threshold}.`))),
      m.ready ? card('Признаки модели', table(['Признак', 'Смысл'], m.features.map(f => h('tr', {}, h('td', { class: 'mono' }, f),
        h('td', {}, m.feature_labels[f] + (f.startsWith('z_') ? ' — z-оценка относительно профиля пользователя' : ' — редкость значения в профиле (0…1)')))))) : null,
      card('Индикаторы, их вес и правила Sigma',
        h('p', { class: 'muted small', css: { marginTop: 0 } }, `В формат Sigma выгружено ${d.sigma.filter(i => i.exported).length} индикаторов из ${d.sigma.length} — их можно перенести в SIEM. «Статическая часть» означает, что в правило вошёл только абсолютный порог: сравнение с личным профилем пользователя в Sigma не выражается и остаётся в UEBA. Файлы правил — в каталоге sigma/ проекта.`),
        table(['Индикатор', { num: 'Очки риска' }, 'MITRE ATT&CK', 'Правило Sigma'], d.sigma.map(i =>
          h('tr', {}, h('td', {}, i.title), h('td', { class: 'num' }, i.points), h('td', { class: 'small' }, i.mitre.join(', ') || '—'),
            h('td', { class: 'small' }, i.exported
              ? h('button', { class: 'btn', onclick: () => modal(i.sigma_title, h('div', {},
                h('p', { class: 'muted small', css: { marginTop: 0 } }, `Файл sigma/${i.file} · ${i.kind === 'correlation' ? 'корреляция' : 'правило по событию'} · соответствие: ${i.fidelity_title} · уровень ${i.level}`),
                h('pre', { class: 'json' }, i.yaml))) }, i.fidelity_title)
              : h('span', { class: 'muted' }, 'нет: ' + i.reason)))))),
    ];
  },
};

// --- Маршрутизация и обновление --------------------------------------------
const DETAIL = { users: 'user', alerts: 'alert', incidents: 'incident', cases: 'case' };
function parseRoute() {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  const section = views[parts[0]] ? parts[0] : 'overview';
  const id = parts[1] ? decodeURIComponent(parts[1]) : null;
  return { section, name: id && DETAIL[section] ? DETAIL[section] : section, id };
}
async function draw(force) {
  if (!state.me) return;
  // Переход во время фонового обновления не теряется: он выполнится сразу после него.
  if (state.drawing) { if (force) state.pending = true; return; }
  const { section, name, id } = parseRoute();
  const view = views[name];
  state.drawing = true;
  try {
    const data = await view.load(id);
    const sig = JSON.stringify(view.sig ? view.sig(data) : data);
    const key = name + ':' + id;
    if (!force && key === state.view && sig === state.sig) return;
    const content = document.getElementById('content');
    if (!content) return;
    const fresh = key !== state.view;
    state.view = key; state.sig = sig;
    Tip.hide();
    document.querySelectorAll('[data-nav]').forEach(a => a.classList.toggle('on', a.dataset.nav === section));
    document.getElementById('title').textContent = typeof view.title === 'function' ? view.title(data) : view.title;
    document.getElementById('sub').textContent = typeof view.sub === 'function' ? view.sub(data) : (view.sub || '');
    document.getElementById('crumb').replaceChildren(view.crumb ? h('a', { class: 'crumb', href: view.crumb[0] }, '← ' + view.crumb[1]) : '');
    document.title = document.getElementById('title').textContent + ' — Baqylau UEBA';
    const y = window.scrollY;
    content.replaceChildren(...[view.render(data)].flat(Infinity).filter(Boolean));
    window.scrollTo(0, fresh ? 0 : y);
  } catch (e) {
    if (state.me && force) document.getElementById('content').replaceChildren(h('div', { class: 'card empty' }, 'Не удалось загрузить данные: ' + e.message));
  } finally {
    state.drawing = false;
    if (state.pending) { state.pending = false; draw(true); }
  }
}
let timer = null;
function stopPolling() { clearInterval(timer); timer = null; }
function tick() {
  if (document.hidden || document.querySelector('.modal-back')) return;
  pollStatus();
  const el = document.activeElement;
  if (el && ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName)) return;
  draw(false);
}
async function start() {
  state.meta = await api('/meta');
  try { state.model = await api('/model'); } catch (e) { state.model = null; }
  renderShell();
  state.view = null;
  await draw(true);
  pollStatus();
  stopPolling();
  timer = setInterval(tick, 3000);
}
window.addEventListener('hashchange', () => draw(true));
(async function init() {
  try { const t = localStorage.getItem('theme'); if (t) document.documentElement.dataset.theme = t; } catch (e) { /* хранилище недоступно */ }
  try { state.me = await api('/auth/me', { quiet: true }); await start(); }
  catch (e) { renderLogin(); }
})();
