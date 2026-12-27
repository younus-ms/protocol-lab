// ==========================================================================
// مختبر البروتوكولات — المحرّك (١): الأساس
// هذا الملف مسؤول عن أربعة أشياء فقط:
//   ١) تسجيل المحطات: كل محطة ملف مستقل بينادي LAB.define({...}).
//   ٢) اللغة: عربي/إنجليزي، والاختيار يُحفظ كافتراضي على جهاز المستخدم.
//   ٣) التنقّل: الصفحة الرئيسية والفهرس والمحطات عبر الـ hash (#/s7).
//   ٤) الهيكل الثابت لصفحة المحطة وكائن api الذي تستخدمه المحطة.
// لا مكتبات ولا شبكة: JavaScript عادي فقط، حتى يعمل الملف offline.
// ==========================================================================
(function () {
  'use strict';

  var LAB = (window.LAB = window.LAB || { stations: [] });
  LAB.define = function (s) { LAB.stations.push(s); };
  LAB.version = '1.0.0';
  LAB.appName = { ar: 'مختبر البروتوكولات', en: 'Protocol Lab' };
  LAB.appSub = { ar: 'مئة بروتوكول · رسالة بايت بايت', en: 'A HUNDRED PROTOCOLS · BYTE BY BYTE' };

  /* ---------------- اللغة ---------------- */
  var LS_LANG = 'plab.lang';
  var DEFAULT_LANG = 'ar';
  // الأولوية: ?lang=ar|en في العنوان (مفيد للعرض على بروجكتور)،
  // ثم الاختيار المحفوظ على الجهاز، ثم العربية.
  LAB.lang = (function () {
    try {
      var forced = new URLSearchParams(location.search).get('lang');
      if (forced === 'ar' || forced === 'en') return forced;
    } catch (e) {}
    try { return localStorage.getItem(LS_LANG) || DEFAULT_LANG; } catch (e) { return DEFAULT_LANG; }
  })();
  LAB.t = function (ar, en) { return LAB.lang === 'ar' ? ar : en; };
  // كل نص في المحطات يُكتب {ar, en} ويُقرأ عبر pick، فلا يتكرر منطق اللغة.
  LAB.pick = function (o) {
    if (o == null) return '';
    if (typeof o === 'string') return o;
    return o[LAB.lang] != null ? o[LAB.lang] : (o.en != null ? o.en : '');
  };

  /* ---------------- أدوات أرقام ---------------- */
  LAB.fmt = function (v, d) {
    if (v == null || v === '' || isNaN(v)) return '—';
    var n = Number(v);
    var s = (d == null) ? String(n) : n.toFixed(d);
    return s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  };
  // بايت بصيغة ست عشرية بحرفين: 0x0f
  LAB.hx = function (n, w) {
    var s = (n >>> 0).toString(16).toUpperCase();
    w = w || 2;
    while (s.length < w) s = '0' + s;
    return s;
  };
  // بايتات بصيغة ثنائية لعرض البتات: 01001000
  LAB.bin = function (n, w) {
    var s = (n >>> 0).toString(2);
    w = w || 8;
    while (s.length < w) s = '0' + s;
    return s.slice(-w);
  };
  // تحويل نص فيه بايتات ست عشرية إلى مصفوفة أرقام: "45 00 00 3c" → [69,0,0,60]
  LAB.bytes = function (str) {
    var out = [];
    String(str).replace(/0x/gi, ' ').replace(/[^0-9a-fA-F]/g, ' ').split(/\s+/).forEach(function (h) {
      if (h.length) out.push(parseInt(h.length > 2 ? h.slice(-2) : h, 16) & 255);
    });
    return out;
  };

  /* ---------------- أيقونات SVG مضمّنة ---------------- */
  var ICON = {
    spark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18h6M10 21h4"/><path d="M12 3a6 6 0 0 0-3.5 10.9c.6.5.9 1.1.9 1.8V17h5.2v-1.3c0-.7.3-1.3.9-1.8A6 6 0 0 0 12 3z"/></svg>',
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 18l-6-6 6-6"/></svg>',
    next: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 6l6 6-6 6"/></svg>',
    grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/></svg>',
    wire: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 7h18M3 12h18M3 17h18"/><circle cx="7" cy="7" r="1.6"/><circle cx="15" cy="12" r="1.6"/><circle cx="10" cy="17" r="1.6"/></svg>'
  };
  LAB.ICON = ICON;

  /* ---------------- التصنيفات ---------------- */
  // تسعة تصنيفات تغطي المئة محطة. الفهرس يستخدمها للفلترة والعرض.
  LAB.CATS = [
    { id: 'transport',  ar: 'النقل',              en: 'Transport',        color: '#37d6c2' },
    { id: 'web',        ar: 'الويب',              en: 'Web',              color: '#4aa8e0' },
    { id: 'naming',     ar: 'الأسماء والإعداد',   en: 'Naming & config',  color: '#f7b23f' },
    { id: 'security',   ar: 'الأمان والتشفير',    en: 'Security',         color: '#9a8cf8' },
    { id: 'routing',    ar: 'التوجيه',            en: 'Routing',          color: '#5bd97a' },
    { id: 'identity',   ar: 'الهوية والتحقق',     en: 'Identity & AAA',   color: '#ef6472' },
    { id: 'messaging',  ar: 'المراسلة وإنترنت الأشياء', en: 'Messaging & IoT', color: '#e08bd0' },
    { id: 'telemetry',  ar: 'القياس والسجلات',    en: 'Telemetry & logs', color: '#8fb3c9' },
    { id: 'foundation', ar: 'الأساسات',           en: 'Foundations',      color: '#c9a227' }
  ];
  LAB.cat = function (id) {
    for (var i = 0; i < LAB.CATS.length; i++) if (LAB.CATS[i].id === id) return LAB.CATS[i];
    return { id: id || '', ar: '', en: '', color: '#93a6c0' };
  };

  /* ---------------- أدوات DOM صغيرة ---------------- */
  function el(tag, cls, html) {
    var d = document.createElement(tag);
    if (cls) d.className = cls;
    if (html != null) d.innerHTML = html;
    return d;
  }
  LAB.el = el;

  /* ---------------- تنظيف الانتقالات ---------------- */
  var app = document.getElementById('app');
  var rafId = null;
  var cleanupFns = [];
  var stageRefs = [];

  // قبل الانتقال لمحطة أخرى: إيقاف حلقة الرسم، فصل مراقب الحجم،
  // وتنفيذ أي تنظيف سجّلته المحطة. بدون كده تفضل حلقات تعمل في الخلفية.
  function stopAll() {
    if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
    stageRefs.forEach(function (fn) { try { fn(); } catch (e) {} });
    stageRefs = [];
    cleanupFns.forEach(function (fn) { try { fn(); } catch (e) {} });
    cleanupFns = [];
  }

  /* ---------------- مكوّنات التحكم ---------------- */
  function ctl(panel, label) {
    var d = el('div', 'ctl');
    d.innerHTML = '<div class="ctl-head"><span class="ctl-label"></span><span class="ctl-val"></span></div>';
    d.querySelector('.ctl-label').textContent = LAB.pick(label);
    panel.appendChild(d);
    return d;
  }

  var ui = {
    // منزلق: يبني عنوان + قيمة حالية + شريط سحب، وينادي oninput مع كل حركة.
    slider: function (panel, o) {
      var d = ctl(panel, o.label);
      var valEl = d.querySelector('.ctl-val');
      var inp = el('input', 'range');
      inp.type = 'range';
      inp.min = o.min; inp.max = o.max; inp.step = o.step == null ? 1 : o.step;
      inp.value = o.value;
      d.appendChild(inp);
      var fmt = o.format || function (v) { return LAB.fmt(v, o.digits); };
      function show() { valEl.textContent = fmt(Number(inp.value)); }
      inp.addEventListener('input', function () { show(); if (o.oninput) o.oninput(Number(inp.value)); });
      show();
      return { input: inp, set: function (v) { inp.value = v; show(); }, get value() { return Number(inp.value); } };
    },
    // أزرار اختيار: خيار واحد ظاهر كمفعّل. تُستخدم للاختيار بين وضعين أو ثلاثة.
    segmented: function (panel, o) {
      var d = ctl(panel, o.label);
      var valEl = d.querySelector('.ctl-val');
      var row = el('div', 'seg');
      d.appendChild(row);
      var btns = o.options.map(function (op) {
        var b = el('button', 'segbtn');
        b.textContent = LAB.pick(op.label);
        b.addEventListener('click', function () {
          btns.forEach(function (x) { x.classList.remove('on'); });
          b.classList.add('on');
          valEl.textContent = LAB.pick(op.label);
          if (o.onchange) o.onchange(op.value);
        });
        row.appendChild(b);
        return b;
      });
      var idx = o.options.map(function (x) { return x.value; }).indexOf(o.value);
      if (idx >= 0) { btns[idx].classList.add('on'); valEl.textContent = LAB.pick(o.options[idx].label); }
      return {
        select: function (v) {
          var i = o.options.map(function (x) { return x.value; }).indexOf(v);
          btns.forEach(function (x) { x.classList.remove('on'); });
          if (i >= 0) { btns[i].classList.add('on'); valEl.textContent = LAB.pick(o.options[i].label); }
        }
      };
    },
    // مفتاح تشغيل/إيقاف لخيار واحد (مثل "فقد الحزمة").
    toggle: function (panel, o) {
      var d = ctl(panel, o.label);
      var state = !!o.value;
      var b = el('button', 'btn ghost');
      var onLabel = LAB.pick(o.onLabel || { ar: 'مفعّل', en: 'on' });
      var offLabel = LAB.pick(o.offLabel || { ar: 'مقفول', en: 'off' });
      function paint() { b.textContent = state ? onLabel : offLabel; b.classList.toggle('alt', state); }
      b.addEventListener('click', function () { state = !state; paint(); if (o.onchange) o.onchange(state); });
      d.appendChild(b);
      paint();
      return { get value() { return state; }, set: function (v) { state = !!v; paint(); } };
    },
    // زر إجراء واحد داخل لوحة التحكم.
    button: function (panel, o) {
      var b = el('button', 'btn ' + (o.kind || ''));
      b.textContent = LAB.pick(o.label);
      if (o.wide) b.classList.add('wide');
      b.addEventListener('click', function () { if (o.onclick) o.onclick(b); });
      if (o.host) o.host.appendChild(b); else panel.appendChild(b);
      return { el: b, setLabel: function (t) { b.textContent = LAB.pick(t); }, disable: function (v) { b.disabled = !!v; } };
    },
    // شبكة أزرار الإجراءات (السيراريو): تُبنى معًا لتبقى في عمودين.
    actions: function (panel, items) {
      var box = el('div', 'acts');
      panel.appendChild(box);
      return items.map(function (it) {
        var b = el('button', 'btn ' + (it.kind || '') + (it.wide ? ' wide' : ''));
        b.textContent = LAB.pick(it.label);
        b.addEventListener('click', function () { if (it.onclick) it.onclick(b); });
        box.appendChild(b);
        return { el: b, disable: function (v) { b.disabled = !!v; }, setLabel: function (t) { b.textContent = LAB.pick(t); } };
      });
    },
    // صف معلومة (اسم: قيمة) يتحدّث مع كل خطوة.
    kv: function (host, label, value) {
      var d = el('div', 'kv');
      d.innerHTML = '<span></span><b></b>';
      d.querySelector('span').textContent = LAB.pick(label);
      d.querySelector('b').textContent = value == null ? '—' : value;
      host.appendChild(d);
      return { set: function (v) { d.querySelector('b').textContent = v == null ? '—' : v; } };
    },
    label: function (host, text) {
      var d = el('div', 'ctl-label');
      d.style.margin = '10px 0 6px';
      d.textContent = LAB.pick(text);
      host.appendChild(d);
      return d;
    }
  };
  LAB.ui = ui;

  /* ---------------- بطاقة رقم (metric) ---------------- */
  function makeMetric(host, o) {
    var tile = el('div', 'metric');
    tile.innerHTML = '<div class="m-val"><span class="m-num">—</span><span class="m-unit"></span></div><div class="m-lab"></div>';
    host.appendChild(tile);
    var numEl = tile.querySelector('.m-num');
    var unitEl = tile.querySelector('.m-unit');
    tile.querySelector('.m-lab').textContent = LAB.pick(o.label);
    if (o.unit) unitEl.textContent = LAB.pick(o.unit);
    return {
      el: tile,
      // القيمة تُغلَّف بمحرفَي LRI/PDI حتى يظهر الرقم والوحدة بترتيب صحيح داخل RTL.
      set: function (v, unit) {
        numEl.textContent = '\u2066' + v + '\u2069';
        if (unit != null) unitEl.textContent = unit;
      },
      tone: function (c) { numEl.style.color = c || ''; }
    };
  }

  /* ---------------- الهيكل العام ---------------- */
  function headerHTML() {
    return '<header class="topbar"><div class="wrap topbar-in">' +
      '<a class="brand" href="#/" style="color:inherit"><span class="dot"></span>' +
      '<span><span class="bt">' + LAB.pick(LAB.appName) + '</span>' +
      '<span class="bs">' + LAB.pick(LAB.appSub) + '</span></span></a>' +
      '<span class="spacer"></span>' +
      '<div class="langswitch">' +
      '<button data-lang="ar" class="' + (LAB.lang === 'ar' ? 'on' : '') + '">عربي</button>' +
      '<button data-lang="en" class="' + (LAB.lang === 'en' ? 'on' : '') + '">EN</button>' +
      '</div></div></header>';
  }

  var indexFilter = { q: '', cat: '' };

  function cardHTML(s) {
    var c = LAB.cat(s.category);
    return '<a class="fact-card" href="#/s' + s.num + '" data-cat="' + (s.category || '') + '">' +
      '<div class="fc-top"><span class="fc-num">' + (s.num < 10 ? '0' + s.num : s.num) + '</span>' +
      '<span class="fc-icon" style="color:' + c.color + ';background:' + c.color + '18;border-color:' + c.color + '38">' + (s.icon || ICON.wire) + '</span></div>' +
      '<h3>' + LAB.pick(s.title) + '</h3>' +
      '<p>' + LAB.pick(s.card) + '</p>' +
      '<span class="go"><span class="dot" style="background:' + c.color + '"></span>' + LAB.pick(c) + ' ' + ICON.next + '</span></a>';
  }

  function applyFilter() {
    var q = (indexFilter.q || '').trim().toLowerCase();
    var cat = indexFilter.cat || '';
    var shown = 0;
    var cards = app.querySelectorAll('.fact-card');
    for (var i = 0; i < cards.length; i++) {
      var elc = cards[i];
      var okCat = !cat || elc.getAttribute('data-cat') === cat;
      var okQ = !q || (elc.getAttribute('data-search') || '').indexOf(q) >= 0;
      var vis = okCat && okQ;
      elc.style.display = vis ? '' : 'none';
      if (vis) shown++;
    }
    var counter = document.getElementById('idxCount');
    if (counter) counter.textContent = shown + ' / ' + LAB.stations.length;
    var empty = document.getElementById('idxEmpty');
    if (empty) empty.style.display = shown ? 'none' : '';
  }

  function homeHTML() {
    var list = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; });
    var cards = list.map(function (s) {
      var html = cardHTML(s);
      var search = (LAB.pick(s.title) + ' ' + LAB.pick(s.card) + ' ' + (s.title.en || '') + ' ' + (s.title.ar || '') + ' ' + (s.rfcLabel || '')).toLowerCase();
      return html.replace('<a class="fact-card"', '<a data-search="' + search.replace(/"/g, '&quot;') + '" class="fact-card"');
    }).join('');

    var chips = '<button class="chip' + (indexFilter.cat ? '' : ' on') + '" data-cat="">' + LAB.t('الكل', 'All') + '</button>' +
      LAB.CATS.map(function (c) {
        return '<button class="chip' + (indexFilter.cat === c.id ? ' on' : '') + '" data-cat="' + c.id + '" style="--c:' + c.color + '">' + LAB.pick(c) + '</button>';
      }).join('');

    return '<main class="wrap">' +
      '<section class="hero">' +
      '<span class="kicker">' + LAB.t('١٠٠ محطة · محاكاة بروتوكولات', '100 STATIONS · PROTOCOL SIMULATION') + '</span>' +
      '<h1>' + LAB.t('البروتوكولات… <em>بايت بايت</em>', 'Protocols… <em>byte by byte</em>') + '</h1>' +
      '<p class="lead">' + LAB.t(
        'كل محطة بروتوكول واحد: تبعت الرسالة، تشوف كل حقل في الهيدر بايت بايت وبتة بتة، وتشوف آلة الحالة بتتحرك قدامك — من SYN إلى ESTABLISHED، ومن ESTABLISHED إلى TIME_WAIT. كل رقم وحقل وتوقيت هنا من الـ RFC نفسه، ومكتوب في المصادر أي حاجة اتسهّلت.',
        'Each station takes one protocol: you send the message, see every header field byte by byte and bit by bit, and watch the state machine move, from SYN to ESTABLISHED, from ESTABLISHED to TIME_WAIT. Every field, flag and timer follows the RFC, and SOURCES.md records what was simplified.') + '</p>' +
      '</section>' +
      '<section class="idxbar">' +
      '<input id="idxSearch" class="search" type="search" placeholder="' + LAB.t('ابحث: TCP، DNS، TLS…', 'Search: TCP, DNS, TLS…') + '" value="' + (indexFilter.q || '').replace(/"/g, '&quot;') + '">' +
      '<div class="chips">' + chips + '</div>' +
      '<div class="idxcount" id="idxCount">' + LAB.stations.length + ' / ' + LAB.stations.length + '</div>' +
      '</section>' +
      '<section class="grid">' + cards + '</section>' +
      '<p class="idxempty" id="idxEmpty" style="display:none">' + LAB.t('مفيش محطة بالاسم ده. جرّب كلمة تانية.', 'No station matches that. Try another word.') + '</p>' +
      '<footer class="footer"><div class="cols"><span><b>' + LAB.pick(LAB.appName) + '</b> — ' +
      LAB.t('أداة تدريس، مش بديل عن الـ RFC.', 'a teaching tool, not a replacement for the RFC.') + '</span>' +
      '<span>' + LAB.t('كل الحقول والتوقيتات من الـ RFC · الرسومات توضيحية', 'fields and timers from the RFCs · drawings are schematics') + '</span></div></footer>' +
      '</main>';
  }

  function bindIndex() {
    var input = document.getElementById('idxSearch');
    if (input) {
      input.addEventListener('input', function () { indexFilter.q = input.value; applyFilter(); });
      input.addEventListener('keydown', function (e) { if (e.key === 'Escape') { input.value = ''; indexFilter.q = ''; applyFilter(); } });
    }
    app.querySelectorAll('.chip').forEach(function (b) {
      b.addEventListener('click', function () {
        indexFilter.cat = b.getAttribute('data-cat');
        app.querySelectorAll('.chip').forEach(function (x) { x.classList.remove('on'); });
        b.classList.add('on');
        applyFilter();
      });
    });
    applyFilter();
  }

  function byNum(n) {
    for (var i = 0; i < LAB.stations.length; i++) if (LAB.stations[i].num === n) return LAB.stations[i];
    return null;
  }

  /* ---------------- صفحة المحطة ---------------- */
  // الهيكل الثابت: عنوان، جملة، عمود الرسالة (wire + stage + log)،
  // عمود التحكم، الخلاصة، سطر المصادر، وأزرار التنقّل.
  function stationHTML(num) {
    var s = byNum(num);
    if (!s) return '';
    var total = LAB.stations.length;
    var rail = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; }).map(function (x) {
      return '<a href="#/s' + x.num + '" class="' + (x.num === num ? 'on' : '') + '" title="' + LAB.pick(x.title) + '">' + x.num + '</a>';
    }).join('');
    var c = LAB.cat(s.category);
    return '<div class="wrap"><nav class="rail">' + rail + '</nav></div>' +
      '<main class="wrap station">' +
      '<div class="eyebrow"><span>' + LAB.t('المحطة', 'STATION') + ' ' + num + ' / ' + total + '</span>' +
      '<span class="pill" style="background:' + c.color + '18;border-color:' + c.color + '55;color:' + c.color + '">' + LAB.pick(c) + '</span>' +
      (s.rfcLabel ? '<span class="pill" style="background:rgba(247,178,63,.10);border-color:rgba(247,178,63,.35);color:#f7b23f">' + s.rfcLabel + '</span>' : '') +
      '<span>' + LAB.pick(s.subtitle || { ar: '', en: '' }) + '</span></div>' +
      '<h1>' + LAB.pick(s.title) + '</h1>' +
      '<p class="fact">' + LAB.pick(s.fact) + '</p>' +
      '<div class="station-grid">' +
      '<div class="stack">' +
      '<section class="card" data-slot="wire"></section>' +
      '<section class="card" data-slot="stage"></section>' +
      '<section class="card" data-slot="extra"></section>' +
      '<section class="card" data-slot="log"></section>' +
      '<div class="metrics"></div>' +
      '</div>' +
      '<aside class="card controls"><h2>' + LAB.t('لوحة التحكم', 'CONTROLS') + '</h2><div class="panel"></div>' +
      '<div class="hint">' + LAB.pick(s.tryThis || { ar: '', en: '' }) + '</div></aside>' +
      '</div>' +
      '<div class="takeaway"><div class="tk">' + ICON.spark + '</div><div class="tx"></div></div>' +
      '<div class="station-foot">' +
      '<span>' + LAB.t('المصدر', 'Source') + ': ' + (s.sourceUrl ? '<a href="' + s.sourceUrl + '" target="_blank" rel="noopener">' + (s.sourceLabel || s.sourceUrl) + '</a>' : (s.sourceLabel || '')) + '</span>' +
      '<span>' + LAB.t('الحقول والتوقيتات من الـ RFC · الرسم توضيحي', 'fields and timers from the RFC · drawing is a schematic') + '</span>' +
      '</div>' +
      '<div class="navrow">' +
      '<button class="navbtn" id="prevBtn"' + (num <= 1 ? ' disabled' : '') + '>' + ICON.back + LAB.t('المحطة السابقة', 'Previous') + '</button>' +
      '<button class="navbtn" id="allBtn">' + ICON.grid + LAB.t('كل المحطات', 'All stations') + '</button>' +
      '<button class="navbtn" id="nextBtn"' + (num >= total ? ' disabled' : '') + '>' + LAB.t('المحطة التالية', 'Next') + ICON.next + '</button>' +
      '</div></main>';
  }

  // تشغيل المحطة: بناء كائن api ثم نداء s.init(api).
  // أي خطأ داخل محطة يظهر في مكانها فقط ولا يُسقط التطبيق كله.
  function initStation(num) {
    var s = byNum(num);
    var slots = {
      wire: app.querySelector('[data-slot="wire"]'),
      stage: app.querySelector('[data-slot="stage"]'),
      extra: app.querySelector('[data-slot="extra"]'),
      log: app.querySelector('[data-slot="log"]')
    };
    var panelEl = app.querySelector('.panel');
    var metricsEl = app.querySelector('.metrics');
    var takeEl = app.querySelector('.takeaway .tx');

    // بطاقة بعنوان ووسم RFC: تُستخدم لتغليف أي أداة (wire, stage, log).
    function card(slot, title, tag) {
      var host = slots[slot];
      if (!host) return el('div');
      host.innerHTML = '';
      var h = el('div', 'card-h');
      h.innerHTML = '<span></span>' + (tag ? '<span class="tag rfc">' + tag + '</span>' : '');
      h.querySelector('span').textContent = LAB.pick(title || { ar: '', en: '' });
      host.appendChild(h);
      var body = el('div', 'card-b');
      host.appendChild(body);
      host.style.display = '';
      return body;
    }
    // إخفاء بطاقة فارغة بعد تهيئة المحطة (مثل بطاقة السجل لو المحطة مش بتستخدمه).
    function hideEmpty() {
      Object.keys(slots).forEach(function (k) {
        var host = slots[k];
        if (host && !host.textContent.trim()) host.style.display = 'none';
      });
    }

    var api = {
      t: LAB.t, pick: LAB.pick, fmt: LAB.fmt, hx: LAB.hx, bin: LAB.bin, bytes: LAB.bytes,
      lang: LAB.lang, num: num, station: s, ui: ui, el: el, panel: panelEl,
      card: card,
      metric: function (o) { return makeMetric(metricsEl, o); },
      setTakeaway: function (html) { takeEl.innerHTML = html; },
      anim: function (fn) {
        if (rafId) cancelAnimationFrame(rafId);
        var last = 0;
        function step(ts) {
          var dt = last ? Math.min(0.05, (ts - last) / 1000) : 0.016;
          last = ts;
          try { fn(dt, ts / 1000); } catch (e) { console.error(e); cancelAnimationFrame(rafId); return; }
          rafId = requestAnimationFrame(step);
        }
        rafId = requestAnimationFrame(step);
      },
      stopAnim: function () { if (rafId) { cancelAnimationFrame(rafId); rafId = null; } },
      onCleanup: function (fn) { cleanupFns.push(fn); }
    };
    try {
      s.init(api);
      hideEmpty();
    } catch (err) {
      console.error('station init failed', err);
      slots.stage.innerHTML = '<div style="padding:32px;color:#ef6472;font-size:14px">' +
        LAB.t('المحطة لم تُحمّل. افتح الـ console.', 'Station failed to load. Check the console.') +
        '<div style="margin-top:8px;font-size:11px;color:#93a6c0;direction:ltr">' +
        String(err && err.message ? err.message : err) + '</div></div>';
    }
  }

  /* ---------------- التوجيه ---------------- */
  function render() {
    stopAll();
    var m = /^#\/s(\d+)$/.exec(location.hash || '');
    var num = m ? Number(m[1]) : 0;
    document.documentElement.lang = LAB.lang;
    document.documentElement.dir = LAB.lang === 'ar' ? 'rtl' : 'ltr';
    app.innerHTML = headerHTML() + (num ? stationHTML(num) : homeHTML());

    app.querySelectorAll('.langswitch button').forEach(function (b) {
      b.addEventListener('click', function () {
        var l = b.getAttribute('data-lang');
        if (l === LAB.lang) return;
        LAB.lang = l;
        try { localStorage.setItem(LS_LANG, l); } catch (e) {}
        render();
      });
    });

    if (num) {
      var s = byNum(num);
      document.title = (s ? LAB.pick(s.title) : '') + ' · ' + LAB.pick(LAB.appName);
      initStation(num);
      // ?play=N : للعرض والاختبار الآلي — ينفّذ أول N خطوة من سيراريو المحطة
      // (كل ضغطة على أول زر إجراء متاح). مفيد للقطات الشاشة والمراجعة البصرية.
      try {
        var play = Number(new URLSearchParams(location.search).get('play') || 0);
        for (var pi = 0; pi < play; pi++) {
          (function () {
            setTimeout(function () {
              var btns = Array.prototype.slice.call(app.querySelectorAll('.panel .btn'));
              for (var k = 0; k < btns.length; k++) {
                if (!btns[k].disabled && btns[k].classList.contains('btn') && !btns[k].dataset.toggle) { btns[k].click(); break; }
              }
            }, 140 * (pi + 1));
          })();
        }
      } catch (e) {}
      var railEl = app.querySelector('.rail');
      var onEl = app.querySelector('.rail a.on');
      if (railEl && onEl) { try { onEl.scrollIntoView({ inline: 'center', block: 'nearest' }); } catch (e) {} }
      var prev = document.getElementById('prevBtn');
      var next = document.getElementById('nextBtn');
      var all = document.getElementById('allBtn');
      if (prev) prev.addEventListener('click', function () { location.hash = '#/s' + (num - 1); });
      if (next) next.addEventListener('click', function () { location.hash = '#/s' + (num + 1); });
      if (all) all.addEventListener('click', function () { location.hash = '#/'; });
    } else {
      document.title = LAB.pick(LAB.appName);
      bindIndex();
    }
    window.scrollTo(0, 0);
  }

  window.addEventListener('hashchange', render);
  // لوحة المفاتيح: يمين/شمال للتنقّل بين المحطات داخل صفحة المحطة.
  window.addEventListener('keydown', function (e) {
    var m = /^#\/s(\d+)$/.exec(location.hash || '');
    if (!m) return;
    var n = Number(m[1]);
    if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
    if (e.key === 'ArrowRight') location.hash = '#/s' + Math.max(1, n - 1);
    if (e.key === 'ArrowLeft') location.hash = '#/s' + Math.min(LAB.stations.length, n + 1);
  });

  LAB.start = function () { render(); };
})();
