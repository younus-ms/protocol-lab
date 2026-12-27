// ==========================================================================
// مختبر البروتوكولات — المحرّك (٦): خريطة الهيدر
// شريط أفقي بعرض كل حقل بنسبة عدد بتاته، زي رسم الهيدر في كتب الـ RFC.
// يُستخدم في محطات الهيدرات (TCP، IPv4، IPv6، Ethernet، QUIC، TLS…)
// عشان الطالب يشوف التقسيم مرة واحدة قبل ما يقرأ البايتات.
// ==========================================================================
(function () {
  'use strict';
  var LAB = window.LAB;
  var TONES = ['#37d6c2', '#f7b23f', '#9a8cf8', '#5bd97a', '#4aa8e0', '#ef6472', '#e08bd0', '#c9a227', '#8fb3c9', '#a3d977'];

  LAB.fieldmap = function (host, spec) {
    spec = spec || {};
    var wrap = LAB.el('div');
    wrap.style.direction = 'ltr';
    var bar = LAB.el('div');
    bar.style.cssText = 'display:flex;gap:2px;min-height:46px;border-radius:10px;overflow:hidden;border:1px solid var(--line)';
    var legend = LAB.el('div');
    legend.style.cssText = 'display:flex;flex-wrap:wrap;gap:10px;margin-top:8px;font-size:11px;color:#93a6c0;direction:ltr';
    wrap.appendChild(bar);
    wrap.appendChild(legend);
    host.appendChild(wrap);
    var fields = spec.fields || [];
    var sel = null;
    var onSelect = spec.onSelect;

    function draw() {
      bar.innerHTML = '';
      legend.innerHTML = '';
      var total = 0;
      fields.forEach(function (f) { total += f.bits; });
      fields.forEach(function (f, i) {
        var col = TONES[i % TONES.length];
        var d = LAB.el('div');
        var pct = (f.bits / total) * 100;
        d.style.cssText = 'flex:0 0 ' + pct + '%;background:' + col + (sel && sel !== f.key ? '44' : 'cc') +
          ';display:flex;align-items:center;justify-content:center;overflow:hidden;cursor:pointer;' +
          'border-right:1px solid rgba(0,0,0,.35);transition:background .15s';
        d.title = LAB.pick(f.name) + ' — ' + f.bits + ' bit';
        var t = LAB.el('span');
        t.style.cssText = 'font-size:9.5px;font-weight:800;color:#04070d;padding:2px 4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
        t.textContent = pct > 7 ? LAB.pick(f.name) : '';
        d.appendChild(t);
        d.addEventListener('click', function () {
          sel = f.key;
          draw();
          if (onSelect) onSelect(f.key);
        });
        bar.appendChild(d);

        var li = LAB.el('span');
        li.style.cssText = 'display:inline-flex;align-items:center;gap:5px;cursor:pointer';
        li.innerHTML = '<i style="width:9px;height:9px;border-radius:3px;background:' + col + ';display:inline-block"></i>' +
          '<span style="color:#b7c8db">' + LAB.pick(f.name) + '</span><span style="color:#546b86">' + f.bits + 'b</span>';
        li.addEventListener('click', function () { sel = f.key; draw(); if (onSelect) onSelect(f.key); });
        legend.appendChild(li);
      });
    }
    draw();
    return {
      set: function (list) { if (list) fields = list; draw(); },
      select: function (k) { sel = k; draw(); },
      el: wrap
    };
  };

  // ------------------------------------------------------------------------
  // شريط أعلام قابل للتبديل: كل علم مربّع صغير، والنقر بيفعّله/يقفله.
  // يُستخدم في محطات الهيدرات (TCP flags، DHCP flags، DNS flags، BGP…).
  // ------------------------------------------------------------------------
  LAB.flags = function (host, spec) {
    spec = spec || {};
    var wrap = LAB.el('div');
    wrap.style.cssText = 'display:flex;gap:6px;flex-wrap:wrap;direction:ltr';
    host.appendChild(wrap);
    var items = spec.items || [];
    var state = {};
    items.forEach(function (it) { state[it.key] = !!it.value; });
    var els = {};
    function paint() {
      items.forEach(function (it) {
        var b = els[it.key];
        var on = state[it.key];
        b.style.background = on ? 'rgba(55,214,194,.22)' : 'rgba(255,255,255,.03)';
        b.style.borderColor = on ? 'rgba(55,214,194,.75)' : 'rgba(36,55,79,.9)';
        b.style.color = on ? '#c8fff6' : '#6b7f99';
      });
    }
    items.forEach(function (it) {
      var b = LAB.el('button');
      b.style.cssText = 'border:1px solid;border-radius:8px;padding:6px 9px;font-size:11px;font-weight:800;cursor:pointer;font-family:inherit';
      b.textContent = LAB.pick(it.label || { ar: it.key, en: it.key });
      b.title = LAB.pick(it.note || '');
      b.addEventListener('click', function () {
        state[it.key] = !state[it.key];
        paint();
        if (spec.onchange) spec.onchange(state);
      });
      els[it.key] = b;
      wrap.appendChild(b);
    });
    paint();
    return { get value() { return state; }, set: function (s) { Object.keys(s).forEach(function (k) { state[k] = !!s[k]; }); paint(); } };
  };
})();
