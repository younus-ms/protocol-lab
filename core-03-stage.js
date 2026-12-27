// ==========================================================================
// مختبر البروتوكولات — المحرّك (٣): اللوحات
//   • LAB.stage  : لوحة canvas أساسية (ضبط دقة الشاشة + إعادة الرسم عند تغيّر الحجم).
//   • LAB.fsm    : آلة الحالة — عُقد وحواف، والحالة الحالية مضيئة،
//                  والانتقال بيتحرك بنقطة على الحافة.
//   • LAB.seq    : مخطط التسلسل — خطوط حياة الطرفين والأسهم بينهم.
//   • LAB.log    : سجل الأحداث بالتوقيت.
//   • LAB.chart  : رسم بياني صغير (نافذة الازدحام، الانحراف الزمني…).
//   • LAB.table  : جدول بيانات بسيط مع تظليل صف.
// ==========================================================================
(function () {
  'use strict';
  var LAB = window.LAB;
  var stageRefs = [];

  // ---- لوحة canvas أساسية ----
  LAB.stage = function (host, o) {
    o = o || {};
    var wrap = LAB.el('div', 'fsmwrap');
    var cv = document.createElement('canvas');
    cv.className = 'cv';
    cv.style.width = '100%';
    cv.style.display = 'block';
    wrap.appendChild(cv);
    host.appendChild(wrap);
    var ctx = cv.getContext('2d');
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var W = 0, H = 0;
    var ratio = o.ratio || 0.5;

    var api = {
      ctx: ctx, canvas: cv,
      get w() { return W; }, get h() { return H; },
      fit: fit, redraw: fit
    };
    function fit() {
      var r = wrap.getBoundingClientRect();
      W = Math.max(280, Math.round(r.width));
      H = Math.max(150, Math.round(o.height ? o.height : W * ratio));
      cv.width = Math.round(W * dpr);
      cv.height = Math.round(H * dpr);
      cv.style.height = H + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (o.onDraw) o.onDraw(ctx, W, H);
    }
    var ro = new ResizeObserver(function () { fit(); });
    ro.observe(wrap);
    stageRefs.push(function () { ro.disconnect(); });
    fit();
    return api;
  };
  LAB._stageCleanup = function () { stageRefs.forEach(function (f) { try { f(); } catch (e) {} }); stageRefs = []; };

  // ---- آلة الحالة ----
  LAB.fsm = function (host, spec) {
    spec = spec || {};
    var states = spec.states || [];
    var edges = spec.edges || [];
    var current = spec.current || (states[0] && states[0].id);
    var activeEdge = null;
    var pulse = 0;
    var selNote = null;

    // توزيع العُقد: لو المحطة أعطت إحداثيات (x,y من ٠ لـ١) نستخدمها،
    // وإلا نوزّعها على دايرة — مناسب لآلات الحالة الدورية زي TCP.
    var pos = {};
    states.forEach(function (s, i) {
      if (s.x != null && s.y != null) pos[s.id] = { x: s.x, y: s.y };
      else {
        var n = states.length;
        var ang = -Math.PI / 2 + (i / n) * Math.PI * 2;
        pos[s.id] = { x: 0.5 + Math.cos(ang) * 0.36, y: 0.5 + Math.sin(ang) * 0.36 };
      }
    });

    var st = LAB.stage(host, {
      height: spec.height || 300,
      onDraw: draw
    });

    function nodeBox(id, W, H) {
      var p = pos[id] || { x: 0.5, y: 0.5 };
      var bw = 112, bh = 32;
      return { x: p.x * W - bw / 2, y: p.y * H - bh / 2, w: bw, h: bh, cx: p.x * W, cy: p.y * H };
    }
    function stateLabel(id) {
      for (var i = 0; i < states.length; i++) if (states[i].id === id) return LAB.pick(states[i].label || states[i].id);
      return id;
    }
    function roundRect(ctx, x, y, w, h, r) {
      ctx.beginPath();
      ctx.moveTo(x + r, y);
      ctx.arcTo(x + w, y, x + w, y + h, r);
      ctx.arcTo(x + w, y + h, x, y + h, r);
      ctx.arcTo(x, y + h, x, y, r);
      ctx.arcTo(x, y, x + w, y, r);
      ctx.closePath();
    }
    function draw(ctx, W, H) {
      ctx.clearRect(0, 0, W, H);
      var bg = ctx.createLinearGradient(0, 0, 0, H);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, W, H);

      // الحواف أولًا حتى تظهر العُقد فوقها.
      edges.forEach(function (e) {
        var a = nodeBox(e.from, W, H), b = nodeBox(e.to, W, H);
        var isActive = activeEdge && activeEdge.from === e.from && activeEdge.to === e.to;
        ctx.strokeStyle = isActive ? 'rgba(247,178,63,.95)' : (e.dashed ? 'rgba(120,150,185,.35)' : 'rgba(120,160,200,.45)');
        ctx.lineWidth = isActive ? 2.2 : 1.3;
        if (e.dashed) ctx.setLineDash([4, 4]); else ctx.setLineDash([]);
        if (e.from === e.to) {
          // حلقة على نفس العقدة (إعادة إرسال، مهلة…)
          ctx.beginPath();
          ctx.arc(a.cx, a.y - 4, 20, Math.PI * 0.15, Math.PI * 0.85, true);
          ctx.stroke();
          ctx.setLineDash([]);
          var lx = a.cx, ly = a.y - 32;
          if (e.label) {
            ctx.fillStyle = isActive ? 'rgba(247,178,63,.95)' : 'rgba(160,185,215,.75)';
            ctx.font = '600 9.5px system-ui,sans-serif';
            ctx.textAlign = 'center';
            ctx.fillText(LAB.pick(e.label), lx, ly);
          }
          return;
        }
        // خط منحنى بين مركزي العقدتين، مثبّت على حدود الصندوقين.
        var mx = (a.cx + b.cx) / 2, my = (a.cy + b.cy) / 2;
        var dx = b.cx - a.cx, dy = b.cy - a.cy;
        var len = Math.max(1, Math.sqrt(dx * dx + dy * dy));
        var ux = dx / len, uy = dy / len;
        var sx = a.cx + ux * (Math.abs(ux) > Math.abs(uy) ? a.w / 2 : a.h / 2) * 0.95;
        var sy = a.cy + uy * (Math.abs(ux) > Math.abs(uy) ? a.w / 2 : a.h / 2) * 0.95;
        var ex = b.cx - ux * (Math.abs(ux) > Math.abs(uy) ? b.w / 2 : b.h / 2) * 0.98;
        var ey = b.cy - uy * (Math.abs(ux) > Math.abs(uy) ? b.w / 2 : b.h / 2) * 0.98;
        var bend = e.bend == null ? 0.12 : e.bend;
        var cxp = mx - uy * len * bend, cyp = my + ux * len * bend;
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.quadraticCurveTo(cxp, cyp, ex, ey);
        ctx.stroke();
        ctx.setLineDash([]);
        // رأس السهم
        var ang = Math.atan2(ey - cyp, ex - cxp);
        ctx.fillStyle = isActive ? 'rgba(247,178,63,.95)' : 'rgba(120,160,200,.55)';
        ctx.beginPath();
        ctx.moveTo(ex, ey);
        ctx.lineTo(ex - 7 * Math.cos(ang - 0.4), ey - 7 * Math.sin(ang - 0.4));
        ctx.lineTo(ex - 7 * Math.cos(ang + 0.4), ey - 7 * Math.sin(ang + 0.4));
        ctx.closePath(); ctx.fill();
        if (e.label) {
          var t = 0.5;
          var lx2 = (1 - t) * (1 - t) * sx + 2 * (1 - t) * t * cxp + t * t * ex;
          var ly2 = (1 - t) * (1 - t) * sy + 2 * (1 - t) * t * cyp + t * t * ey;
          ctx.font = '600 9px system-ui,sans-serif';
          var txt = LAB.pick(e.label);
          var tw = ctx.measureText(txt).width;
          ctx.fillStyle = 'rgba(4,7,13,.85)';
          ctx.fillRect(lx2 - tw / 2 - 3, ly2 - 8, tw + 6, 12);
          ctx.fillStyle = isActive ? 'rgba(247,178,63,.98)' : 'rgba(150,175,205,.8)';
          ctx.textAlign = 'center';
          ctx.fillText(txt, lx2, ly2 + 2);
        }
        // نقطة متحركة على الحافة النشطة: تبيّن الانتقال اللي حصل دلوقتي.
        if (isActive) {
          var tt = pulse % 1;
          var px = (1 - tt) * (1 - tt) * sx + 2 * (1 - tt) * tt * cxp + tt * tt * ex;
          var py = (1 - tt) * (1 - tt) * sy + 2 * (1 - tt) * tt * cyp + tt * tt * ey;
          ctx.fillStyle = '#f7b23f';
          ctx.beginPath(); ctx.arc(px, py, 3.2, 0, Math.PI * 2); ctx.fill();
        }
      });

      // العُقد
      states.forEach(function (s) {
        var b = nodeBox(s.id, W, H);
        var on = s.id === current;
        roundRect(ctx, b.x, b.y, b.w, b.h, 9);
        ctx.fillStyle = on ? 'rgba(55,214,194,.20)' : 'rgba(12,20,33,.95)';
        ctx.fill();
        ctx.strokeStyle = on ? 'rgba(55,214,194,.95)' : 'rgba(36,55,79,.95)';
        ctx.lineWidth = on ? 1.8 : 1.1;
        if (on) { ctx.shadowColor = 'rgba(55,214,194,.55)'; ctx.shadowBlur = 14; }
        ctx.stroke();
        ctx.shadowBlur = 0;
        ctx.fillStyle = on ? '#c8fff6' : 'rgba(200,215,235,.85)';
        ctx.font = (on ? '800 ' : '600 ') + '10.5px system-ui,sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(stateLabel(s.id), b.cx, b.cy + 3.6);
      });

      if (selNote) {
        ctx.fillStyle = 'rgba(147,166,192,.9)';
        ctx.font = '600 10.5px system-ui,sans-serif';
        ctx.textAlign = 'left';
        ctx.fillText(selNote, 10, H - 8);
      }
    }

    // تفعيل الانتقال: نبحث عن الحافة المطابقة، ونشغّل النقطة المتحركة.
    function set(stateId, viaFrom) {
      current = stateId;
      activeEdge = viaFrom ? { from: viaFrom, to: stateId } : null;
      pulse = 0;
      st.redraw();
      if (activeEdge) {
        var t0 = Date.now();
        (function tick() {
          if (!activeEdge) return;
          pulse = Math.min(1.6, (Date.now() - t0) / 700);
          st.redraw();
          if (pulse < 1.6) requestAnimationFrame(tick);
          else { activeEdge = null; st.redraw(); }
        })();
      }
    }

    // النقر على عقدة يعرض ملاحظتها أسفل اللوحة (شرح الحالة من الـ RFC).
    st.canvas.addEventListener('click', function (ev) {
      var r = st.canvas.getBoundingClientRect();
      var x = ev.clientX - r.left, y = ev.clientY - r.top;
      for (var i = 0; i < states.length; i++) {
        var b = nodeBox(states[i].id, st.w, st.h);
        if (x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h) {
          selNote = LAB.pick(states[i].note || states[i].label || states[i].id);
          st.redraw();
          return;
        }
      }
    });

    return { set: set, redraw: st.redraw, el: st.canvas, state: function () { return current; } };
  };

  // ---- مخطط التسلسل ----
  LAB.seq = function (host, spec) {
    spec = spec || {};
    var peers = spec.peers || [];
    var wrap = LAB.el('div', 'seq');
    var head = LAB.el('div', 'seqhead');
    peers.forEach(function (p) {
      var d = LAB.el('div', 'peer');
      d.textContent = LAB.pick(p.label || p.id);
      head.appendChild(d);
    });
    var body = LAB.el('div', 'seqbody');
    wrap.appendChild(head);
    wrap.appendChild(body);
    host.appendChild(wrap);
    var rows = [];

    function peerX(id) {
      var i = 0;
      peers.forEach(function (p, k) { if (p.id === id) i = k; });
      return ((i + 0.5) / peers.length) * 100;
    }
    function draw() {
      body.innerHTML = '';
      rows.forEach(function (r, idx) {
        var row = LAB.el('div', 'seqrow' + (r.fresh ? ' new' : ''));
        var x1 = peerX(r.from), x2 = peerX(r.to);
        var svgNS = 'http://www.w3.org/2000/svg';
        var svg = document.createElementNS(svgNS, 'svg');
        svg.setAttribute('preserveAspectRatio', 'none');
        var line = document.createElementNS(svgNS, 'line');
        line.setAttribute('x1', x1 + '%'); line.setAttribute('x2', x2 + '%');
        line.setAttribute('y1', '22'); line.setAttribute('y2', '22');
        line.setAttribute('stroke', r.dashed ? 'rgba(160,185,215,.45)' : (r.color || 'rgba(55,214,194,.85)'));
        line.setAttribute('stroke-width', '1.4');
        if (r.dashed) line.setAttribute('stroke-dasharray', '4 4');
        svg.appendChild(line);
        // رأس السهم عند الطرف المستقبِل
        var poly = document.createElementNS(svgNS, 'polygon');
        var dir = x2 > x1 ? -1 : 1;
        poly.setAttribute('points', (x2) + '%,22 ' + (x2 + dir * 1.4) + '%,20.2 ' + (x2 + dir * 1.4) + '%,23.8');
        poly.setAttribute('fill', r.dashed ? 'rgba(160,185,215,.5)' : (r.color || 'rgba(55,214,194,.9)'));
        svg.appendChild(poly);
        row.appendChild(svg);
        var lab = LAB.el('div', 'seqlab');
        lab.textContent = LAB.pick(r.label || '');
        lab.style.left = ((x1 + x2) / 2) + '%';
        row.appendChild(lab);
        if (r.note) {
          var note = LAB.el('div', 'seqnote');
          note.textContent = LAB.pick(r.note);
          note.style.left = ((x1 + x2) / 2) + '%';
          row.appendChild(note);
        }
        body.appendChild(row);
      });
    }
    function add(r) {
      rows.forEach(function (x) { x.fresh = false; });
      r.fresh = true;
      rows.push(r);
      draw();
      // مفيش scrollIntoView هنا: كان بيزوّد تمرير الصفحة كلها لتحت مع كل رسالة.
      // التمرير بيتم جوه الحاوية بس لو كانت أطول من الشاشة.
      try { body.scrollTop = body.scrollHeight; } catch (e) {}
    }
    function set(list) { rows = (list || []).slice(); draw(); }
    function clear() { rows = []; draw(); }
    set(spec.rows || []);
    return { add: add, set: set, clear: clear, el: wrap, rows: rows };
  };

  // ---- سجل الأحداث ----
  LAB.log = function (host, spec) {
    spec = spec || {};
    var box = LAB.el('div', 'log');
    host.appendChild(box);
    var t = 0;
    function add(text, tone, time) {
      var d = LAB.el('div', 'logline' + (tone ? ' t-' + tone : ''));
      var stamp = time != null ? time : t;
      // لو الطابع نص (مثل #3) نعرضه زي ما هو، ولو رقم نعرضه بثلاث منازل كزمن بالثواني.
      var stampText = (typeof stamp === 'string') ? stamp : LAB.fmt(stamp, 3);
      d.innerHTML = '<span class="logt">' + stampText + '</span><span class="logm"></span>';
      d.querySelector('.logm').textContent = text;
      box.appendChild(d);
      box.scrollTop = box.scrollHeight;
      return d;
    }
    function clear() { box.innerHTML = ''; t = 0; }
    function time(v) { t = v; }
    return { add: add, clear: clear, setTime: time, el: box };
  };

  // ---- رسم بياني ----
  LAB.chart = function (host, spec) {
    spec = spec || {};
    var wrap = LAB.el('div', 'fsmwrap');
    host.appendChild(wrap);
    // القيم لازم تتعيّن قبل إنشاء اللوحة: stage بينادي onDraw فورًا.
    var series = spec.series || [];
    var yMax = spec.yMax || 1, yMin = spec.yMin || 0;
    var st = LAB.stage(wrap, { height: spec.height || 180, onDraw: draw });
    function draw(ctx, W, H) {
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = '#04070d'; ctx.fillRect(0, 0, W, H);
      var padL = 34, padR = 8, padT = 10, padB = 18;
      var w = W - padL - padR, h = H - padT - padB;
      // شبكة أفقية + قيم المحور الرأسي
      ctx.strokeStyle = 'rgba(120,160,200,.12)';
      ctx.fillStyle = 'rgba(147,166,192,.75)';
      ctx.font = '9px system-ui,sans-serif';
      ctx.textAlign = 'right';
      for (var i = 0; i <= 4; i++) {
        var y = padT + (h * i) / 4;
        ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(W - padR, y); ctx.stroke();
        var val = yMax - ((yMax - yMin) * i) / 4;
        ctx.fillText(String(Math.round(val)), padL - 4, y + 3);
      }
      series.forEach(function (s) {
        var data = s.data || [];
        if (!data.length) return;
        var n = Math.max(2, s.len || data.length);
        ctx.strokeStyle = s.color || '#37d6c2';
        ctx.lineWidth = 1.7;
        ctx.beginPath();
        data.forEach(function (v, i) {
          var x = padL + (w * i) / Math.max(1, n - 1);
          var y = padT + h - ((v - yMin) / (yMax - yMin || 1)) * h;
          if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.stroke();
        // نقطة آخر قيمة
        var lx = padL + (w * (data.length - 1)) / Math.max(1, n - 1);
        var ly = padT + h - ((data[data.length - 1] - yMin) / (yMax - yMin || 1)) * h;
        ctx.fillStyle = s.color || '#37d6c2';
        ctx.beginPath(); ctx.arc(lx, ly, 2.6, 0, Math.PI * 2); ctx.fill();
      });
      if (spec.xLabel) {
        ctx.fillStyle = 'rgba(147,166,192,.75)';
        ctx.textAlign = 'center';
        ctx.fillText(LAB.pick(spec.xLabel), padL + w / 2, H - 4);
      }
    }
    return {
      set: function (next) {
        if (next.series) series = next.series;
        if (next.yMax != null) yMax = next.yMax;
        if (next.yMin != null) yMin = next.yMin;
        st.redraw();
      },
      el: wrap
    };
  };

  // ---- جدول ----
  LAB.table = function (host, spec) {
    spec = spec || {};
    var wrap = LAB.el('div');
    var tbl = el('table');
    function el(tag) { return document.createElement(tag); }
    tbl.className = 'tbl';
    wrap.appendChild(tbl);
    host.appendChild(wrap);
    var cols = spec.cols || [];
    var rows = spec.rows || [];
    function draw() {
      tbl.innerHTML = '';
      var thead = el('thead'), tr = el('tr');
      cols.forEach(function (c) {
        var th = el('th');
        th.textContent = LAB.pick(c);
        tr.appendChild(th);
      });
      thead.appendChild(tr); tbl.appendChild(thead);
      var tb = el('tbody');
      rows.forEach(function (r, i) {
        var row = el('tr');
        if (r.on) row.className = 'on';
        (r.cells || r).forEach(function (cell, k) {
          var td = el('td');
          if (k === 0) td.className = 'mono';
          td.textContent = cell;
          row.appendChild(td);
        });
        tb.appendChild(row);
      });
      tbl.appendChild(tb);
    }
    draw();
    return { set: function (list) { rows = list || []; draw(); }, el: wrap };
  };
})();
