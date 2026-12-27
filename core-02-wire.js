// ==========================================================================
// مختبر البروتوكولات — المحرّك (٢): عرض الرسالة
// الأداة الأساسية في المختبر: الرسالة بايت بايت.
//   • hex dump: كل بايت في خانة، والبايتات اللي تنتمي لحقل واحد بلون واحد.
//   • bit rows: أول كلمة (٣٢ بت) أو أكثر مقسّمة بتة بتة مع اسم الحقل فوق كل مجموعة.
//   • جدول الحقول: الاسم، موضع البتات، القيمة بالست عشري والعشري، والمعنى.
//   • لوحة تفصيل: شرح الحقل المختار + رقم الـ RFC والفقرة.
// كل شيء LTR لأن البايتات والأرقام لازم تتقرأ من الشمال لليمين حتى في الواجهة العربية.
// ==========================================================================
(function () {
  'use strict';
  var LAB = window.LAB;

  // ألوان الحقول: تتكرر بالترتيب. اللون يربط البايت في الـ hex بصفه في الجدول.
  var TONES = ['#37d6c2', '#f7b23f', '#9a8cf8', '#5bd97a', '#4aa8e0', '#ef6472', '#e08bd0', '#c9a227', '#8fb3c9', '#a3d977'];

  // استخراج قيمة حقل من البايتات: البت ٠ هو أعلى بت في أول بايت (ترتيب RFC).
  function fieldValue(bytes, start, bits) {
    var v = 0;
    for (var i = 0; i < bits; i++) {
      var bit = start + i;
      var byteIdx = bit >> 3;
      if (byteIdx >= bytes.length) return v;
      var b = bytes[byteIdx];
      var bitInByte = 7 - (bit & 7);
      v = (v * 2) + ((b >> bitInByte) & 1);
    }
    return v;
  }
  LAB.fieldValue = fieldValue;

  LAB.wire = function (host, spec) {
    spec = spec || {};
    var wrap = LAB.el('div', 'wire');
    var titleEl = LAB.el('div', 'wire-title');
    var hexEl = LAB.el('div', 'hexdump');
    var bitEl = LAB.el('div', 'bitrows');
    var tableEl = LAB.el('div', 'fieldtable');
    var detailEl = LAB.el('div', 'fdetail');
    wrap.appendChild(titleEl);
    wrap.appendChild(hexEl);
    wrap.appendChild(bitEl);
    wrap.appendChild(tableEl);
    wrap.appendChild(detailEl);
    host.appendChild(wrap);

    var state = { bytes: [], fields: [], selected: null, bitWords: 0 };

    function toneOf(i) { return TONES[i % TONES.length]; }
    function fieldAt(bit) {
      for (var i = 0; i < state.fields.length; i++) {
        var f = state.fields[i];
        if (bit >= f.bit && bit < f.bit + f.bits) return { f: f, idx: i };
      }
      return null;
    }

    // ---- hex dump ----
    function drawHex() {
      hexEl.innerHTML = '';
      var bytes = state.bytes;
      if (!bytes.length) {
        hexEl.innerHTML = '<div style="color:#546b86;font-size:11.5px;padding:6px 2px">' +
          LAB.t('مفيش رسالة بعد — نفّذ خطوة من لوحة التحكم.', 'No message yet — run a step from the controls.') + '</div>';
        return;
      }
      for (var off = 0; off < bytes.length; off += 16) {
        var row = LAB.el('div', 'hexrow');
        var offEl = LAB.el('span', 'hexoff', LAB.hx(off, 4));
        row.appendChild(offEl);
        for (var i = 0; i < 16; i++) {
          var idx = off + i;
          if (idx >= bytes.length) break;
          var cell = LAB.el('span', 'byte', LAB.hx(bytes[idx]));
          cell.setAttribute('data-bit', String(idx * 8));
          var hit = fieldAt(idx * 8);
          if (hit) {
            var col = toneOf(hit.idx);
            cell.style.color = col;
            cell.title = LAB.pick(hit.f.name) + ' = 0x' + LAB.hx(bytes[idx]);
          }
          cell.addEventListener('click', function (e) {
            var b = Number(e.currentTarget.getAttribute('data-bit'));
            var h = fieldAt(b);
            if (h) select(h.f.key);
          });
          row.appendChild(cell);
        }
        // عمود ASCII: الحروف المقروءة فقط، والباقي نقطة.
        var ascii = '';
        for (var j = 0; j < 16 && off + j < bytes.length; j++) {
          var c = bytes[off + j];
          ascii += (c >= 32 && c < 127) ? String.fromCharCode(c) : '.';
        }
        if (spec.ascii !== false) row.appendChild(LAB.el('span', 'hexascii', ascii));
        hexEl.appendChild(row);
      }
    }

    // ---- bit rows ----
    // كل صف = ٣٢ بت. فوق كل مجموعة بتات اسمها، وتحتها رقم البت.
    function drawBits() {
      bitEl.innerHTML = '';
      var words = state.bitWords;
      if (!words || !state.bytes.length) return;
      for (var w = 0; w < words; w++) {
        var word = LAB.el('div', 'bitword');
        var labels = LAB.el('div', 'bitlabels');
        var cells = LAB.el('div', 'bitcells');
        var nums = LAB.el('div', 'bitnum');
        var bitStart = w * 32;
        // تجميع البتات المتتالية لنفس الحقل في مجموعة واحدة بعنوان واحد.
        var groups = [];
        for (var i = 0; i < 32; i++) {
          var hit = fieldAt(bitStart + i);
          var key = hit ? hit.f.key : '_';
          if (groups.length && groups[groups.length - 1].key === key) groups[groups.length - 1].bits++;
          else groups.push({ key: key, bits: 1, field: hit ? hit.f : null, idx: hit ? hit.idx : -1 });
        }
        groups.forEach(function (g) {
          var sp = LAB.el('span');
          sp.style.width = (g.bits * 18) + 'px';
          sp.style.color = g.field ? toneOf(g.idx) : '#42566d';
          sp.textContent = g.field ? LAB.pick(g.field.name) : '';
          sp.title = g.field ? LAB.pick(g.field.name) : '';
          labels.appendChild(sp);
        });
        for (var b = 0; b < 32; b++) {
          var bitAbs = bitStart + b;
          var h = fieldAt(bitAbs);
          var cell = LAB.el('div', 'bitcell');
          cell.style.width = '18px';
          var val = fieldValue(state.bytes, bitAbs, 1);
          cell.textContent = String(val);
          cell.style.background = h ? toneOf(h.idx) : 'rgba(255,255,255,.06)';
          cell.style.color = h ? '#04070d' : '#6b7f99';
          if (h) {
            cell.addEventListener('click', function () {});
            (function (key) { cell.addEventListener('click', function () { select(key); }); })(h.f.key);
          }
          cells.appendChild(cell);
          var nEl = LAB.el('span');
          nEl.style.width = '18px';
          nEl.textContent = String(bitAbs % 8 === 0 || b === 0 ? (bitAbs % 32) : '');
          nums.appendChild(nEl);
        }
        word.appendChild(labels);
        word.appendChild(cells);
        word.appendChild(nums);
        bitEl.appendChild(word);
      }
    }

    // ---- جدول الحقول ----
    function drawTable() {
      tableEl.innerHTML = '';
      if (!state.fields.length) { tableEl.style.display = 'none'; return; }
      tableEl.style.display = '';
      var head = LAB.el('div', 'frow');
      head.innerHTML = '<span></span><span>' + LAB.t('الحقل', 'Field') + '</span><span>' + LAB.t('البتات', 'Bits') +
        '</span><span>' + LAB.t('القيمة', 'Value') + '</span><span>' + LAB.t('المعنى', 'Meaning') + '</span>';
      tableEl.appendChild(head);

      state.fields.forEach(function (f, i) {
        var row = LAB.el('div', 'frow');
        row.setAttribute('data-key', f.key);
        var val = f.value != null ? f.value : (f.bits > 32
          ? ('… ' + Math.ceil(f.bits / 8) + ' B')
          : ('0x' + LAB.hx(fieldValue(state.bytes, f.bit, f.bits), Math.max(2, Math.ceil(f.bits / 4)))));
        var dec = f.bits <= 32 ? fieldValue(state.bytes, f.bit, f.bits) : '';
        // النطاق بدون كلمة bits: عنوان العمود بيقولها أصلًا، والرقم المجرّد بيدخل في
        // العمود حتى لو أربع خانات — فمستحيل يتزاحم مع عمود القيمة.
        var range = f.bits === 1 ? String(f.bit) : (f.bit + '–' + (f.bit + f.bits - 1));
        // القيمة على سطرين: الست عشري فوق والعشري تحته — كده أطول قيمة (٣٢ بت
        // مع رقمها العشري) بتظهر كاملة من غير قطع، وكل سطر معزول LTR.
        var valHtml = '<span class="fv-hex">' + val + '</span>' +
          (dec !== '' && f.showDec !== false ? '<span class="fv-dec">(' + LAB.fmt(dec) + ')</span>' : '');
        row.innerHTML =
          '<span class="sw" style="background:' + toneOf(i) + '"></span>' +
          '<span class="fname">' + LAB.pick(f.name) + '</span>' +
          '<span class="fbits">' + range + '</span>' +
          '<span class="fval">' + valHtml + '</span>' +
          '<span class="fmean">' + LAB.pick(f.meaning || f.note || '') + '</span>';
        row.addEventListener('click', function () { select(f.key); });
        if (state.selected === f.key) row.classList.add('on');
        tableEl.appendChild(row);
      });
    }

    function paintSelection() {
      var sel = state.selected;
      hexEl.querySelectorAll('.byte').forEach(function (cell) {
        var bit = Number(cell.getAttribute('data-bit'));
        var h = fieldAt(bit);
        if (h && h.f.key === sel) {
          cell.classList.add('on');
          cell.style.background = toneOf(h.idx);
        } else {
          cell.classList.remove('on');
          cell.style.background = '';
        }
      });
      tableEl.querySelectorAll('.frow').forEach(function (row) {
        row.classList.toggle('on', row.getAttribute('data-key') === sel);
      });
      var f = null, idx = -1;
      state.fields.forEach(function (x, i) { if (x.key === sel) { f = x; idx = i; } });
      if (!f) { detailEl.style.display = 'none'; return; }
      detailEl.style.display = '';
      detailEl.innerHTML = '<b style="color:' + toneOf(idx) + '">' + LAB.pick(f.name) + '</b> — ' +
        LAB.pick(f.meaning || f.note || '') +
        (f.rfc ? ' <span class="rfcbit">' + f.rfc + '</span>' : '');
    }

    function select(key) { state.selected = key; paintSelection(); }

    function set(next) {
      next = next || {};
      if (next.bytes) state.bytes = typeof next.bytes === 'string' ? LAB.bytes(next.bytes) : next.bytes.slice();
      if (next.fields) state.fields = next.fields;
      if (next.bitWords != null) state.bitWords = next.bitWords;
      if (next.title != null) {
        // بعض العناوين بتحمل عدد البايتات في نصها — مانكررهوش.
        var titleText = LAB.pick(next.title);
        var sizeText = state.bytes.length + ' ' + LAB.t('بايت', 'bytes');
        titleEl.innerHTML = '<span>' + titleText + '</span>' +
          (titleText.indexOf(String(state.bytes.length)) >= 0 ? '' : '<span style="color:#546b86">' + sizeText + '</span>');
      }
      if (next.select) state.selected = next.select;
      else if (!state.selected && state.fields.length) state.selected = state.fields[0].key;
      drawHex(); drawBits(); drawTable(); paintSelection();
    }

    set(spec);
    return { set: set, select: select, el: wrap, get fields() { return state.fields; } };
  };

  // ------------------------------------------------------------------------
  // رسالة نصية: للبروتوكولات اللي بتتكلم نص (HTTP, SMTP, IMAP, SIP, syslog).
  // كل سطر: {text, key?, note?, hl?}. السطر اللي فيه نقطتين يتلوّن: الاسم بلون،
  // والقيمة بلون تاني، زي ما بتظهر في wireshark.
  // ------------------------------------------------------------------------
  LAB.textmsg = function (host, spec) {
    var wrap = LAB.el('div');
    var titleEl = LAB.el('div', 'wire-title');
    titleEl.style.direction = 'ltr';
    var box = LAB.el('div', 'textmsg');
    wrap.appendChild(titleEl);
    wrap.appendChild(box);
    host.appendChild(wrap);
    var lines = [];

    function esc(s) {
      return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }
    function draw() {
      box.innerHTML = '';
      lines.forEach(function (ln, i) {
        var d = LAB.el('div', 'ln' + (ln.hl ? ' on' : ''));
        var text = esc(ln.text);
        if (ln.kv !== false && text.indexOf(': ') > 0) {
          var k = text.slice(0, text.indexOf(': '));
          var v = text.slice(text.indexOf(': ') + 2);
          d.innerHTML = '<span class="k">' + k + ':</span> <span class="v">' + v + '</span>';
        } else if (ln.dim) {
          d.innerHTML = '<span class="c">' + text + '</span>';
        } else {
          d.innerHTML = text;
        }
        d.title = ln.note ? LAB.pick(ln.note) : '';
        box.appendChild(d);
      });
    }
    function set(next) {
      next = next || {};
      if (next.lines) lines = next.lines;
      if (next.title != null) {
        titleEl.innerHTML = '<span>' + LAB.pick(next.title) + '</span><span style="color:#546b86">' +
          (next.note ? LAB.pick(next.note) : '') + '</span>';
      }
      draw();
    }
    set(spec);
    return { set: set, el: wrap };
  };
})();
