// ==========================================================================
// المحطة ٩ — SACK وإعادة الإرسال الانتقائي (RFC 2018، RFC 6675)
// من غير SACK، المستقبِل بيقدر يقول «وصلني لحد هنا» بس. مع SACK بيقدر
// يقول «وصلني من كذا لكذا، والناقص هو ده بالظبط» — فالمُرسِل يبعت الناقص فقط.
// ==========================================================================
LAB.define({
  num: 9, id: 'tcp-sack', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="7" width="4" height="10" rx="1"/><rect x="9" y="7" width="4" height="10" rx="1"/><rect x="17" y="7" width="4" height="10" rx="1"/></svg>',
  title: { ar: 'SACK: وصف الفجوات بدل انتظار المهلة', en: 'SACK: describing the gaps instead of waiting for a timer' },
  subtitle: { ar: 'TCP · استرجاع الفقدان', en: 'TCP · loss recovery' },
  card: {
    ar: 'مع SACK، الـ ACK بيقول للمُرسِل بالظبط إيه اللي وصل وإيه اللي ناقص — فيبعت الناقص فقط، مرة واحدة.',
    en: 'With SACK the ACK tells the sender exactly what arrived and what is missing, so it resends only the holes, once.'
  },
  fact: {
    ar: 'خيار SACK (نوع ٥) بيحمل لحد ٤ بلوكات، كل بلوك = حدود قطعة وصلت ومش متجاورة مع اللي قبلها. المستقبِل بيوصف اللي عنده، والمُرسِل بيستنتج الناقص. مثال: وصل ١-٤ و٦-١٠ والناقص ٥ → ACK بيقول ack=5 (أول ناقص) وبلوكات SACK = [6-10]. الفرق العملي عن TCP الكلاسيكي: من غير SACK، المُرسِل بيبعت من أول ناقص لكل حاجة بعده (go-back-N)، وده بيكرّر بيانات وصلت أصلاً. RFC 2018 بيعرّف الخيار، وRFC 6675 بيعرّف خوارزمية اختيار القطع المعادة (SACK-based loss recovery) اللي بتستبدل fast recovery القديمة. شرط الاستخدام: الخيار لازم يكون متفَق عليه في المصافحة (SACK-permitted).',
    en: 'The SACK option (kind 5) carries up to four blocks, each a range that arrived and is not contiguous with what came before. The receiver describes what it holds; the sender infers the holes. Example: 1–4 and 6–10 arrived, 5 is missing, so the ACK says ack=5 (the first hole) with SACK blocks [6–10]. The practical difference from classic TCP: without SACK the sender resends everything after the first hole (go-back-N), duplicating data that already arrived. RFC 2018 defines the option; RFC 6675 defines the SACK-based loss recovery algorithm that replaces classic fast recovery. The option must have been negotiated in the handshake (SACK-permitted).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل «استخدم SACK» وابعت نفس الفقدان: هتشوف المُرسِل بيعيد كل حاجة بعد الفجوة. بعدها افتحه: بيعيد الفجوة بس، والعدد بينزل من ٦ قطع لقطعة واحدة.',
    en: '<b>Try this:</b> turn SACK off and inject the same loss: the sender resends everything after the gap. Turn it on: only the hole is resent, and the count drops from six segments to one.'
  },
  rfcLabel: 'RFC 2018 · RFC 6675',
  sourceLabel: 'RFC 2018 §3–4; RFC 6675 §4',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2018.html',

  init: function (api) {
    var N = 12, MSS = 1000;
    var arrived = [];
    for (var i = 0; i < N; i++) arrived.push(true);
    var useSack = true;
    var resent = 0, rttSaved = 0;

    var body = api.card('wire', { ar: 'الـ ACK اللي رجع', en: 'The ACK that came back' }, 'kind 5 = SACK');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var stripBody = api.card('stage', { ar: 'القطع على السلك', en: 'The segments on the wire' }, 'اضغط قطعة لإسقاطها');
    var strip = api.el('div');
    strip.style.cssText = 'display:flex;gap:6px;flex-wrap:wrap;direction:ltr;padding:6px 0';
    stripBody.appendChild(strip);
    var legend = api.el('div', 'small muted');
    legend.style.marginTop = '6px';
    legend.textContent = api.t('أخضر = وصل، أحمر = ناقص. اضغط أي قطعة تبدّل حالتها.',
      'Green = arrived, red = missing. Click any segment to flip it.');
    stripBody.appendChild(legend);

    var tblBody = api.card('extra', { ar: 'بلوكات SACK', en: 'SACK blocks' }, 'RFC 2018 §3');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'البلوك', en: 'Block' }, { ar: 'من', en: 'Left' }, { ar: 'إلى', en: 'Right' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mHoles = api.metric({ label: { ar: 'الفجوات', en: 'Holes' } });
    var mResent = api.metric({ label: { ar: 'قطع معادة', en: 'Resent' } });
    var mSave = api.metric({ label: { ar: 'وفر في الإرسال', en: 'Saved' }, unit: '%' });

    api.ui.toggle(api.panel, {
      label: { ar: 'استخدم SACK', en: 'Use SACK' }, value: true,
      onchange: function (v) { useSack = v; compute(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'أسقط القطعة ٥', en: 'Drop segment 5' },
      onclick: function () { arrived[4] = false; compute(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'أسقط ٥ و٩', en: 'Drop 5 and 9' }, kind: 'alt',
      onclick: function () { arrived[4] = false; arrived[8] = false; compute(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة الإرسال', en: 'Retransmit' },
      onclick: function () { resend(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة الكل', en: 'Reset' }, kind: 'ghost',
      onclick: function () { for (var i = 0; i < N; i++) arrived[i] = true; resent = 0; log.clear(); compute(); }
    });

    function holes() {
      var out = [];
      for (var i = 0; i < N; i++) if (!arrived[i]) out.push(i + 1);
      return out;
    }
    // بلوكات SACK: مجموعات القطع المتجاورة اللي وصلت بعد أول فجوة.
    function blocks() {
      var firstHole = -1;
      for (var i = 0; i < N; i++) if (!arrived[i]) { firstHole = i; break; }
      if (firstHole < 0) return [];
      var out = [], start = -1;
      for (var j = firstHole + 1; j < N; j++) {
        if (arrived[j]) { if (start < 0) start = j; }
        else if (start >= 0) { out.push([start + 1, j]); start = -1; }
      }
      if (start >= 0) out.push([start + 1, N]);
      return out.slice(0, 4);
    }

    function compute() {
      strip.innerHTML = '';
      for (var i = 0; i < N; i++) {
        var d = api.el('div');
        var ok = arrived[i];
        d.style.cssText = 'width:44px;height:34px;border-radius:8px;display:flex;align-items:center;justify-content:center;' +
          'font-size:11px;font-weight:800;cursor:pointer;border:1px solid ' + (ok ? 'rgba(91,217,122,.6)' : 'rgba(239,100,114,.7)') + ';' +
          'background:' + (ok ? 'rgba(91,217,122,.16)' : 'rgba(239,100,114,.18)') + ';color:' + (ok ? '#8ef0a4' : '#ff9aa5');
        d.textContent = String(i + 1);
        (function (k) { d.addEventListener('click', function () { arrived[k] = !arrived[k]; compute(); }); })(i);
        strip.appendChild(d);
      }
      var h = holes();
      var firstHole = h.length ? h[0] : N + 1;
      var bl = blocks();
      tbl.set(bl.map(function (b, i) { return [String(i + 1), String(b[0]), String(b[1])]; }));
      if (!bl.length) tbl.set([['—', '—', '—']]);

      // بناء ACK حقيقي: خيار SACK نوع ٥ + بلوكات، أو بدون خيار لو SACK مقفول.
      var opts = useSack && bl.length ? LAB.tcpOpts.sack(bl.map(function (b) { return [b[0], b[1] + 1]; })) : [];
      var bytes = LAB.buildTcp({
        sport: 443, dport: 49152, seq: 0x8B7E2D90, ack: 0x2C4A1F3B + (firstHole - 1) * MSS,
        win: 64240, flags: { ack: true }, options: opts, srcIP: 0x5DB8D822, dstIP: 0xC0A8010A
      });
      var fields = LAB.f.tcp({ options: opts.length > 0, optBits: opts.length * 8 });
      wire.set({ bytes: bytes, fields: fields, bitWords: 5,
        title: { ar: 'ACK: ack=' + LAB.fmt((firstHole - 1) * MSS) + (opts.length ? ' + SACK' : ' بدون SACK'), en: 'ACK: ack=' + LAB.fmt((firstHole - 1) * MSS) + (opts.length ? ' + SACK' : ' no SACK') } });

      mHoles.set(String(h.length));
      var cost = useSack ? h.length : (h.length ? N - (firstHole - 1) : 0);
      mResent.set(String(cost));
      mSave.set(String(Math.round((1 - cost / N) * 100)));
      log.add('ACK ack=' + LAB.fmt((firstHole - 1) * MSS) + ' holes=' + (h.join(',') || 'none') +
        (useSack ? ' SACK blocks=' + JSON.stringify(bl) : ' (no SACK: sender will go back to the first hole)'), 'recv');
    }

    function resend() {
      var h = holes();
      if (!h.length) { log.add('nothing missing — no retransmission needed', 'timer'); return; }
      var cost = useSack ? h.length : (N - (h[0] - 1));
      resent += cost;
      log.add('retransmitting ' + cost + ' segment(s)' + (useSack ? ': ' + h.join(',') : ' (go-back-N from ' + h[0] + ')'), 'send');
      for (var i = 0; i < N; i++) if (useSack ? !arrived[i] : i >= h[0] - 1) arrived[i] = true;
      compute();
    }

    compute();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SACK بيحوّل إعادة الإرسال من تخمين لتوصيف دقيق: المستقبِل بيقول اللي عنده، والمُرسِل بيبعت الناقص بس. الفرق مش تحسين صغير — مع مسار طويل النطاق، إعادة كل حاجة بعد الفجوة ممكن تكرر مئات الكيلوبايتات.',
      '<b>Takeaway:</b> SACK turns retransmission from a guess into a precise description: the receiver states what it holds, the sender resends only the holes. This is not a small optimisation: on a long-fat path, go-back-N after one hole can duplicate hundreds of kilobytes.'));
  }
});
