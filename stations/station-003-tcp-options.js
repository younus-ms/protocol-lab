// ==========================================================================
// المحطة ٣ — خيارات TCP في المصافحة (RFC 9293 §3.1، RFC 7323، RFC 2018)
// الخيارات هي المساحة الوحيدة القابلة للتمدّد في هيدر TCP. المحطة بتخلي
// المستخدم يضيف ويشيل الخيارات ويشوف البايتات والحشو وطول الهيدر بيتغيّروا.
// ==========================================================================
LAB.define({
  num: 3, id: 'tcp-options', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h16M4 12h10M4 16h6"/><path d="M17 15l3 3-3 3"/></svg>',
  title: { ar: 'خيارات TCP: MSS، تكبير النافذة، SACK، الطوابع الزمنية', en: 'TCP options: MSS, window scaling, SACK, timestamps' },
  subtitle: { ar: 'TCP · الخيارات', en: 'TCP · options' },
  card: {
    ar: 'كل خيار = نوع + طول + قيمة. لو الطول مش مضاعف ٤، حشو NOP بيكمّل. شيل خيار وشوف الهيدر بيقصر.',
    en: 'Every option is a kind, a length and a value. If the total is not a multiple of four, NOP padding fills the gap. Remove one and watch the header shrink.'
  },
  fact: {
    ar: 'هيدر TCP ٢٠ بايت ثابت، وكل ما بعده خيارات لحد ٤٠ بايت (طول الهيدر ٤ بتات، أقصى ١٥ كلمة = ٦٠ بايت). الخيارات المهمة: MSS (نوع ٢، طول ٤) بيقول أكبر قطعة بيانات مستعد أستقبلها، وبيتفاوضوا عليها بالحد الأدنى بين الطرفين؛ Window Scale (نوع ٣) بيضرب النافذة في ٢^shift وبيتفق عليه مرة واحدة في المصافحة؛ SACK-permitted (نوع ٤، طول ٢) بيفتح الباب لخيار SACK اللي بيوصف الفجوات المستلمة؛ Timestamps (نوع ٨، طول ١٠) بيستخدم في حساب RTT بدقة وفي حماية PAWS ضد الأرقام القديمة. النوع ٠ = نهاية القائمة، والنوع ١ = حشو.',
    en: 'The TCP header is a fixed 20 bytes and everything after it is options, up to 40 bytes (the 4-bit data offset caps the header at 15 words = 60 bytes). MSS (kind 2, length 4) states the largest data segment the sender will accept, negotiated as the minimum of both sides; Window Scale (kind 3) multiplies the window by 2^shift and is agreed once, during the handshake; SACK-permitted (kind 4, length 2) opens the door to SACK blocks describing received gaps; Timestamps (kind 8, length 10) give precise RTT measurement and PAWS protection against old sequence numbers. Kind 0 is end-of-list, kind 1 is padding.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل الطوابع الزمنية وSACK وسيب MSS وWindow Scale — الهيدر بيقصر من ٤٠ لـ ٢٨ بايت. بعدها غيّر MSS لـ ٥٣٦ وشوف الاتفاق بينزل لأقل رقم.',
    en: '<b>Try this:</b> clear timestamps and SACK, keep MSS and window scale: the header drops from 40 to 28 bytes. Then set MSS to 536 and watch the negotiated value fall to the smaller number.'
  },
  rfcLabel: 'RFC 9293 §3.1 · RFC 7323',
  sourceLabel: 'RFC 9293 §3.1; RFC 7323 §2–3; RFC 2018 §2',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7323.html',

  init: function (api) {
    var st = { mss: true, sack: true, ws: true, ts: true, mssVal: 1460, shift: 7, side: 'c' };
    var CIP = 0xC0A8010A, SIP = 0x5DB8D822;

    var body = api.card('wire', { ar: 'SYN وخياراته', en: 'The SYN and its options' }, 'kind · length · value');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var mapBody = api.card('stage', { ar: 'خريطة الخيارات بايت بايت', en: 'The options, byte by byte' }, 'RFC 9293 §3.1');
    var map = LAB.fieldmap(mapBody, {});

    var tblBody = api.card('extra', { ar: 'الخيارات بعد التحليل', en: 'The options, parsed' }, '');
    var tbl = LAB.table(tblBody, {
      cols: [{ ar: 'النوع', en: 'Kind' }, { ar: 'الطول', en: 'Len' }, { ar: 'القيمة', en: 'Value' }, { ar: 'المعنى', en: 'Meaning' }]
    });

    var mHdr = api.metric({ label: { ar: 'طول الهيدر', en: 'Header' }, unit: 'B' });
    var mOpt = api.metric({ label: { ar: 'الخيارات', en: 'Options' }, unit: 'B' });
    var mWin = api.metric({ label: { ar: 'أقصى نافذة', en: 'Max window' }, unit: 'B' });
    var mMss = api.metric({ label: { ar: 'MSS المتفق عليه', en: 'Negotiated MSS' }, unit: 'B' });

    api.ui.toggle(api.panel, { label: { ar: 'MSS (نوع ٢)', en: 'MSS (kind 2)' }, value: true, onchange: function (v) { st.mss = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'SACK permitted (نوع ٤)', en: 'SACK permitted (kind 4)' }, value: true, onchange: function (v) { st.sack = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'Window Scale (نوع ٣)', en: 'Window scale (kind 3)' }, value: true, onchange: function (v) { st.ws = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'Timestamps (نوع ٨)', en: 'Timestamps (kind 8)' }, value: true, onchange: function (v) { st.ts = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'قيمة MSS', en: 'MSS value' }, min: 536, max: 1460, step: 4, value: 1460, oninput: function (v) { st.mssVal = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'إزاحة تكبير النافذة', en: 'Window scale shift' }, min: 0, max: 14, value: 7, oninput: function (v) { st.shift = v; update(); } });
    api.ui.segmented(api.panel, {
      label: { ar: 'الطرف', en: 'Side' }, value: 'c',
      options: [{ value: 'c', label: { ar: 'العميل', en: 'client' } }, { value: 's', label: { ar: 'السيرفر', en: 'server' } }],
      onchange: function (v) { st.side = v; update(); }
    });

    function buildOptions() {
      var o = [], parsed = [];
      if (st.mss) { o = o.concat(LAB.tcpOpts.mss(st.mssVal)); parsed.push([2, 4, String(st.mssVal), 'MSS']); }
      if (st.sack) { o = o.concat(LAB.tcpOpts.sackPermitted()); parsed.push([4, 2, '—', 'SACK permitted']); }
      if (st.ws) { o.push(1); o = o.concat(LAB.tcpOpts.windowScale(st.shift)); parsed.push([3, 3, String(st.shift), 'Window scale']); }
      if (st.ts) { o = o.concat(LAB.tcpOpts.timestamp(0x11223344, 0)); parsed.push([8, 10, '0x11223344 / 0', 'Timestamps']); }
      return { bytes: o, parsed: parsed };
    }

    function update() {
      var built = buildOptions();
      var bytes = LAB.buildTcp({
        sport: st.side === 'c' ? 49152 : 443, dport: st.side === 'c' ? 443 : 49152,
        seq: st.side === 'c' ? 0x2C4A1F3B : 0x8B7E2D90, ack: 0, win: 64240,
        flags: { syn: true }, options: built.bytes, srcIP: st.side === 'c' ? CIP : SIP, dstIP: st.side === 'c' ? SIP : CIP
      });
      var optLen = bytes.length - 20;
      var fields = LAB.f.tcp({ options: optLen > 0, optBits: optLen * 8 });
      wire.set({ bytes: bytes, fields: fields, bitWords: 5,
        title: { ar: 'SYN — ' + (20 + optLen) + ' بايت هيدر (' + optLen + ' خيارات)', en: 'SYN — ' + (20 + optLen) + ' byte header (' + optLen + ' of options)' } });

      var optFields = [], off = 20 * 8;
      built.parsed.forEach(function (p, i) {
        optFields.push({ key: 'o' + i, name: { ar: p[3], en: p[3] }, bit: off, bits: p[1] * 8,
          meaning: { ar: 'نوع ' + p[0] + '، طول ' + p[1], en: 'kind ' + p[0] + ', length ' + p[1] } });
        off += p[1] * 8;
      });
      var pad = optLen - built.bytes.length;
      if (pad > 0) optFields.push({ key: 'pad', name: { ar: 'حشو NOP', en: 'NOP padding' }, bit: off, bits: pad * 8,
        meaning: { ar: 'بايتات ١ (NOP) بتخلّي الطول مضاعف ٤', en: '0x01 NOP bytes keep the length a multiple of four' } });
      map.set(optFields);

      var rows = built.parsed.map(function (p) { return [String(p[0]), String(p[1]), p[2], p[3]]; });
      if (pad > 0) rows.push(['1', String(pad), '—', 'NOP padding']);
      tbl.set(rows);

      mHdr.set(String(20 + optLen)); mOpt.set(String(optLen));
      mWin.set(LAB.fmt(64240 * Math.pow(2, st.ws ? st.shift : 0)));
      mMss.set(st.mss ? String(Math.min(st.mssVal, 1460)) : '1460');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الخيارات هي الجزء اللي بيتفاوض عليه الطرفان مرة واحدة في المصافحة. MSS بيحدد حجم القطعة، Window Scale بيحدد أقصى نافذة، SACK بيفتح باب الوصف الدقيق للفقدان، والطوابع الزمنية بتدّي RTT دقيق. كلها بتتحسب بالبايت، والهيدر لازم يفضل مضاعف ٤ — عشان كده الحشو جزء من البروتوكول مش زيادة.',
      '<b>Takeaway:</b> Options are what the two sides negotiate once, during the handshake. MSS sets the segment size, window scaling sets the ceiling on the window, SACK enables precise loss description, timestamps give a precise RTT. All of it is counted in bytes, and the header must stay a multiple of four, which is why padding is part of the protocol, not an afterthought.'));
  }
});
