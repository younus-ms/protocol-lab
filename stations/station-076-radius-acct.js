// ==========================================================================
// المحطة ٧٦ — محاسبة RADIUS (RFC 2866)
// المحاسبة مش مصادقة: مين دخل ومتى خرج، وكم بايت استهلك — عشان الفاتورة
// والتتبّع. وكل جلسة ليها معرّف، وبداية ونهاية.
// ==========================================================================
LAB.define({
  num: 76, id: 'radius-acct', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M6 4h12v16H6z"/><path d="M9 9h6M9 13h6M9 17h3"/></svg>',
  title: { ar: 'محاسبة RADIUS: البداية والنهاية', en: 'RADIUS accounting: start and stop' },
  subtitle: { ar: 'RADIUS · Acct-Status-Type', en: 'RADIUS · Acct-Status-Type' },
  card: {
    ar: 'رسالتان لكل جلسة: واحدة «بدأت» وواحدة «خلصت» — والفرق بين عدّادات البايتات هو الفاتورة.',
    en: 'Two messages per session: one “start” and one “stop” — and the difference in the byte counters is the bill.'
  },
  fact: {
    ar: 'محاسبة RADIUS (RFC 2866) على UDP ١٨١٣، والرسالة Accounting-Request كودها ٤ وردّها ٥. أهم الخصائص: ٤٠ Acct-Status-Type (١ = Start، ٢ = Stop، ٣ = Interim-Update، ٧ = Accounting-On، ٨ = Accounting-Off)، ٤١ Acct-Delay-Time (كم ثانية الرسالة اتأخرت — الـ Authenticator بيتحسب بالوقت ده)، ٤٢ Acct-Input-Octets، ٤٣ Acct-Output-Octets، ٤٤ Acct-Session-Id (نص فريد للجلسة)، ٤٥ Acct-Authentic، ٤٦ Acct-Session-Time (ثواني)، ٤٧ Acct-Input-Packets، ٤٨ Acct-Output-Packets، ٤٩ Acct-Terminate-Cause (١ = المستخدم قفل، ٤ = idle timeout، ٥ = session timeout). الفرق الجوهري عن المصادقة: المحاسبة مش بتقرر حاجة — هي سجل. ومهم جدًا: لو رسالة Stop ضاعت، الـ NAS بيبعت Interim-Update كل مدة (مثلاً كل ٥ دقايق) عشان السيرفر يفضل عنده عدّاد قريب من الحقيقة، لأن العدّادات بتزيد من الصفر كل جلسة ومش قابلة للاسترجاع. والـ Acct-Session-Id هو المفتاح اللي بيربط Start بـ Stop — من غيره مفيش طريقة تعرف أنهم لنفس الجلسة.',
    en: 'RADIUS accounting (RFC 2866) runs on UDP 1813, with Accounting-Request code 4 and its reply 5. The attributes that matter: 40 Acct-Status-Type (1 = Start, 2 = Stop, 3 = Interim-Update, 7 = Accounting-On, 8 = Accounting-Off), 41 Acct-Delay-Time (how long the message was delayed — the Authenticator is computed with it), 42 Acct-Input-Octets, 43 Acct-Output-Octets, 44 Acct-Session-Id (a unique string per session), 45 Acct-Authentic, 46 Acct-Session-Time (seconds), 47 Acct-Input-Packets, 48 Acct-Output-Packets, 49 Acct-Terminate-Cause (1 = user request, 4 = idle timeout, 5 = session timeout). The essential difference from authentication: accounting decides nothing — it is a record. And importantly: if a Stop is lost, the NAS sends an Interim-Update periodically (every five minutes, say) so the server keeps a counter close to the truth, because the counters start from zero per session and cannot be recovered. The Acct-Session-Id is the key that ties Start to Stop — without it there is no way to know they belong together.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين Start وStop وInterim وشوف الحقول: في Start العدّادات صفر، وفي Stop فيها الأرقام النهائية. وشوف Acct-Session-Id — هو اللي بيربط الرسالتين ببعض.',
    en: '<b>Try this:</b> switch between Start, Stop and Interim and read the fields: counters are zero at Start and final at Stop. And watch Acct-Session-Id — it is what ties the two messages together.'
  },
  rfcLabel: 'RFC 2866 §4',
  sourceLabel: 'RFC 2866 §4 (Accounting-Request), §5 (attributes), §2.1 (delivery), RFC 2869 §5.22 (gigawords)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2866.html#section-4',

  init: function (api) {
    var st = { type: 1 };

    var wireBody = api.card('wire', { ar: 'Accounting-Request', en: 'Accounting-Request' }, 'RFC 2866 §4');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الجلسة', en: 'The session' }, 'RFC 2866');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الرسالة', en: 'Message' }, { ar: 'الوقت', en: 'Time' }, { ar: 'داخل', en: 'In' }, { ar: 'خارج', en: 'Out' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'Acct-Status-Type', en: 'Acct-Status-Type' } });
    var mIn = api.metric({ label: { ar: 'داخل', en: 'In' }, unit: 'B' });
    var mOut = api.metric({ label: { ar: 'خارج', en: 'Out' }, unit: 'B' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });

    var TYPES = { 1: { ar: 'Start', en: 'Start' }, 2: { ar: 'Stop', en: 'Stop' }, 3: { ar: 'Interim-Update', en: 'Interim-Update' } };

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الرسالة', en: 'Message type' }, value: '1',
      options: [{ value: '1', label: { ar: 'Start', en: 'Start' } },
                { value: '2', label: { ar: 'Stop', en: 'Stop' } },
                { value: '3', label: { ar: 'Interim', en: 'Interim' } }],
      onchange: function (v) { st.type = Number(v); build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'شوف الجلسة', en: 'Show the session' }, kind: 'primary', wide: true,
      onclick: function () { session(); }
    });

    function attr(type, value) { return [type, value.length + 2].concat(value); }
    function u32(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }
    function text(s) { var b = []; for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255); return b; }

    function build() {
      var inOct = st.type === 1 ? 0 : st.type === 3 ? 15728640 : 41943040;
      var outOct = st.type === 1 ? 0 : st.type === 3 ? 2621440 : 8912896;
      var sessTime = st.type === 1 ? 0 : st.type === 3 ? 300 : 1800;
      var attrs = [];
      attrs = attrs.concat(attr(40, u32(st.type)));           // Acct-Status-Type
      attrs = attrs.concat(attr(44, text('0a1b2c3d-00000042'))); // Acct-Session-Id
      attrs = attrs.concat(attr(1, text('ahmed')));            // User-Name
      attrs = attrs.concat(attr(4, [192, 168, 1, 1]));         // NAS-IP-Address
      if (st.type !== 1) {
        attrs = attrs.concat(attr(42, u32(inOct)));
        attrs = attrs.concat(attr(43, u32(outOct)));
        attrs = attrs.concat(attr(46, u32(sessTime)));
      }
      if (st.type === 2) attrs = attrs.concat(attr(49, u32(1))); // Terminate-Cause: user request
      var total = 20 + attrs.length;
      var bytes = [4, 0x3c, (total >> 8) & 255, total & 255]
        .concat((function () { var b = []; for (var i = 0; i < 16; i++) b.push((0xc3 + i * 5) & 255); return b; })())
        .concat(attrs);
      wire.set({ bytes: bytes, fields: [
        { key: 'code', name: { ar: 'Code', en: 'Code' }, bit: 0, bits: 8, meaning: { ar: '٤ = Accounting-Request (والرد ٥ = Accounting-Response).', en: '4 = Accounting-Request (the reply is 5 = Accounting-Response).' }, rfc: 'RFC 2866 §4' },
        { key: 'id', name: { ar: 'Identifier', en: 'Identifier' }, bit: 8, bits: 8, meaning: { ar: '0x3C = ٦٠ — يطابق الرد.', en: '0x3C = 60 — matches the reply.' }, rfc: 'RFC 2866 §3' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 16, bits: 16, meaning: { ar: total + ' بايت.', en: total + ' bytes.' }, rfc: 'RFC 2866 §3' },
        { key: 'auth', name: { ar: 'Authenticator', en: 'Authenticator' }, bit: 32, bits: 128, meaning: { ar: 'MD5 على الرسالة + السرّ المشترك + Acct-Delay-Time — بيحمي من التعديل.', en: 'MD5 over the message, the shared secret and Acct-Delay-Time — protection against tampering.' }, rfc: 'RFC 2866 §3' },
        { key: 'status', name: { ar: 'Acct-Status-Type (٤٠)', en: 'Acct-Status-Type (40)' }, bit: 160, bits: 6 * 8, meaning: { ar: st.type + ' = ' + api.pick(TYPES[st.type]) + '.', en: st.type + ' = ' + TYPES[st.type].en + '.' }, rfc: 'RFC 2866 §5.1' },
        { key: 'sid', name: { ar: 'Acct-Session-Id (٤٤)', en: 'Acct-Session-Id (44)' }, bit: 208, bits: 22 * 8, meaning: { ar: 'معرّف الجلسة — هو اللي بيربط Start بـ Stop.', en: 'The session id — it ties Start to Stop.' }, rfc: 'RFC 2866 §5.5' },
        { key: 'in', name: { ar: 'Acct-Input-Octets (٤٢)', en: 'Acct-Input-Octets (42)' }, bit: (st.type === 1 ? 0 : 0) * 8 + (20 + 6 + 22 + 9) * 8, bits: st.type === 1 ? 0 : 6 * 8, meaning: { ar: inOct + ' بايت داخلة — عدّاد من أول الجلسة.', en: inOct + ' bytes in — counted from the start of the session.' }, rfc: 'RFC 2866 §5.3' },
        { key: 'time', name: { ar: 'Acct-Session-Time (٤٦)', en: 'Acct-Session-Time (46)' }, bit: 0, bits: 0, meaning: { ar: sessTime + ' ثانية.', en: sessTime + ' seconds.' }, rfc: 'RFC 2866 §5.7' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'Accounting ' + TYPES[st.type].en + ' — ' + bytes.length + ' بايت', en: 'Accounting ' + TYPES[st.type].en + ' — ' + bytes.length + ' bytes' } });

      var rows = [
        { cells: ['Start', '00:00', '0', '0'], on: st.type === 1 },
        { cells: ['Interim', '05:00', '15.0 MB', '2.5 MB'], on: st.type === 3 },
        { cells: ['Stop', '30:00', '40.0 MB', '8.5 MB'], on: st.type === 2 }
      ];
      tbl.set(rows);
      mType.set(TYPES[st.type].en);
      mIn.set(String(inOct));
      mOut.set(String(outOct));
      mSize.set(String(bytes.length));
      log.clear();
      log.add(api.t('Accounting ' + TYPES[st.type].en + ' · جلسة 0a1b2c3d · ' + bytes.length + ' بايت', 'Accounting ' + TYPES[st.type].en + ' · session 0a1b2c3d · ' + bytes.length + ' bytes'), 'send');
      if (st.type === 1) log.add(api.t('البداية: العدّادات صفر — والعدادات بتبدأ من الصفر كل جلسة.', 'The start: counters at zero — and they start from zero on every session.'), 'recv');
      if (st.type === 3) log.add(api.t('تحديث مرحلي: لو رسالة Stop ضاعت، أحدث تحديث هو اللي هيتحاسب عليه.', 'An interim update: if the Stop is lost, the latest update is what gets billed.'), 'warn');
      if (st.type === 2) log.add(api.t('النهاية: العدّادات النهائية + سبب الإنهاء (١ = المستخدم قفل).', 'The end: final counters plus the terminate cause (1 = user request).'), 'ok');
    }
    build();

    function session() {
      seqAdd();
      log.add(api.t('الجلسة: Start عند 00:00، تحديث كل ٥ دقايق، وStop عند 30:00 — والفرق في العدّادات هو الفاتورة.', 'The session: Start at 00:00, updates every five minutes, Stop at 30:00 — the difference in counters is the bill.'), 'ok');
    }
    function seqAdd() { /* الجلسة معروضة في الجدول */ }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المحاسبة سجل مش قرار: بداية ونهاية وتحديثات، والـ Acct-Session-Id هو الخيط اللي بيجمعهم. والتحديثات المرحلية مش ترف — من غيرها، رسالة Stop ضايعة معناها فاتورة ضايعة.',
      '<b>Takeaway:</b> Accounting is a record, not a decision: a start, a stop and interim updates, with the Acct-Session-Id as the thread joining them. The interim updates are not decoration — without them a lost Stop means a lost bill.'));
  }
});
