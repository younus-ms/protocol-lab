// ==========================================================================
// المحطة ٨٥ — نقل Syslog: UDP وTCP وTLS (RFC 5426, 6587, 5425)
// الرسالة نفسها ما بتعرفش إزاي بتتنقل: UDP بيضيع، وTCP محتاج تأطير (framing)
// عشان الرسائل ما تلزقش في بعض، وTLS بيضيف شهادة ومصادقة.
// ==========================================================================
LAB.define({
  num: 85, id: 'syslog-transport', category: 'telemetry',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 7h7v10H3zM14 7h7v10h-7z"/><path d="M10 12h4"/></svg>',
  title: { ar: 'نقل Syslog: ضياع أو تأطير', en: 'Syslog transport: loss or framing' },
  subtitle: { ar: 'Syslog · UDP وTCP وTLS', en: 'Syslog · UDP, TCP, TLS' },
  card: {
    ar: 'UDP بيبعت وخلاص، وTCP لازم يقول الرسالة بتخلص فين — وTLS بيضيف إن الطرفين معروفين.',
    en: 'UDP sends and forgets, TCP has to say where a message ends — and TLS adds that both ends are known.'
  },
  fact: {
    ar: 'ثلاث طرق نقل لـ Syslog: (١) UDP (RFC 5426) على بورت ٥١٤: رسالة واحدة = حزمة واحدة، والحد ٢٠٤٨ بايت (أو ٤٨٠ للتوافق مع IPv4 القديم)، ومفيش ضمان وصول ولا ترتيب ولا تحكم في الازدحام — والحزم المفقودة بتضيع في صمت. (٢) TCP (RFC 6587): فيه طريقتان للتأطير: «Octet Counting» — رقم بعدد بايتات الرسالة ثم مسافة ثم الرسالة (مثال: "87 <34>1 2025-…"), ودي الأدق؛ أو «Non-Transparent-Framing» — الرسالة بتنتهي بحرف LF (0x0A)، وممنوع يكون جوّه الرسالة، فمحتاج escaping. (٣) TLS (RFC 5425) على بورت ٦٥١٤: نفس تأطير RFC 6587 لكن جوّه TLS، ومصادقة متبادلة بالشهادات (السيرفر بيتحقق من العميل والعميل من السيرفر) — عشان محدش يقدر يبعت سجلات مزيفة ولا يقراها. الاختيار العملي: UDP للأجهزة الضعيفة والكميات الكبيرة (بيتحمّل فقد)، وTCP لما السجل مهم (أمن، تدقيق)، وTLS لما السجل حساس أو الشبكة غير موثوقة. ونقطة مهمة: TCP بيفتح اتصال دايم، فلو انقطع، العميل بيعيد الاتصال وبيبعت تاني — وممكن يكرر رسائل، فالسجلات بتحتاج معرّف لتمييز التكرار.',
    en: 'Three ways to carry Syslog: (1) UDP (RFC 5426) on port 514: one message per datagram, a 2048-byte limit (or 480 for old IPv4 compatibility), with no delivery, ordering or congestion guarantee — lost datagrams vanish silently. (2) TCP (RFC 6587), with two framings: octet counting — a length in bytes, a space, then the message (for example “87 <34>1 2025-…”), which is the precise one; or non-transparent framing, where the message ends at LF (0x0A) and that byte must not appear inside, so escaping is needed. (3) TLS (RFC 5425) on port 6514: the same RFC 6587 framing inside TLS, with mutual certificate authentication (the server verifies the client and the client the server) — so nobody can inject fake logs or read them. The practical choice: UDP for weak devices and high volume (it tolerates loss), TCP when the record matters (security, audit), TLS when the record is sensitive or the network is untrusted. And note: TCP keeps a long-lived connection, so a break means reconnecting and resending — messages can duplicate, and logs need an identifier to spot the repeats.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الطرق الثلاثة وشوف الفرق في البايتات: UDP بدون تأطير، وTCP بـ Octet Counting (رقم ثم مسافة)، وTLS بنفس التأطير جوّه طبقة مشفّرة.',
    en: '<b>Try this:</b> switch between the three transports and see the bytes change: UDP with no framing, TCP with octet counting (a number then a space), and TLS with the same framing inside an encrypted layer.'
  },
  rfcLabel: 'RFC 6587 §3',
  sourceLabel: 'RFC 5426 (UDP), RFC 6587 §3 (TCP framing), RFC 5425 (TLS), RFC 5424 §6 (message)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6587.html#section-3',

  init: function (api) {
    var st = { mode: 'tcp' };

    var wireBody = api.card('wire', { ar: 'على السلك', en: 'On the wire' }, 'RFC 6587 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'المقارنة', en: 'The comparison' }, 'RFC 5425');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'النقل', en: 'Transport' }, { ar: 'ضمان', en: 'Guarantee' }, { ar: 'تأطير', en: 'Framing' }, { ar: 'مشفّر', en: 'Encrypted' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mOver = api.metric({ label: { ar: 'زيادة التأطير', en: 'Framing overhead' }, unit: 'B' });
    var mPort = api.metric({ label: { ar: 'البورت', en: 'Port' } });
    var mRel = api.metric({ label: { ar: 'موثوق؟', en: 'Reliable?' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'النقل', en: 'Transport' }, value: 'tcp',
      options: [{ value: 'udp', label: { ar: 'UDP 514', en: 'UDP 514' } },
                { value: 'tcp', label: { ar: 'TCP 601', en: 'TCP 601' } },
                { value: 'tls', label: { ar: 'TLS 6514', en: 'TLS 6514' } }],
      onchange: function (v) { st.mode = v; build(); }
    });

    function build() {
      var msg = '<34>1 2025-12-26T02:15:30.123456+02:00 web01 nginx 4711 ID47 - session opened';
      var bytes = [], fields, overhead = 0;
      var msgBytes = [];
      for (var i = 0; i < msg.length; i++) msgBytes.push(msg.charCodeAt(i) & 127);
      if (st.mode === 'udp') {
        bytes = msgBytes;
        fields = [
          { key: 'msg', name: { ar: 'الرسالة', en: 'The message' }, bit: 0, bits: bytes.length * 8, meaning: { ar: 'حزمة UDP واحدة = رسالة واحدة. مفيش تأطير، ومفيش تأكيد.', en: 'One UDP datagram = one message. No framing, no acknowledgement.' }, rfc: 'RFC 5426 §3.1' }
        ];
        mPort.set('514'); mRel.set(api.t('لأ', 'no'));
      } else if (st.mode === 'tcp') {
        var lenStr = String(msgBytes.length);
        bytes = [];
        for (var k = 0; k < lenStr.length; k++) bytes.push(lenStr.charCodeAt(k));
        bytes.push(0x20);
        bytes = bytes.concat(msgBytes);
        overhead = lenStr.length + 1;
        fields = [
          { key: 'count', name: { ar: 'عدد البايتات', en: 'Octet count' }, bit: 0, bits: (lenStr.length + 1) * 8, meaning: { ar: '"' + lenStr + ' " — الطول بالأرقام ثم مسافة: الطرف التاني يقرا الرقم وبعده بالظبط.', en: '“' + lenStr + ' ” — the length in digits then a space: the peer reads exactly that many bytes next.' }, rfc: 'RFC 6587 §3.4.1' },
          { key: 'msg', name: { ar: 'الرسالة', en: 'The message' }, bit: overhead * 8, bits: msgBytes.length * 8, meaning: { ar: 'الرسالة كما هي — بلا LF ولا حشو.', en: 'The message as is — no LF, no padding.' }, rfc: 'RFC 6587 §3.4.1' }
        ];
        mPort.set('601'); mRel.set(api.t('نعم', 'yes'));
      } else {
        // TLS: سجل TLS فيه الطول المقدّم ثم الرسالة المؤطّرة
        var inner = [];
        var len2 = String(msgBytes.length);
        for (var m = 0; m < len2.length; m++) inner.push(len2.charCodeAt(m));
        inner.push(0x20);
        inner = inner.concat(msgBytes);
        overhead = len2.length + 1 + 5 + 16; // تأطير + رأس سجل TLS + tag
        bytes = [0x17, 0x03, 0x03, ((inner.length + 16) >> 8) & 255, (inner.length + 16) & 255].concat(inner);
        for (var t = 0; t < 16; t++) bytes.push((0x5a + t) & 255);
        fields = [
          { key: 'rec', name: { ar: 'رأس سجل TLS', en: 'TLS record header' }, bit: 0, bits: 40, meaning: { ar: 'النوع ٢٣ = application data، والنسخة 0x0303، والطول.', en: 'Type 23 = application data, version 0x0303, and the length.' }, rfc: 'RFC 8446 §5.1' },
          { key: 'inner', name: { ar: 'التأطير جوّه TLS', en: 'Framing inside TLS' }, bit: 40, bits: inner.length * 8, meaning: { ar: 'نفس octet counting — لكن مشفّر، فمحدش شايف السجلات.', en: 'The same octet counting — but encrypted, so nobody sees the logs.' }, rfc: 'RFC 5425 §4.3' },
          { key: 'tag', name: { ar: 'AEAD tag', en: 'AEAD tag' }, bit: (40 + inner.length) * 8, bits: 128, meaning: { ar: '١٦ بايت مصادقة — أي تعديل بيرفض السجل.', en: '16 bytes of authentication — any edit rejects the record.' }, rfc: 'RFC 8446 §5.2' }
        ];
        mPort.set('6514'); mRel.set(api.t('نعم', 'yes'));
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: 'Syslog ' + st.mode.toUpperCase() + ' — ' + bytes.length + ' بايت', en: 'Syslog ' + st.mode.toUpperCase() + ' — ' + bytes.length + ' bytes' } });

      tbl.set([
        { cells: ['UDP 514', api.t('لا', 'none'), api.t('بدون', 'none'), api.t('لا', 'no')], on: st.mode === 'udp' },
        { cells: ['TCP 601', api.t('نعم', 'yes'), api.t('octet counting', 'octet counting'), api.t('لا', 'no')], on: st.mode === 'tcp' },
        { cells: ['TLS 6514', api.t('نعم', 'yes'), api.t('octet counting', 'octet counting'), api.t('نعم', 'yes')], on: st.mode === 'tls' }
      ]);
      mSize.set(String(bytes.length));
      mOver.set(String(overhead));
      log.clear();
      log.add(api.t('Syslog ' + st.mode.toUpperCase() + ' · ' + bytes.length + ' بايت · زيادة ' + overhead + ' بايت', 'Syslog ' + st.mode.toUpperCase() + ' · ' + bytes.length + ' bytes · ' + overhead + ' bytes overhead'), 'send');
      if (st.mode === 'udp') log.add(api.t('UDP: السجل اللي ضاع مش هيتعرف إنه ضاع — مناسب للسجلات الكتيرة غير الحرجة.', 'UDP: a lost log is never known to be lost — fine for high-volume, low-stakes records.'), 'warn');
      if (st.mode === 'tls') log.add(api.t('TLS بمصادقة متبادلة: السيرفر بيتحقق من الجهاز، فالجهاز المزوّر ما يقدرش يبعت سجلات.', 'TLS with mutual auth: the server verifies the device, so a rogue device cannot inject logs.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الرسالة واحدة والنقل بيغيّر كل حاجة: UDP بيراهن على الكمية، وTCP بيضمن الوصول بس محتاج تأطير، وTLS بيضيف السرّية والمصادقة. والاختيار بيتحدد بالسؤال: لو السجل ضاع، مين هيتأثر؟',
      '<b>Takeaway:</b> The message is the same and the transport changes everything: UDP bets on volume, TCP guarantees arrival but needs framing, and TLS adds secrecy and authentication. The choice follows one question: if this record is lost, who is hurt?'));
  }
});
