// ==========================================================================
// المحطة ١١ — رسالة UDP والمجموع الاختباري (RFC 768)
// ثمانية بايتات فقط: منفذين، طول، ومجموع اختباري على هيدر زائف.
// المحطة بتخلي المستخدم يشوف الهيدر الزائف نفسه، وليه المجموع بيغطي عناوين IP.
// ==========================================================================
LAB.define({
  num: 11, id: 'udp', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="8" width="18" height="8" rx="2"/><path d="M7 8v8M13 8v8"/></svg>',
  title: { ar: 'UDP: ثمانية بايتات وبس', en: 'UDP: eight bytes and nothing else' },
  subtitle: { ar: 'UDP · الرسم البياني', en: 'UDP · datagram' },
  card: {
    ar: 'منفذين وطول ومجموع اختباري. مفيش ترتيب، مفيش إعادة إرسال، مفيش نافذة — وده بالظبط اللي بيخليه سريع.',
    en: 'Two ports, a length and a checksum. No order, no retransmission, no window, which is exactly why it is fast.'
  },
  fact: {
    ar: 'هيدر UDP ثمانية بايتات: منفذ المصدر، منفذ الوجهة، الطول (هيدر + بيانات، ٨ على الأقل)، والمجموع الاختباري. المجموع بيتحسب على «هيدر زائف» فيه عنوان IP المصدر والوجهة والبروتوكول (١٧) والطول — يعني لو الرزمة وصلت لجهاز غلط بنفس المنافذ، المجموع هيفشل. في IPv4 القيمة صفر معناها «مش محسوب» (اختياري)، وفي IPv6 الحساب إلزامي. UDP بلا اتصال: كل رسم بياني مستقل، والترتيب وإعادة الإرسال مسؤولية التطبيق (أو بروتوكول فوقه زي QUIC). الطول الأقصى محدود بحجم رزمة IP: ٦٥٥٠٧ بايت في IPv4 مع هيدر ٢٠ بايت، وده اللي بيخلي التطبيقات تستخدم تجزئة على مستوى التطبيق.',
    en: 'The UDP header is eight bytes: source port, destination port, length (header plus data, at least 8) and checksum. The checksum covers a pseudo-header holding the source and destination IP addresses, the protocol (17) and the length, so a datagram delivered to the wrong host on the same ports fails it. In IPv4 the value zero means not computed (optional); in IPv6 it is mandatory. UDP is connectionless: every datagram is independent, and ordering and retransmission are the application\'s problem (or that of a protocol above it, such as QUIC). The maximum size is bounded by the IP packet: 65507 bytes in IPv4 with a 20-byte header, which is why applications do their own fragmentation.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل حساب المجموع — في IPv4 بيتبعت صفر ومعناها «مش محسوب». بعدها غيّر عنوان المصدر في الهيدر الزائف وشوف المجموع بيتغيّر من غير ما أي بايت في رسالة UDP نفسها يتغيّر.',
    en: '<b>Try this:</b> switch the checksum off: in IPv4 it is sent as zero, meaning not computed. Then change the source address in the pseudo-header and watch the checksum change while not one byte of the UDP datagram itself moves.'
  },
  rfcLabel: 'RFC 768',
  sourceLabel: 'RFC 768 (UDP); RFC 8200 §8.1 (mandatory checksum in IPv6)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc768.html',

  init: function (api) {
    var st = { sport: 51234, dport: 53, payload: 29, csumOn: true, src: 0xC0A8010A, dst: 0x08080808 };
    var payload = [];
    // حمولة نموذجية: استعلام DNS بسيط (معرّف 0x1234، سؤال A لـ example.com)
    var dnsQuery = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01];
    for (var i = 0; i < st.payload; i++) payload.push(dnsQuery[i % dnsQuery.length]);

    var body = api.card('wire', { ar: 'الرسم البياني على السلك', en: 'The datagram on the wire' }, 'RFC 768');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 1 });

    var pseudoBody = api.card('stage', { ar: 'الهيدر الزائف: الجزء اللي مش على السلك', en: 'The pseudo-header: the part that never travels' }, 'RFC 768');
    var map = LAB.fieldmap(pseudoBody, {});

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mLen = api.metric({ label: { ar: 'حقل الطول', en: 'Length field' }, unit: 'B' });
    var mSum = api.metric({ label: { ar: 'المجموع الاختباري', en: 'Checksum' } });
    var mOver = api.metric({ label: { ar: 'الحمولة', en: 'Payload' }, unit: 'B' });
    var mMax = api.metric({ label: { ar: 'أقصى حمولة IPv4', en: 'Max IPv4 payload' }, unit: 'B' });

    api.ui.slider(api.panel, { label: { ar: 'منفذ المصدر', en: 'Source port' }, min: 1, max: 65535, value: st.sport, oninput: function (v) { st.sport = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'منفذ الوجهة', en: 'Destination port' }, min: 1, max: 65535, value: st.dport, oninput: function (v) { st.dport = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'حجم الحمولة', en: 'Payload size' }, min: 0, max: 1400, value: st.payload, format: function (v) { return LAB.fmt(v) + ' B'; }, oninput: function (v) { st.payload = v; update(); } });
    api.ui.toggle(api.panel, {
      label: { ar: 'احسب المجموع الاختباري', en: 'Compute the checksum' }, value: true,
      onLabel: { ar: 'محسوب', en: 'computed' }, offLabel: { ar: 'صفر (غير محسوب)', en: 'zero (not computed)' },
      onchange: function (v) { st.csumOn = v; update(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'عنوان المصدر في الهيدر الزائف', en: 'Source address in the pseudo-header' }, value: 'a',
      options: [{ value: 'a', label: { ar: '192.168.1.10', en: '192.168.1.10' } }, { value: 'b', label: { ar: '10.0.0.7', en: '10.0.0.7' } }],
      onchange: function (v) { st.src = v === 'a' ? 0xC0A8010A : 0x0A000007; update(); }
    });

    function update() {
      var data = [];
      for (var i = 0; i < st.payload; i++) data.push(dnsQuery[i % dnsQuery.length]);
      var len = 8 + data.length;
      var seg = LAB.buildUdp({
        sport: st.sport, dport: st.dport, data: data,
        csum: st.csumOn ? null : 0, srcIP: st.src, dstIP: st.dst
      });
      // في IPv4 «صفر» معناها مش محسوب — بنفرضها بعد البناء عشان تبان زي السلك.
      if (!st.csumOn) { seg[6] = 0; seg[7] = 0; }
      var fields = LAB.f.udp().concat([
        { key: 'data', name: { ar: 'البيانات', en: 'Data' }, bit: 64, bits: data.length * 8,
          meaning: { ar: 'حمولة UDP — هنا استعلام DNS كامل. البروتوكول اللي فوق هو اللي بيفهمها.', en: 'The UDP payload — here a complete DNS query. Only the protocol above understands it.' }, rfc: 'RFC 768' }
      ]);
      wire.set({ bytes: seg, fields: fields, bitWords: 1,
        title: { ar: 'UDP — ' + len + ' بايت (٨ هيدر + ' + data.length + ' بيانات)', en: 'UDP — ' + len + ' bytes (8 header + ' + data.length + ' data)' } });

      // الهيدر الزائف: مش بيتحسب على السلك، بس داخل في المجموع.
      map.set([
        { key: 'psrc', name: { ar: 'عنوان المصدر', en: 'Source address' }, bit: 0, bits: 32 },
        { key: 'pdst', name: { ar: 'عنوان الوجهة', en: 'Destination address' }, bit: 32, bits: 32 },
        { key: 'pzero', name: { ar: 'صفر', en: 'zero' }, bit: 64, bits: 8 },
        { key: 'pproto', name: { ar: 'البروتوكول ١٧', en: 'protocol 17' }, bit: 72, bits: 8 },
        { key: 'plen', name: { ar: 'طول UDP', en: 'UDP length' }, bit: 80, bits: 16 }
      ]);
      var sum = (seg[6] << 8) | seg[7];
      mLen.set(String(len)); mSum.set('0x' + LAB.hx(sum, 4)); mOver.set(String(data.length));
      mMax.set('65507');
      log.add('datagram ' + len + ' B · checksum ' + (st.csumOn ? '0x' + LAB.hx(sum, 4) : '0x0000 (not computed)') + ' · pseudo-header src ' +
        (st.src === 0xC0A8010A ? '192.168.1.10' : '10.0.0.7'), 'send');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> UDP بيوصّل بايتات لمنفذ، وبس. المجموع الاختباري بيغطي الهيدر الزائف عشان يمسك التسليم الغلط، لكنه ما بيضمنش وصول ولا ترتيب — أي ضمان فوق كده لازم يتبني فوق UDP، وده اللي QUIC بيعمله بالظبط.',
      '<b>Takeaway:</b> UDP delivers bytes to a port and nothing more. The checksum covers the pseudo-header to catch misdelivery, but it guarantees neither delivery nor order; every stronger guarantee has to be built on top, which is exactly what QUIC does.'));
  }
});
