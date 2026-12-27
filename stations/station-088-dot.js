// ==========================================================================
// المحطة ٨٨ — DoT وDoQ: DNS على TLS وعلى QUIC (RFC 7858, RFC 9250)
// بدل ما تلفّ الاستعلام في HTTP، تقدر تحطه مباشرة على TLS — أو على QUIC
// اللي بيشيل مشكلة انسداد الرأس في TCP.
// ==========================================================================
LAB.define({
  num: 88, id: 'dot', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
  title: { ar: 'DoT وDoQ: DNS مشفّر بلا HTTP', en: 'DoT and DoQ: encrypted DNS without HTTP' },
  subtitle: { ar: 'DNS over TLS · DNS over QUIC', en: 'DNS over TLS · DNS over QUIC' },
  card: {
    ar: 'DoT بيحط رسالة DNS جوّه TLS مباشرة على ٨٥٣، وDoQ بيحطها جوّه stream على QUIC — من غير رأس HTTP.',
    en: 'DoT puts the DNS message directly inside TLS on 853, and DoQ puts it on a QUIC stream — no HTTP header at all.'
  },
  fact: {
    ar: 'DoT (RFC 7858) على TCP ٨٥٣: اتصال TLS عادي، وجوّه رسائل DNS بتأطير الطول (٢ بايت طول ثم الرسالة) — نفس تأطير DNS على TCP في RFC 1035 §4.2.2. مفيش HTTP خالص، فالحجم أقل من DoH، والمصادقة بالشهادة (والـ SPKI pinning اختياري). DoQ (RFC 9250) على UDP ٨٥٣: كل استعلام على stream مستقل في QUIC، وكل stream بيبدأ بـ ٢ بايت طول ثم الرسالة، والـ stream بيتقفل بعد الرد. الميزة الكبيرة: مفيش انسداد رأس (head-of-line blocking) — استعلام بطيء ما بيوقفش اللي بعده، وده اللي بيحصل في DoT/DoH فوق TCP. وكمان QUIC بيعمل مصافحة 0-RTT للاتصالات المتكررة. الثمن: UDP ممكن يتفلتر في شبكات كتير، وQUIC على المعالج أغلى. الفرق العملي بين الثلاثة: DNS عادي = واضح وسريع وبلا خصوصية؛ DoT = مشفّر وبسيط، لكن كل اتصال TCP؛ DoH = مشفّر ومختلط مع الويب، لكن رأس HTTP كبير؛ DoQ = مشفّر وبدون انسداد رأس، لكن UDP. والملاحظة المهمة: الثلاثة بيحموا الاستعلام من المراقب، لكن كلهم بيعتمدوا على شهادة السيرفر — يعني الثقة انتقلت من الشبكة لمزوّد الـ DNS.',
    en: 'DoT (RFC 7858) on TCP 853: an ordinary TLS connection, with DNS messages inside using length framing (a 2-byte length then the message) — the same framing DNS uses on TCP in RFC 1035 §4.2.2. No HTTP at all, so it is smaller than DoH, with certificate authentication (SPKI pinning optional). DoQ (RFC 9250) on UDP 853: each query on its own QUIC stream, every stream starting with a 2-byte length then the message, and the stream closed after the answer. The big gain: no head-of-line blocking — a slow query does not hold up the next one, which is exactly what happens in DoT/DoH over TCP. QUIC also offers 0-RTT on repeat connections. The cost: UDP is filtered in many networks, and QUIC is more expensive on the CPU. The practical difference: plain DNS is visible, fast and private in name only; DoT is encrypted and simple but one TCP connection; DoH is encrypted and blended with the web but carries an HTTP header; DoQ is encrypted without head-of-line blocking but needs UDP. And the note that matters: all three protect the query from an observer, and all three rest on the server certificate — trust moved from the network to the DNS provider.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الثلاثة وشوف الفرق في البايتات: DoT فيه تأطير ٢ بايت بس، وDoH فيه رأس HTTP كامل، وDoQ فيه معرّف stream وطول. وبص على «انسداد رأس»: في TCP استعلام بطيء بيأخّر اللي بعده.',
    en: '<b>Try this:</b> switch between the three and see the bytes differ: DoT carries just a 2-byte length, DoH a whole HTTP header, DoQ a stream id plus length. And watch “head-of-line”: over TCP a slow query delays the next one.'
  },
  rfcLabel: 'RFC 7858 §3',
  sourceLabel: 'RFC 7858 §3 (DoT), RFC 1035 §4.2.2 (TCP framing), RFC 9250 §4 (DoQ), RFC 9000 (QUIC streams)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7858.html#section-3',

  init: function (api) {
    var st = { mode: 'dot' };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 7858 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الثلاثة', en: 'The three' }, 'RFC 7858 / 9250');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'البند', en: 'Item' }, { ar: 'DoT', en: 'DoT' }, { ar: 'DoQ', en: 'DoQ' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mOver = api.metric({ label: { ar: 'زيادة', en: 'Overhead' }, unit: 'B' });
    var mPort = api.metric({ label: { ar: 'البورت', en: 'Port' } });
    var mHol = api.metric({ label: { ar: 'انسداد رأس', en: 'Head-of-line' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'النقل', en: 'Transport' }, value: 'dot',
      options: [{ value: 'dot', label: { ar: 'DoT', en: 'DoT' } },
                { value: 'doq', label: { ar: 'DoQ', en: 'DoQ' } },
                { value: 'plain', label: { ar: 'DNS عادي', en: 'plain DNS' } }],
      onchange: function (v) { st.mode = v; build(); }
    });

    function dnsMsg() {
      var q = [0x2a, 0x1c, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
      var name = [7].concat('example'.split('').map(function (c) { return c.charCodeAt(0); }))
        .concat([3]).concat('com'.split('').map(function (c) { return c.charCodeAt(0); })).concat([0]);
      return q.concat(name, [0, 1, 0, 1]);
    }

    function build() {
      var msg = dnsMsg();
      var bytes, fields, overhead;
      if (st.mode === 'plain') {
        bytes = msg;
        overhead = 0;
        fields = [
          { key: 'msg', name: { ar: 'رسالة DNS', en: 'The DNS message' }, bit: 0, bits: msg.length * 8, meaning: { ar: 'على UDP ٥٣، واضحة تمامًا: أي حد على المسار يشوف السؤال.', en: 'On UDP 53, fully readable: anyone on the path sees the question.' }, rfc: 'RFC 1035 §4.1' }
        ];
        mPort.set('53'); mHol.set('—');
      } else if (st.mode === 'dot') {
        bytes = [((msg.length) >> 8) & 255, msg.length & 255].concat(msg);
        overhead = 2;
        fields = [
          { key: 'len', name: { ar: 'طول (٢ بايت)', en: 'Length (2 bytes)' }, bit: 0, bits: 16, meaning: { ar: 'تأطير TCP: ٢ بايت طول ثم الرسالة — نفس RFC 1035 §4.2.2، جوّه TLS.', en: 'TCP framing: a 2-byte length then the message — RFC 1035 §4.2.2, inside TLS.' }, rfc: 'RFC 7858 §3.3' },
          { key: 'msg', name: { ar: 'رسالة DNS', en: 'The DNS message' }, bit: 16, bits: msg.length * 8, meaning: { ar: 'الاستعلام مشفّر — مفيش حد شايفه.', en: 'The query is encrypted — nobody sees it.' }, rfc: 'RFC 7858 §3' }
        ];
        mPort.set('853'); mHol.set(api.t('نعم (TCP)', 'yes (TCP)'));
      } else {
        // DoQ: معرّف stream (QUIC varint مبسّط) + طول + رسالة
        bytes = [0x08, ((msg.length) >> 8) & 255, msg.length & 255].concat(msg);
        overhead = 3;
        fields = [
          { key: 'stream', name: { ar: 'معرّف stream', en: 'Stream id' }, bit: 0, bits: 8, meaning: { ar: 'كل استعلام على stream مستقل — استعلام بطيء ما بيوقفش اللي بعده.', en: 'Every query on its own stream — a slow query does not hold up the next one.' }, rfc: 'RFC 9250 §4.2' },
          { key: 'len', name: { ar: 'طول (٢ بايت)', en: 'Length (2 bytes)' }, bit: 8, bits: 16, meaning: { ar: 'نفس تأطير DoT — بس جوّه stream من QUIC.', en: 'The same framing as DoT — but inside a QUIC stream.' }, rfc: 'RFC 9250 §4.2' },
          { key: 'msg', name: { ar: 'رسالة DNS', en: 'The DNS message' }, bit: 24, bits: msg.length * 8, meaning: { ar: 'مشفّر بمفاتيح QUIC (TLS 1.3) — ومفيش رأس HTTP خالص.', en: 'Encrypted with QUIC’s TLS 1.3 keys — and no HTTP header at all.' }, rfc: 'RFC 9001' }
        ];
        mPort.set('853/udp'); mHol.set(api.t('لأ', 'no'));
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: (st.mode === 'dot' ? 'DoT' : st.mode === 'doq' ? 'DoQ' : 'DNS') + ' — ' + bytes.length + ' بايت', en: (st.mode === 'dot' ? 'DoT' : st.mode === 'doq' ? 'DoQ' : 'DNS') + ' — ' + bytes.length + ' bytes' } });

      tbl.set([
        { cells: [api.t('البورت', 'Port'), '853/tcp', '853/udp'], on: true },
        { cells: [api.t('التأطير', 'Framing'), api.t('٢ بايت طول', '2-byte length'), api.t('stream + طول', 'stream + length')] },
        { cells: [api.t('انسداد رأس', 'Head-of-line'), api.t('موجود', 'present'), api.t('مفيش', 'none')] },
        { cells: [api.t('المصافحة', 'Handshake'), 'TLS 1.3', 'QUIC (TLS 1.3)'] },
        { cells: [api.t('الزيادة', 'Overhead'), api.t('~٢ بايت + TLS', '~2 bytes + TLS'), api.t('~٣ بايت + QUIC', '~3 bytes + QUIC')] }
      ]);
      mSize.set(String(bytes.length));
      mOver.set(String(overhead));
      log.clear();
      log.add(api.t((st.mode === 'dot' ? 'DoT' : st.mode === 'doq' ? 'DoQ' : 'DNS') + ' · ' + bytes.length + ' بايت', (st.mode === 'dot' ? 'DoT' : st.mode === 'doq' ? 'DoQ' : 'DNS') + ' · ' + bytes.length + ' bytes'), 'send');
      if (st.mode === 'plain') log.add(api.t('DNS عادي: كل استعلام مكشوف، وأي حد على المسار يقدر يعدّل الرد.', 'Plain DNS: every query is visible, and anyone on the path can rewrite the answer.'), 'err');
      if (st.mode === 'doq') log.add(api.t('DoQ: مفيش انسداد رأس — لكن UDP ممكن يتفلتر، فمحتاج fallback لـ DoT.', 'DoQ: no head-of-line blocking — but UDP may be filtered, so a DoT fallback is needed.'), 'ok');
      if (st.mode === 'dot') log.add(api.t('DoT: أبسط من DoH (مفيش رأس HTTP) لكن كل الاتصال TCP، فاستعلام بطيء بيأخّر اللي بعده.', 'DoT: simpler than DoH (no HTTP header) but the connection is TCP, so a slow query delays the next.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الثلاثة بيحموا نفس الحاجة (الاستعلام) بطرق مختلفة: DoH بيخفي إنه DNS أصلًا، وDoT أبسط وأصغر، وDoQ بيشيل انسداد الرأس. وكلهم بيثبتوا الثقة في شهادة المزوّد — يعني الخصوصية اتحسّنت، والمركزية زادت.',
      '<b>Takeaway:</b> All three protect the same thing (the query) differently: DoH hides that it is DNS at all, DoT is simpler and smaller, DoQ removes head-of-line blocking. All three rest on the provider’s certificate — privacy improved, and centralisation with it.'));
  }
});
