// ==========================================================================
// المحطة ٧٠ — gRPC: نداء دالة عبر HTTP/2 (gRPC, HTTP/2 RFC 7540)
// gRPC مش بروتوكول سلك جديد: هو HTTP/2 + ترويسات متفق عليها + رسالة
// بطول مقدّم. الفايدة إن كل بنية HTTP/2 (تعدد وضغط ترويسات) بقت مجانية.
// ==========================================================================
LAB.define({
  num: 70, id: 'grpc', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h8M4 16h8"/><path d="M14 12h6M17 9l3 3-3 3"/></svg>',
  title: { ar: 'gRPC: نداء دالة جوّه HTTP/2', en: 'gRPC: a function call inside HTTP/2' },
  subtitle: { ar: 'gRPC · ترويسات ورسالة بطول', en: 'gRPC · headers and a length-prefixed message' },
  card: {
    ar: 'مفيش بروتوكول جديد: POST على مسار، content-type محدد، ورسالة بـ ٥ بايت طول — والباقي شغل HTTP/2.',
    en: 'No new protocol: a POST to a path, a fixed content-type, and a message with a five-byte length — the rest is HTTP/2.'
  },
  fact: {
    ar: 'gRPC بيستخدم HTTP/2 (RFC 7540) كنقل: HEADERS فيه :method = POST، و:path = /package.Service/Method، وcontent-type = application/grpc (أو application/grpc+proto)، وte = trailers، ثم DATA، ثم TRAILERS وفيه grpc-status (٠ = نجاح، ٣ = معامل غلط، ٤ = انتهت المهلة، ٥ = غير موجود، ٧ = ممنوع، ٨ = الموارد خلصت، ١٤ = الخدمة مش متاحة). كل رسالة في الـ DATA ليها ٥ بايت مقدّمة: بايت compressed-flag (٠ أو ١)، ثم ٤ بايت طول big-endian. الرسالة نفسها Protobuf مش JSON — وده اللي بيخليها أصغر. ليه ده مهم؟ لأن HTTP/2 بيدّي: اتصال واحد لطلبات كتير (multiplexing)، وضغط ترويسات (HPACK) بيخلّي الترويسات المتكررة بايتات قليلة، وflow control لكل stream. عشان كده gRPC مناسب للخدمات الداخلية (microservices) اللي بتتكلم كتير — مش للويب العمومي، لأن المتصفحات مش بتسمح للـ JS بالتحكم الكامل في HTTP/2 (لازم gRPC-Web). والتواقيع: unary (طلب/رد)، server streaming، client streaming، bidirectional — كلها بتيجي مجانًا من تعدد الـ streams.',
    en: 'gRPC uses HTTP/2 (RFC 7540) as transport: HEADERS with :method = POST, :path = /package.Service/Method, content-type = application/grpc (or application/grpc+proto), and te = trailers; then DATA; then TRAILERS carrying grpc-status (0 success, 3 bad argument, 4 deadline exceeded, 5 not found, 7 permission denied, 8 resource exhausted, 14 unavailable). Every message in the DATA frames is preceded by five bytes: a compressed-flag byte (0 or 1) and a 4-byte big-endian length. The message itself is Protobuf, not JSON — which is what keeps it small. Why this matters: HTTP/2 brings many requests over one connection (multiplexing), header compression (HPACK) that turns repeated headers into a few bytes, and per-stream flow control. That is why gRPC suits internal service-to-service traffic rather than the public web — browsers do not let JavaScript control HTTP/2 fully (hence gRPC-Web). And the call types — unary, server streaming, client streaming, bidirectional — come free from stream multiplexing.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين unary وstreaming وشوف عدد رسائل DATA بيزيد في نفس الـ stream. وبص على أول ٥ بايت في DATA: بايت ٠ (مش مضغوط) ثم الطول ٤ بايت — أي قارئ لازم يقراهم قبل ما يفهم الرسالة.',
    en: '<b>Try this:</b> switch between unary and streaming and watch the DATA messages multiply on the same stream. And read the first five bytes of DATA: a zero flag then a 4-byte length — any reader must parse them before the message makes sense.'
  },
  rfcLabel: 'HTTP/2 RFC 7540 §6',
  sourceLabel: 'gRPC over HTTP/2 (grpc/grpc PROTOCOL-HTTP2.md), RFC 7540 §6 (frames), §4.3 (header compression), §5 (streams)',
  sourceUrl: 'https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md',

  init: function (api) {
    var st = { streaming: false, status: 0 };

    var wireBody = api.card('wire', { ar: 'DATA frame والرسالة', en: 'The DATA frame and the message' }, 'gRPC over HTTP/2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'ترويسات النداء', en: 'The call headers' }, 'gRPC over HTTP/2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الترويسة', en: 'Header' }, { ar: 'القيمة', en: 'Value' }, { ar: 'الطبقة', en: 'Layer' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mFrames = api.metric({ label: { ar: 'رسائل DATA', en: 'DATA messages' } });
    var mSize = api.metric({ label: { ar: 'حجم الرسالة', en: 'Message size' }, unit: 'B' });
    var mStream = api.metric({ label: { ar: 'Stream ID', en: 'Stream id' } });
    var mStatus = api.metric({ label: { ar: 'grpc-status', en: 'grpc-status' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع النداء', en: 'Call type' }, value: 'unary',
      options: [{ value: 'unary', label: { ar: 'Unary', en: 'Unary' } },
                { value: 'stream', label: { ar: 'Server streaming', en: 'Server streaming' } }],
      onchange: function (v) { st.streaming = v === 'stream'; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الحالة', en: 'Status' }, value: '0',
      options: [{ value: '0', label: { ar: '٠ نجاح', en: '0 OK' } },
                { value: '4', label: { ar: '٤ مهلة', en: '4 deadline' } },
                { value: '14', label: { ar: '١٤ مش متاحة', en: '14 unavailable' } }],
      onchange: function (v) { st.status = Number(v); build(); }
    });

    function build() {
      // DATA frame: رأس ٩ بايت (الطول ٣ بايت، النوع ٠، flags ٠، stream id) ثم الرسالة
      var msgs = st.streaming ? 3 : 1;
      var payloads = [];
      for (var m = 0; m < msgs; m++) {
        // رسالة protobuf شكلية: 0x0a (field 1, length-delimited) + طول + نص
        var text = st.streaming ? 'tick-' + (m + 1) : 'hello';
        var pb = [0x0a, text.length];
        for (var i = 0; i < text.length; i++) pb.push(text.charCodeAt(i));
        // مقدّمة gRPC: compressed=0 + طول ٤ بايت
        var pre = [0x00, 0, 0, 0, pb.length];
        payloads.push(pre.concat(pb));
      }
      var frameBody = [];
      payloads.forEach(function (p) { frameBody = frameBody.concat(p); });
      var len = frameBody.length;
      var frame = [(len >> 16) & 255, (len >> 8) & 255, len & 255, 0x00, 0x00, 0x00, 0x00, 0x01].concat(frameBody);
      var offMsg = 9;
      var offPre = offMsg;

      wire.set({ bytes: frame, fields: [
        { key: 'flen', name: { ar: 'طول الإطار', en: 'Frame length' }, bit: 0, bits: 24,
          meaning: { ar: len + ' بايت — طول حمولة الإطار بس (بدون الرأس).', en: len + ' bytes — the frame payload only, without the header.' }, rfc: 'RFC 7540 §4.2' },
        { key: 'ftype', name: { ar: 'نوع الإطار', en: 'Frame type' }, bit: 24, bits: 8,
          meaning: { ar: '٠ = DATA.', en: '0 = DATA.' }, rfc: 'RFC 7540 §6.1' },
        { key: 'fflags', name: { ar: 'Flags', en: 'Flags' }, bit: 32, bits: 8,
          meaning: { ar: '٠ — مفيش END_STREAM (لسه فيه trailers جاية).', en: '0 — no END_STREAM (trailers still follow).' }, rfc: 'RFC 7540 §6.1' },
        { key: 'sid', name: { ar: 'Stream ID', en: 'Stream id' }, bit: 40, bits: 32,
          meaning: { ar: '١ — كل نداء على stream مستقل، وعشرات النداءات على نفس الاتصال.', en: '1 — every call gets its own stream, dozens over one connection.' }, rfc: 'RFC 7540 §5.1.1' },
        { key: 'pre', name: { ar: 'مقدّمة gRPC (٥ بايت)', en: 'gRPC prefix (5 bytes)' }, bit: offPre * 8, bits: 40,
          meaning: { ar: 'بايت ٠ = مش مضغوط، ثم ٤ بايت طول الرسالة (big-endian).', en: 'A zero byte meaning not compressed, then the 4-byte message length (big-endian).' }, rfc: 'gRPC PROTOCOL-HTTP2 §3' },
        { key: 'pb', name: { ar: 'رسالة Protobuf', en: 'Protobuf message' }, bit: (offPre + 5) * 8, bits: payloads[0].slice(5).length * 8,
          meaning: { ar: '0x0a = الحقل ١ بطول مقدّم، ثم الطول، ثم القيمة — ترميز ثنائي مش JSON.', en: '0x0a = field 1, length-delimited, then the length and the value — binary, not JSON.' }, rfc: 'Protobuf encoding' },
        { key: 'more', name: { ar: 'رسائل إضافية', en: 'More messages' }, bit: (offPre + payloads[0].length) * 8, bits: st.streaming ? (len - payloads[0].length) * 8 : 0,
          meaning: { ar: 'كل رسالة ليها مقدّمتها الخاصة — والبثّ هو مجرد رسائل متتالية على نفس الـ stream.', en: 'Each message has its own prefix — streaming is just messages in sequence on the same stream.' }, rfc: 'gRPC PROTOCOL-HTTP2 §3' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'DATA frame — ' + frame.length + ' بايت (' + msgs + ' رسالة)', en: 'DATA frame — ' + frame.length + ' bytes (' + msgs + ' message' + (msgs > 1 ? 's' : '') + ')' } });

      tbl.set([
        { cells: [':method', 'POST', 'HTTP/2'] },
        { cells: [':path', '/sensors.SensorService/Read', 'HTTP/2'], on: true },
        { cells: ['content-type', 'application/grpc+proto', 'gRPC'] },
        { cells: ['te', 'trailers', 'gRPC'] },
        { cells: ['grpc-timeout', '5S', 'gRPC'] },
        { cells: ['grpc-status', String(st.status), 'trailers'] }
      ]);
      mFrames.set(String(msgs));
      mSize.set(String(payloads[0].length - 5));
      mStream.set('1');
      mStatus.set(String(st.status));
      log.clear();
      log.add(api.t('HEADERS: POST /sensors.SensorService/Read · application/grpc+proto', 'HEADERS: POST /sensors.SensorService/Read · application/grpc+proto'), 'send');
      log.add(api.t('DATA: ' + msgs + ' رسالة، كل واحدة بـ ٥ بايت مقدّمة', 'DATA: ' + msgs + ' message' + (msgs > 1 ? 's' : '') + ', each with a 5-byte prefix'), 'send');
      log.add(api.t('TRAILERS: grpc-status = ' + st.status + (st.status === 0 ? ' (نجاح)' : st.status === 4 ? ' (انتهت المهلة)' : ' (الخدمة مش متاحة)'), 'TRAILERS: grpc-status = ' + st.status + (st.status === 0 ? ' (success)' : st.status === 4 ? ' (deadline exceeded)' : ' (service unavailable)')), st.status === 0 ? 'ok' : 'err');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> gRPC مش بروتوكول جديد — هو HTTP/2 بترويسات متفق عليها وقاعدة ٥ بايت. الفايدة الحقيقية إنه ورث من HTTP/2 حاجات كانت هتتعمل من الأول: اتصال واحد لنداءات كتير، وضغط ترويسات، وتحكّم في التدفّق لكل stream. والعيب إنه مش بيشتغل في المتصفح من غير gRPC-Web.',
      '<b>Takeaway:</b> gRPC is not a new protocol — it is HTTP/2 with agreed headers and a five-byte rule. The real gain is inheriting what HTTP/2 already solved: one connection for many calls, header compression, and per-stream flow control. The cost is that it does not work in a browser without gRPC-Web.'));
  }
});
