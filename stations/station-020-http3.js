// ==========================================================================
// المحطة ٢٠ — HTTP/3 فوق QUIC (RFC 9114، QPACK في RFC 9204)
// الرسالة نفسها اتغيّرت: مفيش أطر على «اتصال» — كل تدفق QUIC هو رسالة،
// والأطر بترميز varint، والترويسات بضغط QPACK.
// ==========================================================================
LAB.define({
  num: 20, id: 'http3', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h5l2-5 3 10 2-5h6"/></svg>',
  title: { ar: 'HTTP/3: الرسالة جوه تدفق QUIC', en: 'HTTP/3: the message lives inside a QUIC stream' },
  subtitle: { ar: 'HTTP/3 · الرسالة', en: 'HTTP/3 · the message' },
  card: {
    ar: 'كل طلب على تدفق QUIC مستقل: ضياع في طلب مش بيوقف الباقي. والأطر بترميز varint، والترويسات بضغط QPACK.',
    en: 'Each request rides its own QUIC stream, so loss in one does not stall the others. Frames use varints, headers use QPACK.'
  },
  fact: {
    ar: 'HTTP/3 (RFC 9114) مش HTTP/2 على QUIC: الرسالة اتبنت من جديد. الإطار = نوع (varint) + طول (varint) + حمولة (§7.2). الأنواع: DATA 0x0، HEADERS 0x1، SETTINGS 0x4، GOAWAY 0x7. كل طلب-response بياخد تدفق ثنائي الاتجاه من QUIC، ومفيش «ترتيب عالمي» بين التدفقات — وده اللي بيشيل حجز الرأس نهائيًا. الترويسات بتتضغط بـ QPACK (RFC 9204) اللي بيحل مشكلة HPACK مع التدفقات المستقلة: HPACK كان بيعتمد على الترتيب، فبقى فيه تدفقان إضافيان (encoder وdecoder) لتحديث الجدول الديناميكي بدون ما يعطّل التدفقات. وفيه تدفق تحكّم واحد (نوع 0x0) بيبدأ بـ SETTINGS، وتدفق push (نوع 0x1) للدفع. ملاحظة مهمة: الترتيب بين HEADERS وDATA في نفس التدفق محفوظ — اللي اتحرر هو الترتيب بين الطلبات المختلفة.',
    en: 'HTTP/3 (RFC 9114) is not HTTP/2 over QUIC: the message was rebuilt. A frame is a varint type, a varint length and a payload (§7.2). Types: DATA 0x0, HEADERS 0x1, SETTINGS 0x4, GOAWAY 0x7. Every request-response takes its own bidirectional QUIC stream, and there is no global ordering between streams, which removes head-of-line blocking for good. Headers are compressed with QPACK (RFC 9204), which fixes what HPACK could not do with independent streams: HPACK relied on ordering, so QPACK adds two unidirectional streams (encoder and decoder) to update the dynamic table without stalling request streams. There is one control stream (type 0x0) that begins with SETTINGS, and a push stream (type 0x1) for server push. One important detail: ordering inside a single stream is preserved — HEADERS then DATA always arrive in that order. What is freed is ordering between different requests.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ابعت HEADERS بعدين DATA على نفس التدفق — الترتيب محفوظ. بعدها ابعت SETTINGS على تدفق التحكّم: ده تدفق اتجاه واحد نوعه 0x0، ومش بيتخلط مع أي طلب.',
    en: '<b>Try this:</b> send HEADERS then DATA on the same stream: order is preserved. Then send SETTINGS on the control stream — a unidirectional stream of type 0x0 that never mixes with a request.'
  },
  rfcLabel: 'RFC 9114 · RFC 9204',
  sourceLabel: 'RFC 9114 §4–7 (streams, frames); RFC 9204 §3 (QPACK)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2',

  init: function (api) {
    var sent = 0;
    var body = api.card('wire', { ar: 'الإطار على السلك', en: 'The frame on the wire' }, 'RFC 9114 §7.2');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 1 });

    var seqBody = api.card('stage', { ar: 'التدفقات', en: 'The streams' }, 'RFC 9114 §6');
    var seq = LAB.seq(seqBody, { peers: [{ id: 'c', label: { ar: 'العميل', en: 'client' } }, { id: 's', label: { ar: 'السيرفر', en: 'server' } }] });

    var tblBody = api.card('extra', { ar: 'أنواع التدفقات', en: 'Stream types' }, 'RFC 9114 §6.2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'النوع', en: 'Type' }, { ar: 'الاتجاه', en: 'Direction' }, { ar: 'الوظيفة', en: 'Purpose' }] });
    tbl.set([
      ['0x0', 'uni', 'control stream — SETTINGS first'],
      ['0x1', 'uni', 'push stream'],
      ['0x2', 'uni', 'QPACK encoder stream'],
      ['0x3', 'uni', 'QPACK decoder stream'],
      ['—', 'bidi', 'request / response stream']
    ]);

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mFrames = api.metric({ label: { ar: 'إطارات', en: 'Frames' } });
    var mBytes = api.metric({ label: { ar: 'بايتات', en: 'Bytes' } });
    var mStreams = api.metric({ label: { ar: 'تدفقات', en: 'Streams' } });
    var mOrder = api.metric({ label: { ar: 'حجز الرأس', en: 'Head-of-line' } });

    // ترميز varint في QUIC/HTTP3: أقل من ٦٤ = بايت واحد.
    function vi(v) {
      if (v < 64) return [v];
      if (v < 16384) return [0x40 | (v >> 8), v & 255];
      return [0x80 | ((v >> 24) & 63), (v >> 16) & 255, (v >> 8) & 255, v & 255];
    }
    function frame(type, payload) {
      return vi(type).concat(vi(payload.length), payload);
    }

    var bHead = api.ui.button(api.panel, { label: { ar: 'HEADERS (QPACK)', en: 'HEADERS (QPACK)' }, onclick: function () { sendHeaders(); } });
    var bData = api.ui.button(api.panel, { label: { ar: 'DATA ٥١٢ بايت', en: 'DATA, 512 bytes' }, onclick: function () { sendData(); } });
    var bSet = api.ui.button(api.panel, { label: { ar: 'SETTINGS على تدفق التحكّم', en: 'SETTINGS on the control stream' }, kind: 'alt', onclick: function () { sendSettings(); } });
    var bRes = api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { sent = 0; seq.clear(); log.clear(); paint(); } });

    // بلوك QPACK مبسّط: :method GET (static 17)، :scheme https (static 23)، :path / (static 1)
    var qpack = [0x50 | 0x0f, 0x27, 0x00, 0x01];

    function show(bytes, title) {
      var fields = [
        { key: 'type', name: { ar: 'نوع الإطار', en: 'Frame type' }, bit: 0, bits: 8, meaning: { ar: 'varint: 0x0 DATA، 0x1 HEADERS، 0x4 SETTINGS، 0x7 GOAWAY.', en: 'varint: 0x0 DATA, 0x1 HEADERS, 0x4 SETTINGS, 0x7 GOAWAY.' }, rfc: 'RFC 9114 §7.2' },
        { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 8, bits: 8, meaning: { ar: 'طول الحمولة بترميز varint — مش شامل النوع والطول.', en: 'Payload length as a varint, excluding type and length.' }, rfc: 'RFC 9114 §7.2' },
        { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: 16, bits: Math.max(8, (bytes.length - 2) * 8), meaning: { ar: 'بيانات الإطار — ترويسات QPACK أو جسم.', en: 'The frame payload — QPACK headers or body bytes.' }, rfc: 'RFC 9114 §7.2' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 1, title: title });
    }

    function sendHeaders() {
      var payload = [];
      for (var i = 0; i < 8; i++) payload.push(qpack[i % qpack.length]);
      var bytes = frame(0x1, payload);
      show(bytes, { ar: 'HEADERS — بلوك QPACK', en: 'HEADERS — a QPACK block' });
      seq.add({ from: 'c', to: 's', label: 'HEADERS (stream 0, QPACK)', note: { ar: 'ترتيب داخل التدفق محفوظ', en: 'order inside the stream is kept' } });
      log.add('HEADERS frame, ' + payload.length + ' B QPACK block, on the request stream', 'send');
      sent++; paint();
    }
    function sendData() {
      var payload = [];
      for (var i = 0; i < 8; i++) payload.push(0x3c + i);
      var bytes = frame(0x0, payload);
      show(bytes, { ar: 'DATA — ٥١٢ بايت (أول ٨ للعرض)', en: 'DATA — 512 bytes (first 8 shown)' });
      seq.add({ from: 'c', to: 's', label: 'DATA (same stream)', note: { ar: 'مش بيستنى أي طلب تاني', en: 'never waits for another request' } });
      log.add('DATA frame after HEADERS on the same stream — order preserved', 'send');
      sent++; paint();
    }
    function sendSettings() {
      var bytes = frame(0x4, [0x01, 0x08]);   // setting id 0x1 (QPACK max table capacity) = 8
      show(bytes, { ar: 'SETTINGS على تدفق التحكّم', en: 'SETTINGS on the control stream' });
      seq.add({ from: 'c', to: 's', label: 'SETTINGS (control stream 0x0)', note: { ar: 'تدفق اتجاه واحد منفصل', en: 'a separate unidirectional stream' } });
      log.add('SETTINGS frame on control stream type 0x0 — never mixes with requests', 'send');
      sent++; paint();
    }
    function paint() {
      mFrames.set(String(sent)); mBytes.set(String(9 + sent * 8));
      mStreams.set(sent ? '3' : '0');
      mOrder.set(sent ? api.t('لا (بين الطلبات)', 'none (between requests)') : '—');
    }
    show([0x01, 0x00], { ar: 'HEADERS — اضغط الزر', en: 'HEADERS — press the button' });
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> HTTP/3 هو نهاية سلسلة بدأت بمشكلة واحدة: HTTP/1.1 كان بيفتح اتصال لكل طلب، وHTTP/2 جمّعهم على اتصال واحد لكنه حبسهم في TCP واحد، وHTTP/3 فصلهم على تدفقات QUIC. النتيجة: الطلبات مستقلة فعلًا — والترتيب اللي فضل محفوظ هو الترتيب اللي ليه معنى: داخل الطلب الواحد.',
      '<b>Takeaway:</b> HTTP/3 closes a chain that started with one problem: HTTP/1.1 opened a connection per request, HTTP/2 gathered them onto one connection but trapped them in one TCP stream, and HTTP/3 separated them into QUIC streams. Requests are now genuinely independent, and the only ordering left is the one that means something: inside a single request.'));
  }
});
