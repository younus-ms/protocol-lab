// ==========================================================================
// المحطة ١٨ — أطر HTTP/2 وضغط HPACK (RFC 9113 §4، RFC 7541)
// كل حاجة بقت إطار ثنائي برأس ثابت ٩ بايتات، والترويسات بتتضغط بجدول
// ثابت وجدول ديناميكي — عشان ٥٠٠ بايت ترويسات تبقى ٦٠ بايت على السلك.
// ==========================================================================
LAB.define({
  num: 18, id: 'http2-frames', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="18" height="4" rx="1"/><rect x="3" y="14" width="12" height="4" rx="1"/></svg>',
  title: { ar: 'أطر HTTP/2: تسعة بايتات رأس لكل إطار', en: 'HTTP/2 frames: a nine-byte header on every frame' },
  subtitle: { ar: 'HTTP/2 · الأطر وHPACK', en: 'HTTP/2 · frames and HPACK' },
  card: {
    ar: 'الطول والنوع والأعلام ومعرّف التدفق في ٩ بايتات. وبعدها حمولة — ترويسات مضغوطة أو بيانات.',
    en: 'Length, type, flags and stream ID in nine bytes, then a payload: compressed headers or data.'
  },
  fact: {
    ar: 'كل إطار في HTTP/2 (RFC 9113 §4.1) بيبدأ برأس ٩ بايتات: الطول (٢٤ بت، أقصى ٢^٢٤−١)، النوع (٨ بت: 0x0 DATA، 0x1 HEADERS، 0x3 RST_STREAM، 0x4 SETTINGS، 0x5 PUSH_PROMISE، 0x6 PING، 0x7 GOAWAY، 0x8 WINDOW_UPDATE، 0x9 CONTINUATION)، الأعلام (٨ بت ومعناها بيتغيّر حسب النوع: END_STREAM=0x1، END_HEADERS=0x4، PADDED=0x8، PRIORITY=0x20)، ثم معرّف التدفق (٣١ بت، أعلى بتة محجوزة). الترويسات بتتضغط بـ HPACK (RFC 7541): جدول ثابت فيه ٦١ مدخل (‏:method GET هو رقم ٢، :scheme https رقم ٧، :path / رقم ٤)، وجدول ديناميكي بيتبني مع الاتصال، وترميز Huffman للقيم. الترويسة اللي في الجدول بتتبعت كرقم واحد (0x82 = :method GET)، والقيمة الجديدة بتتبعت مرة واحدة وبعدها بالمرجع. النتيجة: ترويسات الطلب النموذجية بتنزل من ~٥٠٠ بايت لـ ٦٠–٨٠ بايت — وده اللي بيمنع الترافيك الزايد على الروابط اللي فيها RTT عالي.',
    en: 'Every HTTP/2 frame (RFC 9113 §4.1) starts with a nine-byte header: length (24 bits, max 2^24−1), type (8 bits: 0x0 DATA, 0x1 HEADERS, 0x3 RST_STREAM, 0x4 SETTINGS, 0x5 PUSH_PROMISE, 0x6 PING, 0x7 GOAWAY, 0x8 WINDOW_UPDATE, 0x9 CONTINUATION), flags (8 bits whose meaning depends on the type: END_STREAM=0x1, END_HEADERS=0x4, PADDED=0x8, PRIORITY=0x20), then the stream ID (31 bits with the top bit reserved). Headers are compressed with HPACK (RFC 7541): a static table of 61 entries (:method GET is 2, :scheme https is 7, :path / is 4), a dynamic table built per connection, and Huffman coding for values. A header that is in the table goes as one number (0x82 is :method GET); a new value is sent once and referenced afterwards. The result: a typical request header block drops from about 500 bytes to 60–80, which is what keeps high-RTT links from drowning in header traffic.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل النوع من HEADERS لـ DATA وشوف الطول والأعلام بيتغيّروا. بعدها اقفل END_HEADERS: الترويسة بتبقى محتاجة إطار CONTINUATION — وده اللي بيمنع خلطها مع أي إطار تاني على نفس التدفق.',
    en: '<b>Try this:</b> switch the type from HEADERS to DATA and watch the length and flags change. Then clear END_HEADERS: the header block now needs a CONTINUATION frame, which is what stops it being interleaved with anything else on the stream.'
  },
  rfcLabel: 'RFC 9113 §4 · RFC 7541',
  sourceLabel: 'RFC 9113 §4.1 (frame format), §6 (frame definitions); RFC 7541 §2 (HPACK)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9113.html#section-4.1',

  init: function (api) {
    var st = { type: 'headers', stream: 1, endStream: true, endHeaders: true, padded: false };

    var body = api.card('wire', { ar: 'الإطار على السلك', en: 'The frame on the wire' }, 'RFC 9113 §4.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 2 });

    var tblBody = api.card('stage', { ar: 'HPACK: من الترويسة للبايت', en: 'HPACK: from header to byte' }, 'RFC 7541 §2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الترويسة', en: 'Header' }, { ar: 'الترميز', en: 'Encoding' }, { ar: 'بايت', en: 'Bytes' }, { ar: 'المصدر', en: 'Source' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mLen = api.metric({ label: { ar: 'طول الحمولة', en: 'Payload length' }, unit: 'B' });
    var mFrame = api.metric({ label: { ar: 'الإطار كامل', en: 'Frame total' }, unit: 'B' });
    var mHdr = api.metric({ label: { ar: 'ترويسات غير مضغوطة', en: 'Uncompressed' }, unit: 'B' });
    var mGain = api.metric({ label: { ar: 'الوفر', en: 'Saving' }, unit: '%' });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الإطار', en: 'Frame type' }, value: 'headers',
      options: [
        { value: 'headers', label: { ar: 'HEADERS', en: 'HEADERS' } },
        { value: 'data', label: { ar: 'DATA', en: 'DATA' } },
        { value: 'settings', label: { ar: 'SETTINGS', en: 'SETTINGS' } },
        { value: 'window', label: { ar: 'WINDOW_UPDATE', en: 'WINDOW_UPDATE' } }
      ],
      onchange: function (v) { st.type = v; update(); }
    });
    api.ui.slider(api.panel, { label: { ar: 'معرّف التدفق', en: 'Stream ID' }, min: 1, max: 9, step: 2, value: 1, oninput: function (v) { st.stream = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'END_STREAM', en: 'END_STREAM' }, value: true, onchange: function (v) { st.endStream = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'END_HEADERS', en: 'END_HEADERS' }, value: true, onchange: function (v) { st.endHeaders = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'PADDED', en: 'PADDED' }, value: false, onchange: function (v) { st.padded = v; update(); } });

    // بلوك HPACK: 0x82 = :method GET (فهرس ثابت ٢)، 0x87 = :scheme https (٧)،
    // 0x84 = :path / (٤)، ثم 0x41 = literal incremental indexing باسم من الفهرس ١
    // (:authority) وقيمة "example.com" (١١ بايت).
    var hpack = [0x82, 0x87, 0x84, 0x41, 0x0b].concat(Array.prototype.map.call('example.com', function (c) { return c.charCodeAt(0); }));
    var dataPayload = [];
    for (var i = 0; i < 16; i++) dataPayload.push(0x3c + (i % 8));

    function typeCode(t) { return t === 'data' ? 0x00 : t === 'headers' ? 0x01 : t === 'settings' ? 0x04 : 0x08; }

    function update() {
      var payload;
      if (st.type === 'headers') payload = hpack;
      else if (st.type === 'data') payload = dataPayload;
      else if (st.type === 'settings') payload = [0x00, 0x03, 0x00, 0x00, 0x00, 0x64, 0x00, 0x04, 0x00, 0x40, 0x00, 0x00];
      else payload = [0x00, 0x00, 0xff, 0xff];

      var flags = 0;
      if (st.type === 'headers' || st.type === 'data') {
        if (st.endStream) flags |= 0x01;
        if (st.type === 'headers' && st.endHeaders) flags |= 0x04;
        if (st.padded) flags |= 0x08;
      }
      var len = payload.length + (st.padded ? 1 : 0);
      var bytes = [(len >> 16) & 255, (len >> 8) & 255, len & 255, typeCode(st.type), flags,
        (st.stream >> 24) & 0x7f, (st.stream >> 16) & 255, (st.stream >> 8) & 255, st.stream & 255];
      if (st.padded) bytes.push(0x00);   // Pad Length = 0 للتبسيط
      bytes = bytes.concat(payload);

      var fields = [
        { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 0, bits: 24, meaning: { ar: 'طول الحمولة فقط، بدون الرأس. أقصى قيمة 2^24−1.', en: 'Payload length only, header excluded. Maximum 2^24−1.' }, rfc: 'RFC 9113 §4.1' },
        { key: 'type', name: { ar: 'النوع', en: 'Type' }, bit: 24, bits: 8, meaning: { ar: '0x0 DATA، 0x1 HEADERS، 0x4 SETTINGS، 0x8 WINDOW_UPDATE…', en: '0x0 DATA, 0x1 HEADERS, 0x4 SETTINGS, 0x8 WINDOW_UPDATE…' }, rfc: 'RFC 9113 §6' },
        { key: 'flags', name: { ar: 'الأعلام', en: 'Flags' }, bit: 32, bits: 8, meaning: { ar: 'END_STREAM=0x1، END_HEADERS=0x4، PADDED=0x8، PRIORITY=0x20 — المعنى بيتغيّر حسب النوع.', en: 'END_STREAM=0x1, END_HEADERS=0x4, PADDED=0x8, PRIORITY=0x20 — meaning depends on the type.' }, rfc: 'RFC 9113 §6' },
        { key: 'rsv', name: { ar: 'بتة محجوزة + معرّف التدفق', en: 'Reserved bit + stream ID' }, bit: 40, bits: 32, meaning: { ar: 'أعلى بتة محجوزة، والباقي ٣١ بت لمعرّف التدفق (فردي من العميل، زوجي من السيرفر).', en: 'Top bit reserved, the other 31 bits are the stream ID (odd from the client, even from the server).' }, rfc: 'RFC 9113 §5.1.1' },
        { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: 72, bits: payload.length * 8,
          meaning: st.type === 'headers'
            ? { ar: 'بلوك HPACK: 0x82 = :method GET، 0x87 = :scheme https، 0x84 = :path /، ثم literal لـ :authority.', en: 'HPACK block: 0x82 = :method GET, 0x87 = :scheme https, 0x84 = :path /, then a literal for :authority.' }
            : { ar: 'حمولة الإطار حسب نوعه.', en: 'The frame payload for its type.' }, rfc: 'RFC 9113 §6' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 2,
        title: { ar: 'إطار ' + st.type.toUpperCase() + ' على التدفق ' + st.stream + ' — ' + (9 + len) + ' بايت', en: st.type.toUpperCase() + ' frame on stream ' + st.stream + ' — ' + (9 + len) + ' bytes' } });

      var rows = [
        [':method: GET', '0x82', '1', 'static 2'],
        [':scheme: https', '0x87', '1', 'static 7'],
        [':path: /', '0x84', '1', 'static 4'],
        [':authority: example.com', '0x41 + 0x0b + 11 B', '13', 'literal, name index 1']
      ];
      tbl.set(st.type === 'headers' ? rows : [['—', '—', String(payload.length), 'payload only']]);

      var uncompressed = 500;
      mLen.set(String(len)); mFrame.set(String(9 + len));
      mHdr.set(String(uncompressed));
      mGain.set(String(Math.max(0, Math.round((1 - (9 + len) / uncompressed) * 100))));
      log.add(st.type.toUpperCase() + ' len=' + len + ' flags=0x' + LAB.hx(flags) + ' stream=' + st.stream + ' → ' + (9 + len) + ' B on the wire', 'send');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> HTTP/2 غيّر شكل الرسالة بالكامل: مفيش سطور نص، فيه أطر برأس ثابت ٩ بايتات، والترويسات مضغوطة بجدول مشترك. المكسب الحقيقي مش السرعة في الشبكة المحلية — هو تقليل البايتات على الروابط البعيدة، وتحويل التزامن لتدفقات مستقلة بدل اتصالات TCP متعددة.',
      '<b>Takeaway:</b> HTTP/2 changed the message entirely: no text lines, frames with a fixed nine-byte header, and headers compressed against a shared table. The real gain is not speed on a LAN — it is fewer bytes on distant links, and concurrency through independent streams instead of many TCP connections.'));
  }
});
