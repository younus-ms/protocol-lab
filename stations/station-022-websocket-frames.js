// ==========================================================================
// المحطة ٢٢ — إطارات WebSocket والقناع (RFC 6455 §5)
// بعد المصافحة كل حاجة بقت إطار: FIN ونوع وطول وقناع اختياري. القناع
// إلزامي من العميل للسيرفر، ووظيفته تمنع الوسائط من فهم المحتوى كأنه HTTP.
// ==========================================================================
LAB.define({
  num: 22, id: 'websocket-frames', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="8" width="8" height="8" rx="1.5"/><rect x="13" y="10" width="8" height="4" rx="1"/></svg>',
  title: { ar: 'إطارات WebSocket: نوع وطول وقناع', en: 'WebSocket frames: a type, a length, a mask' },
  subtitle: { ar: 'WebSocket · الإطارات', en: 'WebSocket · frames' },
  card: {
    ar: 'بايت أول فيه FIN والنوع، وبايت تاني فيه القناع والطول. القناع إجباري من العميل، وممنوع من السيرفر.',
    en: 'A first byte with FIN and the opcode, a second with the mask bit and the length. Masking is required from the client and forbidden from the server.'
  },
  fact: {
    ar: 'بنية الإطار (RFC 6455 §5.2): البايت الأول = FIN (١ بت) + RSV1–3 (٣ بتات محجوزة للإضافات) + Opcode (٤ بتات: 0x0 استمرار، 0x1 نص، 0x2 ثنائي، 0x8 إغلاق، 0x9 ping، 0xA pong). البايت الثاني = MASK (١ بت) + الطول (٧ بتات): ٠–١٢٥ طول مباشر، ١٢٦ معناها ١٦ بت إضافية، ١٢٧ معناها ٦٤ بت إضافية. لو MASK = ١، بيجي بعده ٤ بايتات مفتاح قناع، والحمولة كلها بتت XOR مع المفتاح بالتكرار. القناع إلزامي لكل إطار من العميل للسيرفر (§5.3) — مش للتشفير، لأن المفتاح مبعوت مع الإطار، لكن لمنع الوسائط من تفسير بايتات WebSocket كأنها طلب HTTP، ولمنع هجمات cache poisoning. السيرفر ممنوع يقنّع. ورسالة كبيرة بتتقسم إطارات: الأول Opcode حقيقي وFIN=0، والباقي Opcode=0x0 (استمرار) لحد إطار FIN=1.',
    en: 'Frame layout (RFC 6455 §5.2): the first byte is FIN (1 bit) + RSV1–3 (3 reserved bits for extensions) + opcode (4 bits: 0x0 continuation, 0x1 text, 0x2 binary, 0x8 close, 0x9 ping, 0xA pong). The second byte is MASK (1 bit) + payload length (7 bits): 0–125 is the length itself, 126 means 16 more bits, 127 means 64 more bits. With MASK = 1 a four-byte masking key follows, and the whole payload is XORed with it, repeating. Masking is mandatory for every client-to-server frame (§5.3) — not for secrecy, since the key travels in the same frame, but to stop intermediaries from reading WebSocket bytes as if they were HTTP, and to prevent cache-poisoning attacks. A server must not mask. A large message is split across frames: the first carries the real opcode with FIN=0, the rest carry opcode 0x0 (continuation) until a frame with FIN=1.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> كبّر الحمولة فوق ١٢٥ بايت: الطول بيتحوّل لـ ١٦ بت وبيظهر بايت زيادة. بعدها اقفل القناع: الإطار بيبقى غير صالح من العميل — السيرفر المفروض يقفل الاتصال بكود 1002.',
    en: '<b>Try this:</b> grow the payload past 125 bytes: the length switches to 16 bits and an extra byte appears. Then turn masking off: a client frame without a mask is invalid, and the server should close with code 1002.'
  },
  rfcLabel: 'RFC 6455 §5',
  sourceLabel: 'RFC 6455 §5.2 (base framing), §5.3 (masking), §5.5 (control frames)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6455.html#section-5.2',

  init: function (api) {
    var st = { opcode: 0x1, masked: true, len: 11 };
    var KEY = [0x37, 0xfa, 0x21, 0x3d];
    var TEXT = 'Hello world';

    var body = api.card('wire', { ar: 'الإطار على السلك', en: 'The frame on the wire' }, 'RFC 6455 §5.2');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 1 });

    var xorBody = api.card('stage', { ar: 'القناع: XOR بالتكرار', en: 'Masking: XOR with the key repeated' }, 'RFC 6455 §5.3');
    var xorTbl = LAB.table(xorBody, { cols: [{ ar: 'البايت', en: 'Byte' }, { ar: 'الأصلي', en: 'Plain' }, { ar: 'المفتاح', en: 'Key' }, { ar: 'المرسل', en: 'On the wire' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mLen = api.metric({ label: { ar: 'طول الحمولة', en: 'Payload' }, unit: 'B' });
    var mFrame = api.metric({ label: { ar: 'الإطار كامل', en: 'Frame' }, unit: 'B' });
    var mHdr = api.metric({ label: { ar: 'الرأس', en: 'Header' }, unit: 'B' });
    var mType = api.metric({ label: { ar: 'النوع', en: 'Opcode' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الإطار', en: 'Opcode' }, value: '1',
      options: [
        { value: '1', label: { ar: 'نص (0x1)', en: 'text 0x1' } },
        { value: '2', label: { ar: 'ثنائي (0x2)', en: 'binary 0x2' } },
        { value: '0', label: { ar: 'استمرار (0x0)', en: 'continuation 0x0' } },
        { value: '9', label: { ar: 'ping (0x9)', en: 'ping 0x9' } },
        { value: '8', label: { ar: 'إغلاق (0x8)', en: 'close 0x8' } }
      ],
      onchange: function (v) { st.opcode = Number(v); update(); }
    });
    api.ui.slider(api.panel, { label: { ar: 'طول الحمولة', en: 'Payload length' }, min: 0, max: 200, value: st.len, format: function (v) { return v + ' B'; }, oninput: function (v) { st.len = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'قناع (إلزامي من العميل)', en: 'Mask (mandatory from client)' }, value: true, onchange: function (v) { st.masked = v; update(); } });

    function payloadBytes(n) {
      var out = [];
      for (var i = 0; i < n; i++) out.push(TEXT.charCodeAt(i % TEXT.length));
      return out;
    }

    function update() {
      var payload = payloadBytes(st.len);
      var b0 = 0x80 | (st.opcode & 0x0f);   // FIN=1 دائماً هنا
      var hdr = [b0];
      var lenField, ext = [];
      if (st.len < 126) { lenField = st.len; }
      else if (st.len < 65536) { lenField = 126; ext = [(st.len >> 8) & 255, st.len & 255]; }
      else { lenField = 127; ext = [0, 0, 0, 0, (st.len >> 24) & 255, (st.len >> 16) & 255, (st.len >> 8) & 255, st.len & 255]; }
      hdr.push((st.masked ? 0x80 : 0x00) | lenField);
      hdr = hdr.concat(ext);
      var masked = [];
      if (st.masked) {
        hdr = hdr.concat(KEY);
        masked = payload.map(function (b, i) { return b ^ KEY[i % 4]; });
      }
      var frame = hdr.concat(st.masked ? masked : payload);

      var fields = [
        { key: 'b0', name: { ar: 'FIN + Opcode', en: 'FIN + opcode' }, bit: 0, bits: 8,
          meaning: { ar: 'FIN=1 (آخر جزء من الرسالة)، RSV=000، Opcode=0x' + LAB.hx(st.opcode, 1) + '.', en: 'FIN=1 (last fragment), RSV=000, opcode=0x' + LAB.hx(st.opcode, 1) + '.' }, rfc: 'RFC 6455 §5.2' },
        { key: 'b1', name: { ar: 'MASK + الطول', en: 'MASK + length' }, bit: 8, bits: 8,
          meaning: { ar: 'MASK=' + (st.masked ? 1 : 0) + '، والطول ' + (st.len < 126 ? 'مباشر' : st.len < 65536 ? '126 = ١٦ بت إضافية' : '127 = ٦٤ بت إضافية') + '.', en: 'MASK=' + (st.masked ? 1 : 0) + ', length ' + (st.len < 126 ? 'inline' : st.len < 65536 ? '126 = 16 extra bits' : '127 = 64 extra bits') + '.' }, rfc: 'RFC 6455 §5.2' },
        { key: 'ext', name: { ar: 'الطول الممتد', en: 'Extended length' }, bit: 16, bits: Math.max(0, ext.length * 8) || 0,
          meaning: { ar: 'بيظهر فقط لما الطول ≥ ١٢٦.', en: 'Present only when the length is 126 or more.' }, rfc: 'RFC 6455 §5.2' },
        { key: 'mask', name: { ar: 'مفتاح القناع', en: 'Masking key' }, bit: 16 + ext.length * 8, bits: st.masked ? 32 : 0,
          meaning: { ar: '٤ بايتات عشوائية، بتتكرر على الحمولة كلها بـ XOR.', en: 'Four random bytes, repeated over the payload with XOR.' }, rfc: 'RFC 6455 §5.3' },
        { key: 'data', name: { ar: 'الحمولة', en: 'Payload' }, bit: 16 + ext.length * 8 + (st.masked ? 32 : 0), bits: Math.max(8, st.len * 8),
          meaning: { ar: st.masked ? 'الحمولة بعد القناع — بايتات مشفّرة بـ XOR.' : 'الحمولة بدون قناع — غير صالحة من العميل.', en: st.masked ? 'The masked payload: bytes XORed with the key.' : 'Unmasked payload — invalid from a client.' }, rfc: 'RFC 6455 §5.3' }
      ].filter(function (f) { return f.bits > 0; });

      wire.set({ bytes: frame, fields: fields, bitWords: 1,
        title: { ar: 'إطار ' + (st.opcode === 1 ? 'نص' : st.opcode === 2 ? 'ثنائي' : st.opcode === 0 ? 'استمرار' : st.opcode === 9 ? 'ping' : 'إغلاق') + ' — ' + frame.length + ' بايت', en: 'Frame: ' + (st.opcode === 1 ? 'text' : st.opcode === 2 ? 'binary' : st.opcode === 0 ? 'continuation' : st.opcode === 9 ? 'ping' : 'close') + ' — ' + frame.length + ' bytes' } });

      var rows = [];
      for (var i = 0; i < Math.min(st.len, 6); i++) {
        rows.push([String(i), '0x' + LAB.hx(payload[i]), '0x' + LAB.hx(KEY[i % 4]), '0x' + LAB.hx(payload[i] ^ KEY[i % 4])]);
      }
      xorTbl.set(rows.length ? rows : [['—', '—', '—', '—']]);

      mLen.set(String(st.len)); mFrame.set(String(frame.length));
      mHdr.set(String(frame.length - st.len)); mType.set('0x' + LAB.hx(st.opcode, 1));
      log.add('frame opcode=0x' + LAB.hx(st.opcode, 1) + ' len=' + st.len + ' mask=' + (st.masked ? 'on' : 'off') + ' → ' + frame.length + ' B', st.masked ? 'send' : 'warn');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> إطار WebSocket بسيط: ٢ بايتات رأس وطول وقناع اختياري. القناع مش تشفير — هو حماية للبنية التحتية: بيمنع أي وسيط من تفسير بايتات WebSocket كأنها HTTP. ولاحظ إن كل رسالة بعد المصافحة بتكلف ٢–٦ بايتات بس، مقابل ~٨٠٠ بايت لطلب HTTP كامل.',
      '<b>Takeaway:</b> A WebSocket frame is simple: two header bytes, a length, and an optional mask. The mask is not encryption — it protects the infrastructure by stopping any intermediary from reading WebSocket bytes as HTTP. And note the cost: a message after the handshake costs 2–6 bytes of header, against roughly 800 bytes for a complete HTTP request.'));
  }
});
