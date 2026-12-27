// ==========================================================================
// المحطة ٤٠ — طبقة السجل في TLS 1.3 (RFC 8446 §5)
// كل حاجة بعد المصافحة بتمشي في سجلات (records). في TLS 1.3 السجل مش بس
// بيشفّر: بيدفن نوع المحتوى جوّه التشفير، فما بقاش في السلك حاجة تقول
// "ده handshake ولا application data".
// ==========================================================================
LAB.define({
  num: 40, id: 'tls-record', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="6" width="16" height="5" rx="1"/><rect x="4" y="14" width="16" height="5" rx="1"/></svg>',
  title: { ar: 'سجل TLS 1.3: نوع المحتوى المخفي', en: 'The TLS 1.3 record: the hidden content type' },
  subtitle: { ar: 'TLS 1.3 · Record layer', en: 'TLS 1.3 · record layer' },
  card: {
    ar: 'كل سجلات ما بعد المصافحة بتبقى نوع ٢٣ — والنوع الحقيقي مدفون في آخر بايت مشفّر مع الحشو.',
    en: 'Every post-handshake record becomes type 23 — and the real type is buried in the last encrypted byte, after the padding.'
  },
  fact: {
    ar: 'سجل TLS 1.3 (RFC 8446 §5.1) على السلك: opaque_type (٨ بت، ٢٣ دايمًا لسجلات التطبيق المشفّرة)، legacy_record_version (0x0303 دايمًا)، length (١٦ بت)، ثم encrypted_record. اللي بيتشفّر هو TLSInnerPlaintext: content || content_type (٨ بت) || padding (أصفار، أي طول). يعني النوع الحقيقي (٢٢ handshake، ٢٣ application_data، ٢٠ change_cipher_spec) بقى جوّه التشفير في الآخر، والحشو من أصفار بيجي بعده — فالمحلل بيقرا من الآخر: يشيل الأصفار، وأول بايت مش صفر هو النوع. فايدة الحشو مش الحماية من التحليل الإحصائي زي CBC، لكن إخفاء الحجم: تقدر تزوّد حشو لحد ٢^١٤ بايت. الـ nonce لكل سجل = iv (١٢ بايت) XOR التسلسل (٨ بايت في آخر الجهة) — فممنوع يتكرر (key, nonce) أبدًا، والتسلسل بيزيد لكل سجل ومش بيتبعت. حدود: ٢^٢٤.٥ سجل لكل مفتاح (حماية من تحليل التشابه)، و٢^٦٤ بايت لكل اتصال. سجلات ChangeCipherSpec بتتبعت للتوافق فقط وبتتجاهل، وkey_update بيطلب مفاتيح جديدة من غير مصافحة كاملة. الأخطاء كلها alert (٢١) مشفّر — مفيش رسائل خطأ واضحة بعد المصافحة.',
    en: 'A TLS 1.3 record (RFC 8446 §5.1) on the wire: opaque_type (8 bits, always 23 for encrypted application records), legacy_record_version (always 0x0303), length (16 bits), then encrypted_record. What gets encrypted is TLSInnerPlaintext: content || content_type (8 bits) || padding (zeros of any length). So the real type (22 handshake, 23 application_data, 20 change_cipher_spec) now lives inside the encryption at the end, with zero padding after it — a parser reads backwards: strip the zeros and the first non-zero byte is the type. The point of the padding is not CBC-style statistical protection but hiding size: you may pad up to 2^14 bytes. The nonce for each record is the iv (12 bytes) XOR the sequence number (8 bytes in the low end) — so a (key, nonce) pair must never repeat, and the sequence increments per record without being sent. Limits: 2^24.5 records per key (against distinguishing attacks) and 2^64 bytes per connection. ChangeCipherSpec records are sent for compatibility only and ignored, and key_update asks for fresh keys without a full handshake. All errors are encrypted alerts (21) — there are no plaintext error messages after the handshake.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «الحشو» وشوف السجل بيكبر من غير ما الحمولة تتغيّر — ده إخفاء الحجم. بعد كده بص على آخر بايتات السجل المشفّر: هتلاقي النوع مدفون قبل الأصفار. وغيّر النوع لـ handshake وشوف opaque_type بيفضل ٢٣ زي ما هو.',
    en: '<b>Try this:</b> move “padding” and watch the record grow while the payload stays the same — that is size hiding. Then look at the end of the encrypted record: the type sits buried before the zeros. Switch the type to handshake and watch opaque_type stay 23 regardless.'
  },
  rfcLabel: 'RFC 8446 §5.1',
  sourceLabel: 'RFC 8446 §5.1 (record layer), §5.2 (record payload protection), §5.3 (per-record nonce), §5.5 (limits), §5.4 (record padding)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1',

  init: function (api) {
    var st = { pad: 0, inner: 23, seq: 1 };

    var wireBody = api.card('wire', { ar: 'السجل على السلك', en: 'The record on the wire' }, 'RFC 8446 §5.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var stageBody = api.card('stage', { ar: 'النوع بيتدفن في الآخر', en: 'The type gets buried at the end' }, 'RFC 8446 §5.4');
    var host = api.el('div');
    stageBody.appendChild(host);

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'حجم السجل', en: 'Record size' }, unit: 'B' });
    var mPad = api.metric({ label: { ar: 'الحشو', en: 'Padding' }, unit: 'B' });
    var mType = api.metric({ label: { ar: 'opaque_type', en: 'opaque_type' } });
    var mNonce = api.metric({ label: { ar: 'nonce (آخر ٨)', en: 'nonce (low 8)' } });

    api.ui.slider(api.panel, {
      label: { ar: 'حشو داخلي', en: 'Inner padding' }, min: 0, max: 512, step: 16, value: 0,
      format: function (v) { return v + ' B'; },
      oninput: function (v) { st.pad = v; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'النوع الحقيقي', en: 'Real content type' }, value: '23',
      options: [{ value: '22', label: { ar: 'handshake ٢٢', en: 'handshake 22' } },
                { value: '23', label: { ar: 'app data ٢٣', en: 'app data 23' } },
                { value: '21', label: { ar: 'alert ٢١', en: 'alert 21' } }],
      onchange: function (v) { st.inner = Number(v); build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'رقم التسلسل', en: 'Sequence number' }, min: 1, max: 8, value: 1,
      oninput: function (v) { st.seq = v; build(); }
    });

    var stage = LAB.stage(host, {
      height: 150,
      onDraw: function (ctx, W, H) {
        var total = 5 + 32 + 1 + st.pad; // رأس + حمولة + نوع + حشو
        var x = 16, w = W - 32, y = H * 0.42, h = 34;
        var segs = [
          { w: w * (5 / total), c: 'rgba(74,168,224,.85)', t: { ar: 'رأس ٥', en: 'hdr 5' } },
          { w: w * (32 / total), c: 'rgba(55,214,194,.85)', t: { ar: 'حمولة', en: 'content' } },
          { w: w * (1 / total), c: 'rgba(247,178,63,.95)', t: { ar: 'نوع', en: 'type' } },
          { w: w * (st.pad / total), c: 'rgba(154,140,248,.7)', t: { ar: 'حشو', en: 'pad' } }
        ];
        var cx = x;
        ctx.font = '11px system-ui, sans-serif';
        segs.forEach(function (s) {
          if (s.w < 0.6) return;
          ctx.fillStyle = s.c;
          ctx.fillRect(cx, y, s.w, h);
          if (s.w > 40) {
            ctx.fillStyle = 'rgba(16,22,30,.9)';
            ctx.textAlign = 'center';
            ctx.fillText(api.pick(s.t), cx + s.w / 2, y + h / 2 + 4);
          }
          cx += s.w;
        });
        ctx.strokeStyle = 'rgba(120,140,170,.5)';
        ctx.strokeRect(x, y, w, h);
        ctx.fillStyle = 'rgba(160,185,215,.85)';
        ctx.textAlign = 'center';
        ctx.font = '12px system-ui, sans-serif';
        ctx.fillText(api.t('كل ده مشفّر — المحلل بيقراه من الآخر: يشيل الأصفار وأول بايت مش صفر هو النوع', 'All of this is encrypted — a parser reads backwards: strip zeros, the first non-zero byte is the type'), W / 2, H - 18);
      }
    });

    function build() {
      var innerLen = 32 + 1 + st.pad;
      var bytes = [];
      // رأس السجل: opaque_type 23، النسخة 0x0303، الطول = innerLen + 16 (tag الـ AEAD)
      bytes = bytes.concat([23, 0x03, 0x03, ((innerLen + 16) >> 8) & 255, (innerLen + 16) & 255]);
      var ctStart = bytes.length;
      for (var i = 0; i < 32; i++) bytes.push((0x21 + i * 7) & 255); // حمولة مشفّرة (شكل)
      bytes.push(st.inner); // النوع الحقيقي
      for (var j = 0; j < st.pad; j++) bytes.push(0); // أصفار
      for (var k = 0; k < 16; k++) bytes.push((0x60 + k) & 255); // AEAD tag

      var nonce = [0x9a, 0x2b, 0x7c, 0x11, 0x05, 0xd3, 0x00, 0x00, 0x00, 0x00, 0x00, st.seq];
      wire.set({ bytes: bytes, fields: [
        { key: 'type', name: { ar: 'opaque_type', en: 'opaque_type' }, bit: 0, bits: 8,
          meaning: { ar: '٢٣ دايمًا لسجلات ما بعد المصافحة — النوع الحقيقي جوّه.', en: 'Always 23 for post-handshake records — the real type is inside.' }, rfc: 'RFC 8446 §5.1' },
        { key: 'ver', name: { ar: 'legacy_record_version', en: 'legacy_record_version' }, bit: 8, bits: 16,
          meaning: { ar: '0x0303 دايمًا — بقايا توافق، ومش مؤشر على النسخة.', en: 'Always 0x0303 — a compatibility leftover, not a version signal.' }, rfc: 'RFC 8446 §5.1' },
        { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 24, bits: 16,
          meaning: { ar: (innerLen + 16) + ' بايت = المحتوى (' + innerLen + ') + ١٦ tag.', en: (innerLen + 16) + ' bytes = content (' + innerLen + ') plus the 16-byte tag.' }, rfc: 'RFC 8446 §5.1' },
        { key: 'ct', name: { ar: 'المحتوى المشفّر', en: 'Encrypted content' }, bit: ctStart * 8, bits: 32 * 8,
          meaning: { ar: 'الحمولة الفعلية — مش قابلة للقراءة من غير المفتاح.', en: 'The actual payload — unreadable without the key.' }, rfc: 'RFC 8446 §5.2' },
        { key: 'it', name: { ar: 'النوع الحقيقي', en: 'Real content type' }, bit: (ctStart + 32) * 8, bits: 8,
          meaning: { ar: st.inner + ' = ' + (st.inner === 22 ? 'handshake' : st.inner === 23 ? 'application_data' : 'alert') + ' — مدفون في الآخر.', en: st.inner + ' = ' + (st.inner === 22 ? 'handshake' : st.inner === 23 ? 'application_data' : 'alert') + ' — buried at the end.' }, rfc: 'RFC 8446 §5.4' },
        { key: 'pad', name: { ar: 'حشو أصفار', en: 'Zero padding' }, bit: (ctStart + 33) * 8, bits: st.pad * 8,
          meaning: { ar: st.pad + ' بايت — لإخفاء الحجم (لحد ٢^١٤).', en: st.pad + ' bytes — to hide the size (up to 2^14).' }, rfc: 'RFC 8446 §5.4' },
        { key: 'tag', name: { ar: 'AEAD tag', en: 'AEAD tag' }, bit: (ctStart + 33 + st.pad) * 8, bits: 128,
          meaning: { ar: '١٦ بايت مصادقة على الرأس + المحتوى — أي تعديل بيرفض السجل.', en: '16 bytes authenticating header plus content — any edit rejects the record.' }, rfc: 'RFC 8446 §5.2' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'TLSCiphertext — ' + bytes.length + ' بايت', en: 'TLSCiphertext — ' + bytes.length + ' bytes' } });

      mSize.set(String(bytes.length));
      mPad.set(String(st.pad));
      mType.set('23');
      mNonce.set(nonce.slice(8).map(function (x) { return LAB.hx(x); }).join(' '));
      stage.redraw();
      log.add(api.t('سجل نوعه الحقيقي ' + st.inner + ' ظاهر على السلك كنوع ٢٣ — بحشو ' + st.pad + ' بايت.', 'A record whose real type is ' + st.inner + ' appears on the wire as type 23 — with ' + st.pad + ' bytes of padding.'), 'send');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TLS 1.3 ما بيديش المراقب حتى نوع المحتوى. النوع بيتحط جوّه التشفير في آخر السجل، والحشو بيمحي بصمة الحجم. والـ nonce بيتبني من IV XOR التسلسل، فتكرار (مفتاح، nonce) مستحيل إلا لو التسلسل اتكرر — وده ممنوع.',
      '<b>Takeaway:</b> TLS 1.3 does not even give an observer the content type. The type rides inside the encryption at the end of the record, and padding erases the size fingerprint. The nonce is built from iv XOR sequence, so repeating a (key, nonce) pair is impossible unless the sequence repeats — which is forbidden.'));
  }
});
