// ==========================================================================
// المحطة ٣٣ — مصافحة TLS 1.3 (RFC 8446 §4)
// TLS 1.3 خلّى المصافحة رحلة واحدة: العميل يبعت مفاتيحه في أول رسالة،
// والسيرفر يرد بكل حاجة مشفّرة بعد ServerHello. اللي بيتبقى واضح على السلك
// هو ClientHello وServerHello بس؛ الباقي كله جوّه تشفير.
// ==========================================================================
LAB.define({
  num: 33, id: 'tls13-handshake', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
  title: { ar: 'TLS 1.3: مصافحة رحلة واحدة', en: 'TLS 1.3: a one-round-trip handshake' },
  subtitle: { ar: 'TLS 1.3 · ClientHello وKeyShare', en: 'TLS 1.3 · ClientHello and key share' },
  card: {
    ar: 'العميل بيبعت مفتاحه العام مع أول رسالة، فالسيرفر يقدّر يشتق المفاتيح ويرد مشفّر — رحلة واحدة بدل اتنين.',
    en: 'The client sends its public key in the first message, so the server can derive keys and answer encrypted — one round trip instead of two.'
  },
  fact: {
    ar: 'مصافحة TLS 1.3 (RFC 8446 §4.1–4.4) بتبدأ بـ ClientHello: نسخة قديمة 0x0303 للتوافق، ٣٢ بايت عشوائية، معرّف جلسة (لتوافق الأجهزة الوسيطة)، قائمة أجنحة التشفير، ثم الإضافات: supported_versions (0x002b) بتقول 0x0304، وkey_share (0x0033) وفيها المفتاح العام للمجموعة (مثلاً X25519، ٣٢ بايت)، وsignature_algorithms (0x000d)، وserver_name (0x0000). السيرفر يرد بـ ServerHello فيه key_share بتاعه، وبعد كده كل حاجة بتتبعت مشفّرة بـ«مفاتيح المصافحة»: EncryptedExtensions وCertificate وCertificateVerify (توقيع على transcript المصافحة بمفتاح الشهادة) وFinished (MAC على الـ transcript). العميل كمان يبعت Finished. عدد الرحلات: ١-RTT في الحالة العادية. اللي اتشال من TLS 1.2: RSA key exchange (السر كان بيتحمّل بالشهادة)، وضغط TLS، وإعادة التفاوض، وCBC — كلها مصادر ثغرات تاريخية. الـ transcript hash بيتحدّث مع كل رسالة، والـ Finished بيتحسب عليه، فأي تعديل في أي رسالة بيكسر المصافحة.',
    en: 'The TLS 1.3 handshake (RFC 8446 §4.1–4.4) starts with ClientHello: a legacy version 0x0303 for compatibility, 32 random bytes, a session id (for middlebox compatibility), the cipher suite list, then extensions: supported_versions (0x002b) saying 0x0304, key_share (0x0033) carrying the group’s public key (X25519, 32 bytes, for example), signature_algorithms (0x000d), and server_name (0x0000). The server answers with ServerHello containing its own key_share, and from then on everything is sent encrypted under the handshake keys: EncryptedExtensions, Certificate, CertificateVerify (a signature over the handshake transcript with the certificate key) and Finished (a MAC over the transcript). The client sends Finished too. Round trips: 1-RTT normally. What TLS 1.2 lost: RSA key exchange (the secret travelled under the certificate), TLS compression, renegotiation, and CBC — all sources of historical breaks. The transcript hash is updated with every message and Finished is computed over it, so touching any message breaks the handshake.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «الرسالة اللي بعدها» خطوة خطوة، وبص على عمود «مشفّر؟» في السجل: بعد ServerHello مفيش رسالة واحدة ظاهرة. بعد كده بدّل مجموعة المفاتيح لـ secp256r1 وشوف طول key_share بيتغيّر من ٣٢ لـ ٦٥ بايت.',
    en: '<b>Try this:</b> press “next message” step by step and watch the “encrypted?” column in the log: after ServerHello not one message is visible. Then switch the group to secp256r1 and watch key_share grow from 32 to 65 bytes.'
  },
  rfcLabel: 'RFC 8446',
  sourceLabel: 'RFC 8446 §4.1.2 (ClientHello), §4.1.3 (ServerHello), §4.4 (authentication), §4.4.4 (Finished)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2',

  init: function (api) {
    var st = { group: 'x25519', step: 0 };

    var wireBody = api.card('wire', { ar: 'ClientHello على السلك', en: 'ClientHello on the wire' }, 'RFC 8446 §4.1.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المصافحة', en: 'The handshake' }, 'RFC 8446 §4');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'الرسائل وترتيبها', en: 'Messages in order' }, '');
    var log = LAB.log(logBody);

    var mRtt = api.metric({ label: { ar: 'الرحلات', en: 'Round trips' }, unit: 'RTT' });
    var mSize = api.metric({ label: { ar: 'حجم ClientHello', en: 'ClientHello size' }, unit: 'B' });
    var mGroup = api.metric({ label: { ar: 'المجموعة', en: 'Group' } });
    var mEnc = api.metric({ label: { ar: 'رسائل مشفّرة', en: 'Encrypted msgs' } });

    var GROUPS = {
      x25519: { id: 0x001d, len: 32, name: 'x25519' },
      p256: { id: 0x0017, len: 65, name: 'secp256r1' }
    };

    api.ui.segmented(api.panel, {
      label: { ar: 'مجموعة تبادل المفاتيح', en: 'Key exchange group' }, value: 'x25519',
      options: [{ value: 'x25519', label: { ar: 'X25519', en: 'X25519' } },
                { value: 'p256', label: { ar: 'secp256r1', en: 'secp256r1' } }],
      onchange: function (v) { st.group = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'الرسالة اللي بعدها', en: 'Next message' }, kind: 'primary', wide: true,
      onclick: function () { step(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'من الأول', en: 'Start over' }, wide: true,
      onclick: function () { st.step = 0; seq.set([]); log.clear(); paint(); }
    });

    // بناء ClientHello بايت بايت: رأس السجل + رأس المصافحة + الحقول + الإضافات.
    function build() {
      var g = GROUPS[st.group];
      var rand = [];
      for (var i = 0; i < 32; i++) rand.push(0x11 + i);
      var sid = [];
      for (var j = 0; j < 32; j++) sid.push(0xa0 + j);
      // الإضافات
      var ext = [];
      function addExt(type, body) {
        ext = ext.concat([(type >> 8) & 255, type & 255, (body.length >> 8) & 255, body.length & 255], body);
      }
      addExt(0x0000, [0x00, 0x0e, 0x00, 0x00, 0x0b].concat([0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d])); // server_name
      addExt(0x000d, [0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01]); // signature_algorithms
      addExt(0x002b, [0x02, 0x03, 0x04]); // supported_versions: TLS 1.3
      var ks = [(g.len >> 8) & 255, g.len & 255];
      for (var k = 0; k < g.len; k++) ks.push((0x40 + k * 7) & 255);
      addExt(0x0033, [(g.id >> 8) & 255, g.id & 255].concat(ks)); // key_share
      var extBlock = [(ext.length >> 8) & 255, ext.length & 255].concat(ext);
      var suites = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03]; // TLS_AES_128_GCM_SHA256, _256_GCM_SHA384, _CHACHA20
      var body = [0x03, 0x03]                                  // legacy_version = TLS 1.2
        .concat(rand)
        .concat([sid.length], sid)
        .concat([(suites.length >> 8) & 255, suites.length & 255], suites)
        .concat([1, 0])                                        // compression: null
        .concat(extBlock);
      var hs = [1, (body.length >> 16) & 255, (body.length >> 8) & 255, body.length & 255].concat(body);
      var rec = [22, 0x03, 0x01, (hs.length >> 8) & 255, hs.length & 255].concat(hs);
      return { bytes: rec, ext: ext.length, body: body.length, hs: hs.length };
    }

    function build2(b) {
      var g = GROUPS[st.group];
      var base = 5 + 4; // رأس السجل + رأس المصافحة
      wire.set({ bytes: b.bytes, fields: [
        { key: 'rec', name: { ar: 'رأس السجل', en: 'Record header' }, bit: 0, bits: 40,
          meaning: { ar: 'النوع ٢٢ = Handshake، والنسخة 0x0301 للتوافق فقط (النسخة الحقيقية جوّه الإضافات).', en: 'Type 22 = handshake, version 0x0301 for compatibility only (the real version lives in the extensions).' }, rfc: 'RFC 8446 §5.1' },
        { key: 'hstype', name: { ar: 'نوع المصافحة', en: 'Handshake type' }, bit: 40, bits: 8,
          meaning: { ar: '١ = ClientHello.', en: '1 = ClientHello.' }, rfc: 'RFC 8446 §4' },
        { key: 'len', name: { ar: 'طول المصافحة', en: 'Handshake length' }, bit: 48, bits: 24,
          meaning: { ar: b.body + ' بايت (٣ بايت طول).', en: b.body + ' bytes (3-byte length).' }, rfc: 'RFC 8446 §4' },
        { key: 'ver', name: { ar: 'legacy_version', en: 'legacy_version' }, bit: 72, bits: 16,
          meaning: { ar: '0x0303 — أقصى نسخة قديمة، عشان الأجهزة الوسيطة ما ترفضش الرسالة.', en: '0x0303 — the highest legacy version, so middleboxes do not reject the message.' }, rfc: 'RFC 8446 §4.1.2' },
        { key: 'rand', name: { ar: 'Random', en: 'Random' }, bit: 88, bits: 256,
          meaning: { ar: '٣٢ بايت عشوائية — بتدخل في اشتقاق المفاتيح.', en: '32 random bytes — they feed the key derivation.' }, rfc: 'RFC 8446 §4.1.2' },
        { key: 'sid', name: { ar: 'Session ID', en: 'Session ID' }, bit: 344, bits: 264,
          meaning: { ar: '٣٢ بايت للتوافق مع الأجهزة الوسيطة (middlebox compatibility mode).', en: '32 bytes for middlebox compatibility mode.' }, rfc: 'RFC 8446 §4.1.2' },
        { key: 'cs', name: { ar: 'أجنحة التشفير', en: 'Cipher suites' }, bit: 608, bits: 64,
          meaning: { ar: '0x1301 و0x1302 و0x1303: AES-128-GCM وAES-256-GCM وChaCha20 — كلها AEAD.', en: '0x1301, 0x1302, 0x1303: AES-128-GCM, AES-256-GCM, ChaCha20 — all AEAD.' }, rfc: 'RFC 8446 §B.4' },
        { key: 'ext', name: { ar: 'الإضافات', en: 'Extensions' }, bit: 672, bits: b.ext * 8,
          meaning: { ar: 'server_name وsignature_algorithms وsupported_versions وkey_share — والأخيرة شايلة المفتاح العام (' + GROUPS[st.group].len + ' بايت).', en: 'server_name, signature_algorithms, supported_versions and key_share — the last carries the public key (' + GROUPS[st.group].len + ' bytes).' }, rfc: 'RFC 8446 §4.2' }
      ], bitWords: 4,
        title: { ar: 'ClientHello — ' + b.bytes.length + ' بايت', en: 'ClientHello — ' + b.bytes.length + ' bytes' } });
      mSize.set(String(b.bytes.length));
      mGroup.set(GROUPS[st.group].name);
    }

    var STEPS = [
      { from: 'c', to: 's', ar: 'ClientHello — key_share جاهز', en: 'ClientHello — key_share included', enc: false },
      { from: 's', to: 'c', ar: 'ServerHello — key_share السيرفر', en: 'ServerHello — server key_share', enc: false },
      { from: 's', to: 'c', ar: '{EncryptedExtensions}', en: '{EncryptedExtensions}', enc: true },
      { from: 's', to: 'c', ar: '{Certificate}', en: '{Certificate}', enc: true },
      { from: 's', to: 'c', ar: '{CertificateVerify}', en: '{CertificateVerify}', enc: true },
      { from: 's', to: 'c', ar: '{Finished}', en: '{Finished}', enc: true },
      { from: 'c', to: 's', ar: '{Finished}', en: '{Finished}', enc: true },
      { from: 'c', to: 's', ar: '[Application Data]', en: '[Application Data]', enc: true }
    ];

    function step() {
      if (st.step >= STEPS.length) return;
      var s = STEPS[st.step];
      seq.add({ from: s.from, to: s.to, label: api.pick({ ar: s.ar, en: s.en }), dashed: s.enc });
      log.add((s.enc ? '🔒 ' : '   ') + s.en + (s.enc ? api.t(' — مشفّرة بمفاتيح المصافحة', ' — encrypted under handshake keys') : api.t(' — واضحة على السلك', ' — visible on the wire')), s.enc ? 'ok' : 'send');
      st.step++;
      paint();
    }
    function paint() {
      mRtt.set(st.step >= 7 ? '1' : (st.step ? '…' : '0'));
      mEnc.set(String(Math.max(0, Math.min(st.step, 8) - 2)));
    }
    function start() {
      var b = build();
      build2(b);
      paint();
    }
    start();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TLS 1.3 وفّر رحلة كاملة بحركة واحدة: خلّى العميل يبعت مفتاحه في أول رسالة بدل ما يستنّى. وبعد ServerHello مفيش حاجة ظاهرة على السلك — لا شهادة ولا اسم سيرفر. والثمن إن أي جهاز وسيط بيفلتر أو بيعدّل بقى أعمى عن المحتوى، وده كان مقصود.',
      '<b>Takeaway:</b> TLS 1.3 saved a full round trip with one move: the client sends its key in the first message instead of waiting. And after ServerHello nothing is visible on the wire — no certificate, no server name. The price is that any middlebox filtering or rewriting is now blind to the content, and that was the point.'));
  }
});
