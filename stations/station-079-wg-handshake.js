// ==========================================================================
// المحطة ٧٩ — WireGuard: المصافحة (WireGuard protocol §5.4.2)
// WireGuard مش IKE: مفيش تفاوض خالص. الخوارزميات ثابتة، والرسالة الأولى
// ١٤٨ بايت بالظبط — أي تغيير في الطول معناه رسالة غلط.
// ==========================================================================
LAB.define({
  num: 79, id: 'wg-handshake', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h6M15 12h6"/><circle cx="12" cy="12" r="3"/><path d="M12 5v2M12 17v2"/></svg>',
  title: { ar: 'WireGuard: مصافحة بلا تفاوض', en: 'WireGuard: a handshake with nothing to negotiate' },
  subtitle: { ar: 'WireGuard · ١٤٨ بايت', en: 'WireGuard · 148 bytes' },
  card: {
    ar: 'مفيش قائمة خوارزميات ولا اقتراحات: ChaCha20 وCurve25519 وBLAKE2s ثابتين، والرسالة ١٤٨ بايت بالظبط.',
    en: 'No algorithm list and no proposals: ChaCha20, Curve25519 and BLAKE2s are fixed, and the message is exactly 148 bytes.'
  },
  fact: {
    ar: 'WireGuard (بروتوكول موثّق في ورقته الرسمية) على UDP — البورت الافتراضي ٥١٨٢٠. رسالة المصافحة الأولى (Handshake Initiation) ١٤٨ بايت بالظبط: Type (٨ بت = ١)، Reserved (٢٤ بت = أصفار)، Sender Index (٣٢ بت — معرّف المتصل)، Ephemeral (٣٢ بايت — مفتاح Curve25519 مؤقت)، Encrypted Static (٤٨ بايت — المفتاح العام الثابت مشفّر بـ ChaCha20-Poly1305 بمفتاح مشتق من الـ ephemeral)، Encrypted Timestamp (٢٨ بايت — TAI64N مشفّر، بيمنع إعادة الإرسال)، MAC1 (١٦ بايت — BLAKE2s على الرسالة بمفتاح مشتق من مفتاح المستلم العام، عشان السيرفر يرفض الحزم العشوائية قبل أي عملية تشفير)، MAC2 (١٦ بايت — بيتحسب لو الجدار الناري بيستخدم cookie، وده مقاومة لـ DoS). الرد (Handshake Response) ٩٢ بايت: Type ٢، Sender Index، Receiver Index، Ephemeral، Encrypted Nothing (١٦ بايت)، MAC1، MAC2. بعد كده رسائل النقل (Type ٤) بتيجي بأي ترتيب ومحدش فيهم بيعمل تفاوض. الميزة: الكود صغير جدًا (٤٠٠٠ سطر تقريبًا) والخوارزميات محددة، فمفيش "إعداد ضعيف". العيب: مفيش agility — لو ChaCha20 اتكسر، لازم نسخة جديدة من البروتوكول.',
    en: 'WireGuard (documented in its own protocol paper) runs on UDP — port 51820 by default. The first handshake message (Initiation) is exactly 148 bytes: type (8 bits = 1), reserved (24 bits = zero), sender index (32 bits — the initiator’s id), ephemeral (32 bytes — a temporary Curve25519 key), encrypted static (48 bytes — the long-term public key encrypted with ChaCha20-Poly1305 under a key derived from the ephemeral), encrypted timestamp (28 bytes — an encrypted TAI64N that blocks replay), MAC1 (16 bytes — BLAKE2s over the message keyed from the recipient’s public key, so the server can drop junk before any crypto), MAC2 (16 bytes — computed when a firewall uses cookies, giving DoS resistance). The response is 92 bytes: type 2, sender index, receiver index, ephemeral, encrypted nothing (16 bytes), MAC1, MAC2. After that transport messages (type 4) arrive in any order and nothing negotiates. The gain: very small code (about 4000 lines) with fixed algorithms, so there is no “weak configuration”. The cost: no agility — if ChaCha20 breaks, a new protocol version is required.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شوف الـ MAC1: بيتحسب على الرسالة بمفتاح مشتق من مفتاح المستلم العام — عشان السيرفر يرفض الحزم العشوائية قبل أي تشفير. وبص على الطول: ١٤٨ بايت بالظبط، مفيش أي مرونة.',
    en: '<b>Try this:</b> look at MAC1: it is computed over the message with a key derived from the recipient’s public key, so the server can drop junk before any crypto. And note the length: exactly 148 bytes, with no flexibility at all.'
  },
  rfcLabel: 'WireGuard §5.4.2',
  sourceLabel: 'WireGuard protocol paper §5.4.2 (handshake initiation), §5.4.3 (response), §5.4.4 (cookie), §5.1 (cryptokey routing)',
  sourceUrl: 'https://www.wireguard.com/papers/wireguard.pdf',

  init: function (api) {
    var st = { cookie: false };

    var wireBody = api.card('wire', { ar: 'Handshake Initiation', en: 'Handshake initiation' }, 'WireGuard §5.4.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المصافحة', en: 'The handshake' }, 'WireGuard §5.4');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'a', label: { ar: 'المتصل', en: 'Initiator' } },
              { id: 'b', label: { ar: 'المستجيب', en: 'Responder' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mMac = api.metric({ label: { ar: 'MAC2', en: 'MAC2' } });
    var mIdx = api.metric({ label: { ar: 'Sender Index', en: 'Sender index' } });
    var mCrypto = api.metric({ label: { ar: 'التشفير', en: 'Crypto' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'cookie (مقاومة DoS)', en: 'cookie (DoS resistance)' }, value: false,
      onLabel: { ar: 'موجود', en: 'present' }, offLabel: { ar: 'أصفار', en: 'zeros' },
      onchange: function (v) { st.cookie = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'نفّذ المصافحة', en: 'Run the handshake' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    function build() {
      var bytes = [0x01, 0x00, 0x00, 0x00]
        .concat([0x1a, 0x2b, 0x3c, 0x4d])                      // sender index
        .concat((function () { var b = []; for (var i = 0; i < 32; i++) b.push((0x70 + i * 3) & 255); return b; })())  // ephemeral
        .concat((function () { var b = []; for (var i = 0; i < 48; i++) b.push((0x20 + i * 5) & 255); return b; })())  // encrypted static
        .concat((function () { var b = []; for (var i = 0; i < 28; i++) b.push((0xc0 + i * 7) & 255); return b; })())  // encrypted timestamp
        .concat((function () { var b = []; for (var i = 0; i < 16; i++) b.push((0x4a + i) & 255); return b; })())      // MAC1
        .concat((function () { var b = []; for (var i = 0; i < 16; i++) b.push(st.cookie ? ((0x9e + i * 11) & 255) : 0); return b; })()); // MAC2

      wire.set({ bytes: bytes, fields: [
        { key: 'type', name: { ar: 'Type + Reserved', en: 'Type and reserved' }, bit: 0, bits: 32,
          meaning: { ar: 'النوع ١ = Handshake Initiation، و٣ بايت أصفار — الـ reserved لازم صفر.', en: 'Type 1 = handshake initiation, and three zero bytes — reserved must be zero.' }, rfc: 'WireGuard §5.4.2' },
        { key: 'idx', name: { ar: 'Sender Index', en: 'Sender index' }, bit: 32, bits: 32,
          meaning: { ar: '0x1a2b3c4d — معرّف الجلسة عند المتصل؛ المستجيب بيستخدمه في الرد.', en: '0x1a2b3c4d — the session id at the initiator; the responder echoes it in the reply.' }, rfc: 'WireGuard §5.4.2' },
        { key: 'eph', name: { ar: 'Ephemeral', en: 'Ephemeral' }, bit: 64, bits: 256,
          meaning: { ar: '٣٢ بايت Curve25519 مؤقت — منه بيتولد المفتاح، وبيموت مع الجلسة (forward secrecy).', en: '32 bytes of a temporary Curve25519 key — the key is derived from it and dies with the session (forward secrecy).' }, rfc: 'WireGuard §5.4.2' },
        { key: 'st', name: { ar: 'Encrypted Static', en: 'Encrypted static' }, bit: 320, bits: 384,
          meaning: { ar: '٤٨ بايت: المفتاح العام الثابت (٣٢) + tag (١٦)، مشفّر بـ ChaCha20-Poly1305 — مفيش هوية واضحة على السلك.', en: '48 bytes: the long-term public key (32) plus a 16-byte tag, encrypted with ChaCha20-Poly1305 — no identity in the clear.' }, rfc: 'WireGuard §5.4.2' },
        { key: 'ts', name: { ar: 'Encrypted Timestamp', en: 'Encrypted timestamp' }, bit: 704, bits: 224,
          meaning: { ar: '٢٨ بايت: TAI64N مشفّر — المستجيب بيرفض أي طابع قديم، فإعادة إرسال مصافحة قديمة مستحيلة.', en: '28 bytes: an encrypted TAI64N — the responder rejects stale ones, so replaying an old handshake is impossible.' }, rfc: 'WireGuard §5.4.2' },
        { key: 'mac1', name: { ar: 'MAC1', en: 'MAC1' }, bit: 928, bits: 128,
          meaning: { ar: 'BLAKE2s بمفتاح مشتق من مفتاح المستلم العام — السيرفر بيرفض أي حزمة ما تعدّيش ده قبل أي عملية تشفير.', en: 'BLAKE2s keyed from the recipient’s public key — the server drops anything failing this before doing crypto.' }, rfc: 'WireGuard §5.4.2' },
        { key: 'mac2', name: { ar: 'MAC2', en: 'MAC2' }, bit: 1056, bits: 128,
          meaning: { ar: st.cookie ? 'محسوب: الجدار الناري بعت cookie، والحزمة أثبتت إنها من العنوان ده.' : 'أصفار: مفيش cookie مطلوب (تحت الحمل العادي).', en: st.cookie ? 'Computed: the firewall sent a cookie and the packet proved it came from that address.' : 'Zeros: no cookie required (normal load).' }, rfc: 'WireGuard §5.4.4' }
      ], bitWords: 4,
        title: { ar: 'Handshake Initiation — ' + bytes.length + ' بايت', en: 'Handshake initiation — ' + bytes.length + ' bytes' } });

      mSize.set(String(bytes.length));
      mMac.set(st.cookie ? api.t('محسوب', 'computed') : api.t('أصفار', 'zeros'));
      mIdx.set('0x1a2b3c4d');
      mCrypto.set('ChaCha20 · Curve25519 · BLAKE2s');
      log.clear();
      log.add(api.t('Initiation: ١٤٨ بايت بالظبط — النوع ١، ومفيش أي قائمة خوارزميات.', 'Initiation: exactly 148 bytes — type 1, and not a single algorithm list.'), 'send');
      if (st.cookie) log.add(api.t('MAC2 محسوب: السيرفر تحت حمل، فطلب cookie قبل ما يصرف تشفير.', 'MAC2 computed: the server is under load and asked for a cookie before spending crypto.'), 'warn');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'a', to: 'b', label: { ar: 'Initiation (١٤٨ بايت)', en: 'Initiation (148 bytes)' } });
      seq.add({ from: 'b', to: 'a', label: { ar: 'Response (٩٢ بايت)', en: 'Response (92 bytes)' }, dashed: true });
      seq.add({ from: 'a', to: 'b', label: { ar: 'Transport: أول حزمة بيانات', en: 'Transport: the first data packet' } });
      log.add(api.t('رحلتان وخلاص: مفيش IKE_AUTH ولا شهادات — الثقة بتبقى من تبادل المفاتيح العامة في الكونفيج.', 'Two messages and that is it: no IKE_AUTH and no certificates — trust comes from exchanging public keys in configuration.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> WireGuard اختار البساطة على المرونة: خوارزميات ثابتة، رسالة بطول محدد، ومفيش تفاوض ممكن يضعّف الاتصال. وده اللي بيخلي الكود صغير وقابل للتدقيق — والثمن إن أي كسر في ChaCha20 محتاج نسخة بروتوكول جديدة، مش تغيير إعداد.',
      '<b>Takeaway:</b> WireGuard chose simplicity over flexibility: fixed algorithms, fixed message sizes, and no negotiation that could weaken the link. That is what keeps the code small and auditable — the price is that a break in ChaCha20 needs a new protocol version, not a config change.'));
  }
});
