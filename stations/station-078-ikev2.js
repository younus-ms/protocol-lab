// ==========================================================================
// المحطة ٧٨ — IKEv2: التفاوض على المفاتيح (RFC 7296)
// ESP محتاج مفاتيح، وIKEv2 هو اللي بيتفق عليها: رسالتان بس (IKE_SA_INIT
// وIKE_AUTH) وبعدهم الاتصال شغّال — أسرع بكتير من IKEv1.
// ==========================================================================
LAB.define({
  num: 78, id: 'ikev2', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M7 12a5 5 0 0 1 10 0"/><circle cx="7" cy="12" r="2"/><circle cx="17" cy="12" r="2"/><path d="M12 4v16"/></svg>',
  title: { ar: 'IKEv2: رحلتان ويبقى النفق', en: 'IKEv2: two exchanges and the tunnel is up' },
  subtitle: { ar: 'IKEv2 · SA وKE وNonce', en: 'IKEv2 · SA, KE and nonce' },
  card: {
    ar: 'رسالة أولى: اقتراحات ومفتاح Diffie-Hellman، ورسالة تانية مشفّرة: الهوية والتوقيع — وبعدها ESP شغّال.',
    en: 'A first message: proposals and a Diffie-Hellman key, a second encrypted one: identity and signature — then ESP flows.'
  },
  fact: {
    ar: 'IKEv2 (RFC 7296) على UDP ٥٠٠ (و٤٥٠٠ لو خلف NAT). الرأس: Initiator SPI (٦٤ بت)، Responder SPI (٦٤ بت — صفر في أول رسالة)، Next Payload (٨ بت)، Version (٨ بت — 0x20)، Exchange Type (٨ بت: ٣٤ IKE_SA_INIT، ٣٥ IKE_AUTH، ٣٦ CREATE_CHILD_SA، ٣٧ INFORMATIONAL)، Flags (٨ بت: I = Initiator، R = Response، V = Version)، Message ID (٣٢ بت — يمنع إعادة الإرسال)، Length (٣٢ بت). IKE_SA_INIT فيه: SA payload (اقتراحات: ENCR_AES_CBC، PRF_HMAC_SHA2_256، AUTH_HMAC_SHA2_256_128، DH group 14)، KE payload (المفتاح العام لـ Diffie-Hellman)، Nonce (عشوائي). الرد بيحط الـ Responder SPI ويختار اقتراح واحد. بعد كده كل حاجة مشفّرة بمفاتيح مشتقة من الـ DH والـ nonces، وIKE_AUTH فيه: IDi (الهوية)، AUTH (توقيع على transcript بمفتاح الشهادة أو PSK)، SAi2 (اقتراح ESP)، TSi/TSr (الترافيك المطلوب: عناوين وبورتات). الميزة الكبيرة: ٢ رحلات بس مقابل ٦+ في IKEv1، ومفيش "main mode" و"aggressive mode"، والـ MOBIKE بيدعم تغيير العنوان. وكل مفاتيح ESP بتتشقق من الـ SKEYSEED اللي جاي من DH — يعني forward secrecy حقيقية.',
    en: 'IKEv2 (RFC 7296) runs on UDP 500 (and 4500 behind NAT). The header: Initiator SPI (64 bits), Responder SPI (64 bits — zero in the first message), Next Payload (8 bits), Version (8 bits — 0x20), Exchange Type (8 bits: 34 IKE_SA_INIT, 35 IKE_AUTH, 36 CREATE_CHILD_SA, 37 INFORMATIONAL), Flags (8 bits: I = initiator, R = response, V = version), Message ID (32 bits — replay protection), Length (32 bits). IKE_SA_INIT holds: an SA payload (proposals: ENCR_AES_CBC, PRF_HMAC_SHA2_256, AUTH_HMAC_SHA2_256_128, DH group 14), a KE payload (the Diffie-Hellman public key), and a Nonce. The reply sets the responder SPI and picks one proposal. Everything after that is encrypted under keys derived from the DH and the nonces, and IKE_AUTH carries: IDi (identity), AUTH (a signature over the transcript with the certificate key or a PSK), SAi2 (the ESP proposal), TSi/TSr (the traffic selectors: addresses and ports). The big win: two exchanges instead of IKEv1’s six or more, no “main mode” versus “aggressive mode”, and MOBIKE supports changing addresses. And every ESP key descends from the DH-derived SKEYSEED — real forward secrecy.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين IKE_SA_INIT وIKE_AUTH وشوف الرسالة الأولى واضحة (اقتراحات وDH)، والتانية كلها مشفّرة إلا الرأس. وبص على Message ID: بيزيد مع كل تبادل ويمنع إعادة الإرسال.',
    en: '<b>Try this:</b> switch between IKE_SA_INIT and IKE_AUTH and see the first message readable (proposals and DH) while the second is encrypted except its header. And watch the message id: it increments per exchange and blocks replay.'
  },
  rfcLabel: 'RFC 7296 §3.1',
  sourceLabel: 'RFC 7296 §3.1 (IKE header), §3.3 (IKE_SA_INIT), §3.4 (IKE_AUTH), §2.14 (proposals), RFC 7383 (fragmentation)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7296.html#section-3.1',

  init: function (api) {
    var st = { auth: false };

    var wireBody = api.card('wire', { ar: 'رسالة IKEv2', en: 'The IKEv2 message' }, 'RFC 7296 §3.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'رحلتان', en: 'Two exchanges' }, 'RFC 7296 §1.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'i', label: { ar: 'المبتدئ', en: 'Initiator' } },
              { id: 'r', label: { ar: 'المستجيب', en: 'Responder' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'Exchange', en: 'Exchange' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mId = api.metric({ label: { ar: 'Message ID', en: 'Message id' } });
    var mEnc = api.metric({ label: { ar: 'مشفّر؟', en: 'Encrypted?' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'التبادل', en: 'Exchange' }, value: 'init',
      options: [{ value: 'init', label: { ar: 'IKE_SA_INIT', en: 'IKE_SA_INIT' } },
                { value: 'auth', label: { ar: 'IKE_AUTH', en: 'IKE_AUTH' } }],
      onchange: function (v) { st.auth = v === 'auth'; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'نفّذ التبادل', en: 'Run the exchange' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    function build() {
      var ispi = [], rspi = [];
      for (var i = 0; i < 8; i++) { ispi.push(0x11 + i * 3); rspi.push(st.auth ? 0x91 + i * 5 : 0); }
      var payload;
      if (!st.auth) {
        // SA payload (نوع ٣٣): اقتراح واحد + ٤ تحويلات
        var proposal = [0x00, 0x00, 0x00, 0x2c, 0x01, 0x01, 0x00, 0x04]
          .concat([0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x0c, 0x80, 0x0e, 0x01, 0x00])   // ENCR_AES_CBC-128
          .concat([0x03, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x05])                            // PRF_HMAC_SHA2_256
          .concat([0x03, 0x00, 0x00, 0x08, 0x03, 0x00, 0x00, 0x0c])                            // AUTH_HMAC_SHA2_256_128
          .concat([0x03, 0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x0e]);                           // DH group 14
        var sa = [0x21, 0x00, 0x00, 0x00].concat([(proposal.length >> 8) & 255, proposal.length & 255]).concat(proposal);
        var ke = [0x22, 0x00, 0x00, 0x88].concat([0x00, 0x0e, 0x00, 0x00]).concat((function () { var b = []; for (var k = 0; k < 128; k++) b.push((0x40 + k) & 255); return b; })());
        var nonce = [0x00, 0x00, 0x00, 0x24].concat((function () { var b = []; for (var n = 0; n < 32; n++) b.push((0xa0 + n) & 255); return b; })());
        payload = sa.concat(ke, nonce);
      } else {
        // IKE_AUTH: كل الحمولات مشفّرة (نوع ٤٦ = SK)
        payload = [0x2e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c].concat((function () {
          var b = []; for (var k = 0; k < 120; k++) b.push((0x63 + k * 7) & 255); return b;
        })());
      }
      var total = 28 + payload.length;
      var bytes = ispi.concat(rspi, [!st.auth ? 0x21 : 0x2e, 0x20, !st.auth ? 34 : 35, 0x08, 0x00, 0x00, 0x00, !st.auth ? 0x00 : 0x01, (total >> 24) & 255, (total >> 16) & 255, (total >> 8) & 255, total & 255], payload);

      wire.set({ bytes: bytes, fields: [
        { key: 'ispi', name: { ar: 'Initiator SPI', en: 'Initiator SPI' }, bit: 0, bits: 64, meaning: { ar: '٨ بايت — معرّف الطرف المبتدئ للـ IKE SA.', en: '8 bytes — the initiator’s identifier for the IKE SA.' }, rfc: 'RFC 7296 §3.1' },
        { key: 'rspi', name: { ar: 'Responder SPI', en: 'Responder SPI' }, bit: 64, bits: 64, meaning: { ar: st.auth ? 'معرّف المستجيب (كان صفر في أول رسالة).' : 'صفر — أول رسالة، والمستجيب لسه ما اختارش معرّفه.', en: st.auth ? 'The responder’s id (zero in the first message).' : 'Zero — the first message, and the responder has not chosen its id yet.' }, rfc: 'RFC 7296 §3.1' },
        { key: 'np', name: { ar: 'Next Payload · Version', en: 'Next payload · version' }, bit: 128, bits: 16, meaning: { ar: '0x21 = SA، والنسخة 0x20 = IKEv2.', en: '0x21 = SA, and version 0x20 = IKEv2.' }, rfc: 'RFC 7296 §3.1' },
        { key: 'ex', name: { ar: 'Exchange Type · Flags', en: 'Exchange type · flags' }, bit: 144, bits: 16, meaning: { ar: (st.auth ? '٣٥ = IKE_AUTH' : '٣٤ = IKE_SA_INIT') + '، Flags 0x08 = Initiator.', en: (st.auth ? '35 = IKE_AUTH' : '34 = IKE_SA_INIT') + ', flags 0x08 = initiator.' }, rfc: 'RFC 7296 §3.1' },
        { key: 'mid', name: { ar: 'Message ID', en: 'Message id' }, bit: 160, bits: 32, meaning: { ar: st.auth ? '١' : '٠ — بيزيد كل تبادل، ومستخدم في منع إعادة الإرسال.', en: (st.auth ? '1' : '0') + ' — one per exchange, and used for replay protection.' }, rfc: 'RFC 7296 §2.2' },
        { key: 'payload', name: { ar: 'الحمولات', en: 'Payloads' }, bit: 224, bits: (bytes.length - 28) * 8, meaning: { ar: st.auth ? 'حمولة SK (٤٦): كل حاجة مشفّرة — IDi وAUTH وTSi/TSr.' : 'SA + KE + Nonce: الاقتراحات ومفتاح Diffie-Hellman والـ nonce — كله واضح.', en: st.auth ? 'An SK payload (46): everything encrypted — IDi, AUTH, TSi/TSr.' : 'SA + KE + Nonce: the proposals, the Diffie-Hellman key and the nonce — all readable.' }, rfc: 'RFC 7296 §3.3' }
      ], bitWords: 4,
        title: { ar: (st.auth ? 'IKE_AUTH' : 'IKE_SA_INIT') + ' — ' + bytes.length + ' بايت', en: (st.auth ? 'IKE_AUTH' : 'IKE_SA_INIT') + ' — ' + bytes.length + ' bytes' } });

      mType.set(st.auth ? '35' : '34');
      mSize.set(String(bytes.length));
      mId.set(st.auth ? '1' : '0');
      mEnc.set(st.auth ? api.t('نعم', 'yes') : api.t('لأ', 'no'));
      log.clear();
      log.add(api.t((st.auth ? 'IKE_AUTH' : 'IKE_SA_INIT') + ' · ' + bytes.length + ' بايت', (st.auth ? 'IKE_AUTH' : 'IKE_SA_INIT') + ' · ' + bytes.length + ' bytes'), 'send');
      if (!st.auth) log.add(api.t('الاقتراحات: AES-CBC وHMAC-SHA2-256 وAUTH وDH group 14 — والمستجيب بيختار واحد.', 'The proposals: AES-CBC, HMAC-SHA2-256, AUTH and DH group 14 — the responder picks one.'), 'ok');
      else log.add(api.t('من هنا كله مشفّر: الهوية والتوقيع واختيارات الترافيك — مفيش حد شايف مين بيتصل بمين.', 'From here everything is encrypted: identity, signature and traffic selectors — nobody sees who connects to whom.'), 'ok');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'i', to: 'r', label: { ar: 'IKE_SA_INIT (SA + KE + Nonce)', en: 'IKE_SA_INIT (SA + KE + Nonce)' } });
      seq.add({ from: 'r', to: 'i', label: { ar: 'IKE_SA_INIT (اقتراح مختار + KE + Nonce)', en: 'IKE_SA_INIT (chosen proposal + KE + Nonce)' }, dashed: true });
      seq.add({ from: 'i', to: 'r', label: { ar: 'IKE_AUTH (IDi + AUTH + TSi/TSr) — مشفّر', en: 'IKE_AUTH (IDi + AUTH + TSi/TSr) — encrypted' }, dashed: true });
      seq.add({ from: 'r', to: 'i', label: { ar: 'IKE_AUTH — مشفّر', en: 'IKE_AUTH — encrypted' }, dashed: true });
      seq.add({ from: 'i', to: 'r', label: { ar: '[ESP] النفق شغّال', en: '[ESP] the tunnel is up' } });
      log.add(api.t('رحلتان بس، وبعدهم ESP بيتبادل بمفاتيح مشتقة من DH — forward secrecy حقيقية.', 'Two exchanges only, then ESP flows with keys derived from the DH — real forward secrecy.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> IKEv2 قصير عمدًا: رحلتان، ومفيش أوضاع متعددة، وكل حاجة بعد الأولى مشفّرة. والـ Message ID بيمنع التكرار، والـ SPI بيعرّف الاتفاقية. وده اللي بيخلي إعداد VPN حديث أسرع وأقل عرضة للأخطاء من IKEv1.',
      '<b>Takeaway:</b> IKEv2 is deliberately short: two exchanges, no multiple modes, and everything after the first is encrypted. The message id blocks replay and the SPI names the association. That is what makes a modern VPN faster to bring up and less error-prone than IKEv1.'));
  }
});
