// ==========================================================================
// المحطة ٣٥ — TLS 1.2 مقابل TLS 1.3
// الفرق مش "نسخة أحدث": الفرق في عدد الرحلات، وفي إيه اللي ظاهر على السلك،
// وفي إيه اللي اتشال خالص لأن تاريخه مليان ثغرات.
// ==========================================================================
LAB.define({
  num: 35, id: 'tls12-vs-13', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h7M4 12h7M4 17h7"/><path d="M14 9h6M17 6l3 3-3 3"/><path d="M20 16h-6M17 13l-3 3 3 3"/></svg>',
  title: { ar: 'TLS 1.2 وTLS 1.3: إيه اللي اتغيّر فعلًا', en: 'TLS 1.2 vs 1.3: what actually changed' },
  subtitle: { ar: 'TLS · مقارنة النسختين', en: 'TLS · comparing the two' },
  card: {
    ar: 'رحلة بدل اتنين، وشهادة مشفّرة، وأجنحة تشفير اتقلّت من عشرات لخمسة — والباقي اتشال لأنه كان مصدر ثغرات.',
    en: 'One round trip instead of two, an encrypted certificate, cipher suites cut from dozens to five — and the rest removed because it kept breaking.'
  },
  fact: {
    ar: 'TLS 1.2 (RFC 5246) بيعمل رحلتين كاملتين قبل أول بايت بيانات: ClientHello/ServerHello، وبعدها Certificate وServerKeyExchange وServerHelloDone، وبعدها ClientKeyExchange وChangeCipherSpec وFinished. الـ premaster secret في الحالة الشائعة (RSA key exchange) كان بيتشفّر بمفتاح الشهادة العامة — يعني أي تسريب للمفتاح الخاص بعد سنين بيفتح كل التسجيلات القديمة. TLS 1.3 (RFC 8446) شال RSA key exchange خالص وخلّى الاشتقاق كله من ECDHE (forward secrecy إلزامية)، وشال ضغط TLS (CRIME)، وإعادة التفاوض (اللي كانت مصدر ثغرات متكررة)، وCBC (BEAST/Lucky13)، وأجنحة التشفير اللي مش AEAD. الـ ChangeCipherSpec بقى رسالة توافق فقط مش جزء من المصافحة. الشهادة والسيرفر نيم بقوا مشفّرين — فالمراقب على الشبكة بقى شايف SNI بس لو مفيش ECH. عدد الأجنحة نزل من عشرات لخمسة: 0x1301 و0x1302 و0x1303 للـ AEAD، و0x1304 و0x1305 للـ CCM. والتوافق مع الأجهزة الوسيطة بقى عن طريق معرّف جلسة وهمي وChangeCipherSpec وهمي.',
    en: 'TLS 1.2 (RFC 5246) spends two full round trips before the first data byte: ClientHello/ServerHello, then Certificate, ServerKeyExchange and ServerHelloDone, then ClientKeyExchange, ChangeCipherSpec and Finished. The premaster secret in the common case (RSA key exchange) travelled encrypted under the certificate’s public key — so a private-key leak years later opens every old recording. TLS 1.3 (RFC 8446) removed RSA key exchange entirely and derives everything from ECDHE (forward secrecy is mandatory), dropped TLS compression (CRIME), renegotiation (a repeated source of bugs), CBC (BEAST/Lucky13), and every non-AEAD cipher suite. ChangeCipherSpec is now a compatibility message, not part of the handshake. The certificate and server name are encrypted, so a network observer sees SNI only without ECH. The suite list fell from dozens to five: 0x1301, 0x1302, 0x1303 for AEAD and 0x1304, 0x1305 for CCM. Middlebox compatibility now relies on a dummy session id and a dummy ChangeCipherSpec.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين النسختين وشوف عدد الرحلات والرسائل الواضحة على السلك بيتغيّروا. وفي TLS 1.2 جرّب تبديل «RSA key exchange» وشوف إن السر بيتحمّل جوه الرسالة بمفتاح الشهادة — دي بالظبط الحاجة اللي اتشالت.',
    en: '<b>Try this:</b> switch between the versions and watch the round-trip count and the messages visible on the wire change. In TLS 1.2, switch to RSA key exchange and see the secret travelling inside a message under the certificate key — that is exactly what was removed.'
  },
  rfcLabel: 'RFC 8446 Appendix D',
  sourceLabel: 'RFC 8446 §1.2, Appendix D (differences from TLS 1.2), RFC 5246 §7.4 (full handshake), RFC 8446 §B.4 (cipher suites)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8446.html#appendix-D',

  init: function (api) {
    var st = { v: '13', kx: 'ecdhe' };

    var seqBody = api.card('stage', { ar: 'الرسائل والرحلات', en: 'Messages and round trips' }, 'RFC 8446 Appendix D');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var tblBody = api.card('wire', { ar: 'الفرق بند بند', en: 'Difference by difference' }, 'RFC 8446');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'البند', en: 'Item' }, { ar: 'TLS 1.2', en: 'TLS 1.2' }, { ar: 'TLS 1.3', en: 'TLS 1.3' }], rows: [] });

    var logBody = api.card('log', { ar: 'اللي بيشوفه المراقب', en: 'What an observer sees' }, '');
    var log = LAB.log(logBody);

    var mRtt = api.metric({ label: { ar: 'الرحلات قبل البيانات', en: 'RTTs before data' }, unit: 'RTT' });
    var mSuites = api.metric({ label: { ar: 'أجنحة', en: 'Suites' } });
    var mFs = api.metric({ label: { ar: 'Forward secrecy', en: 'Forward secrecy' } });
    var mPlain = api.metric({ label: { ar: 'رسائل واضحة', en: 'Plaintext msgs' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'النسخة', en: 'Version' }, value: '13',
      options: [{ value: '12', label: { ar: 'TLS 1.2', en: 'TLS 1.2' } },
                { value: '13', label: { ar: 'TLS 1.3', en: 'TLS 1.3' } }],
      onchange: function (v) { st.v = v; render(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'تبادل المفاتيح (١.٢)', en: 'Key exchange (1.2)' }, value: 'ecdhe',
      options: [{ value: 'rsa', label: { ar: 'RSA', en: 'RSA' } },
                { value: 'ecdhe', label: { ar: 'ECDHE', en: 'ECDHE' } }],
      onchange: function (v) { st.kx = v; render(); }
    });

    function render() {
      seq.clear(); log.clear();
      var rows = [];
      if (st.v === '12') {
        seq.add({ from: 'c', to: 's', label: { ar: 'ClientHello (واضح)', en: 'ClientHello (plain)' } });
        seq.add({ from: 's', to: 'c', label: { ar: 'ServerHello + Certificate + ServerHelloDone (واضح)', en: 'ServerHello + Certificate + ServerHelloDone (plain)' } });
        seq.add({ from: 'c', to: 's', label: { ar: 'ClientKeyExchange + CCS + Finished', en: 'ClientKeyExchange + CCS + Finished' } });
        seq.add({ from: 's', to: 'c', label: { ar: 'CCS + Finished', en: 'CCS + Finished' } });
        seq.add({ from: 'c', to: 's', label: { ar: '[Application Data]', en: '[Application Data]' }, dashed: true });
        mRtt.set('2');
        mSuites.set('~37');
        mFs.set(st.kx === 'ecdhe' ? api.t('لو ECDHE بس', 'only with ECDHE') : api.t('لأ', 'no'));
        mPlain.set('4');
        log.add(api.t('المراقب شايف: اسم السيرفر (SNI) والشهادة كاملة — يعني مواقع اللي بتزورها وشهادة السيرفر.', 'Observer sees: the server name (SNI) and the whole certificate — so which sites you visit and their certificates.'), 'warn');
        if (st.kx === 'rsa') log.add(api.t('والسرّ محمول بمفتاح الشهادة: تسريب المفتاح الخاص بعد سنين يفتح التسجيل ده.', 'And the secret rides under the certificate key: a private-key leak years later opens this recording.'), 'err');
      } else {
        seq.add({ from: 'c', to: 's', label: { ar: 'ClientHello + key_share (واضح)', en: 'ClientHello + key_share (plain)' } });
        seq.add({ from: 's', to: 'c', label: { ar: 'ServerHello (واضح)', en: 'ServerHello (plain)' } });
        seq.add({ from: 's', to: 'c', label: { ar: '{EE, Cert, CV, Fin} — مشفّر', en: '{EE, Cert, CV, Fin} — encrypted' }, dashed: true });
        seq.add({ from: 'c', to: 's', label: { ar: '{Finished} + [App Data]', en: '{Finished} + [App Data]' }, dashed: true });
        mRtt.set('1');
        mSuites.set('5');
        mFs.set(api.t('دايمًا', 'always'));
        mPlain.set('2');
        log.add(api.t('المراقب شايف: اسم السيرفر بس — الشهادة والأسماء الداخلية كلها مشفّرة.', 'Observer sees: the server name only — the certificate and inner names are all encrypted.'), 'ok');
      }
      tbl.set([
        { cells: [api.t('الرحلات', 'Round trips'), '2', '1'], on: true },
        { cells: [api.t('تبادل المفاتيح', 'Key exchange'), 'RSA أو (EC)DHE', 'DHE/ECDHE فقط'] },
        { cells: [api.t('Forward secrecy', 'Forward secrecy'), api.t('اختيارية', 'optional'), api.t('إلزامية', 'mandatory')] },
        { cells: [api.t('التشفير', 'Cipher'), 'AEAD أو CBC', 'AEAD فقط'] },
        { cells: [api.t('الضغط', 'Compression'), api.t('موجود', 'present'), api.t('اتشال', 'removed')] },
        { cells: [api.t('إعادة التفاوض', 'Renegotiation'), api.t('موجودة', 'present'), api.t('اتشالت', 'removed')] },
        { cells: [api.t('الشهادة', 'Certificate'), api.t('واضحة', 'plaintext'), api.t('مشفّرة', 'encrypted')] },
        { cells: [api.t('عدد الأجنحة', 'Suite count'), '~37', '5'] },
        { cells: [api.t('ChangeCipherSpec', 'ChangeCipherSpec'), api.t('جزء من المصافحة', 'part of the handshake'), api.t('توافق فقط', 'compatibility only')] }
      ]);
    }
    render();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TLS 1.3 مش تحسين — تنضيف. كل حاجة اتشالت كانت مصدر ثغرة مثبتة، وكل حاجة اتضافت (رحلة واحدة، شهادة مشفّرة، forward secrecy إلزامية) بتحل مشكلة كانت بتحصل في الواقع. الثمن إن أي وسيط بيفحص الترافيك بقى أعمى، وده خلّى ECH وmiddlebox handling موضوع لوحده.',
      '<b>Takeaway:</b> TLS 1.3 is not an improvement — it is a cleanup. Everything removed had produced a proven break, and everything added (one round trip, an encrypted certificate, mandatory forward secrecy) fixes a problem that happened in the field. The price is that any traffic-inspecting middlebox is now blind, which is why ECH and middlebox handling became their own topic.'));
  }
});
