// ==========================================================================
// المحطة ٧٧ — IPsec ESP (RFC 4303)
// ESP بيشفّر الحزمة كلها (أو حمولتها) وبيتحقق من سلامتها. رأسه صغير:
// SPI ورقم تسلسل، وفي الآخر ICV. الـ SPI هو اللي بيقول للحظة "أي اتفاقية".
// ==========================================================================
LAB.define({
  num: 77, id: 'ipsec-esp', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="8" width="18" height="8" rx="2"/><path d="M7 8v8M17 8v8"/></svg>',
  title: { ar: 'ESP: تشفير ومصادقة للحزمة', en: 'ESP: encrypting and authenticating the packet' },
  subtitle: { ar: 'IPsec · ESP والنفق', en: 'IPsec · ESP and tunnels' },
  card: {
    ar: 'SPI ورقم تسلسل في الأول، ICV في الآخر، وكل اللي بينهم مشفّر — والبورت الأصلي مخفي.',
    en: 'An SPI and sequence at the front, an ICV at the end, and everything between encrypted — the original port is hidden.'
  },
  fact: {
    ar: 'ESP (RFC 4303) بروتوكول IP رقم ٥٠. الحزمة: SPI (٣٢ بت — معرّف اتفاقية الأمان SA، وبيقول للمستقبل أي مفاتيح يستخدم)، Sequence Number (٣٢ بت — عدّاد، وبيمنع إعادة الإرسال؛ الـ ESN بيوسّعه لـ ٦٤)، ثم IV (حسب التشفير: ١٦ بايت لـ AES-CBC، ٨ لـ AES-GCM)، ثم الحمولة المشفّرة، ثم (في النفق) Trailer فيه Padding وPad Length وNext Header (البروتوكول الأصلي — TCP أو UDP)، ثم ICV (Integrity Check Value — من ١٢ لـ ١٦ بايت حسب الخوارزمية). وضعان: Transport — الهيدر الأصلي بيبقى ظاهر، والحزمتين بيتشفّروا، والـ Next Header في الـ Trailer بيقول TCP؛ Tunnel — الحزمة كلها (بهيدرها) بتتحوّل لحمولة، وبيتضاف هيدر IP جديد (SPI ورقم التسلسل بيبقوا في ESP جوّه الهيدر الجديد). الفرق العملي: في النفق، المراقب بيشوف عناوين البوابتين بس — البورتات والعناوين الداخلية كلها مخفية. وESP لوحده مابيضمنش الـ anti-replay لو المستقبل مش حافظ نافذة — الـ window الافتراضية ٦٤ حزمة. والـ AH (رقم ٥١) مصادقة بس من غير تشفير — وده اللي بيخلي ESP هو الافتراضي في كل VPN حديث.',
    en: 'ESP (RFC 4303) is IP protocol 50. The packet: SPI (32 bits — the Security Association identifier, telling the receiver which keys to use), Sequence Number (32 bits — a counter that also blocks replay, with ESN widening it to 64), then the IV (cipher dependent: 16 bytes for AES-CBC, 8 for AES-GCM), then the encrypted payload, then (in tunnel mode) a trailer holding padding, pad length and the next header (the original protocol — TCP or UDP), then the ICV (integrity check value, 12 to 16 bytes depending on the algorithm). Two modes: transport — the original header stays visible, the two hosts encrypt, and the next header in the trailer says TCP; tunnel — the whole packet including its header becomes payload, a new IP header is added, and the SPI and sequence now live in ESP inside that new header. The practical difference: in a tunnel an observer sees only the two gateway addresses — the inner addresses and ports are hidden. And ESP alone does not guarantee anti-replay unless the receiver keeps a window — the default window is 64 packets. AH (protocol 51) authenticates without encrypting, which is why ESP is the default in every modern VPN.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين Transport وTunnel وشوف عناوين IP والبورت: في النفق البورت الأصلي بيختفي خالص. بعد كده بدّل التشفير لـ AES-GCM وشوف الـ IV بيقصر والـ ICV بيتغيّر.',
    en: '<b>Try this:</b> switch between transport and tunnel and watch the addresses and ports: in a tunnel the original port disappears entirely. Then switch the cipher to AES-GCM and watch the IV shorten and the ICV change.'
  },
  rfcLabel: 'RFC 4303 §3.1',
  sourceLabel: 'RFC 4303 §3.1 (ESP packet), §3.3 (sequence and anti-replay), §3.4 (modes), RFC 4106 (AES-GCM)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4303.html#section-3.1',

  init: function (api) {
    var st = { tunnel: true, cipher: 'cbc' };

    var wireBody = api.card('wire', { ar: 'الحزمة على السلك', en: 'The packet on the wire' }, 'RFC 4303 §3.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الوضعان', en: 'The two modes' }, 'RFC 4303 §3.4');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'البند', en: 'Item' }, { ar: 'Transport', en: 'Transport' }, { ar: 'Tunnel', en: 'Tunnel' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mOver = api.metric({ label: { ar: 'زيادة الحجم', en: 'Overhead' }, unit: 'B' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mSpi = api.metric({ label: { ar: 'SPI', en: 'SPI' } });
    var mIc = api.metric({ label: { ar: 'ICV', en: 'ICV' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'الوضع', en: 'Mode' }, value: 'tunnel',
      options: [{ value: 'transport', label: { ar: 'Transport', en: 'Transport' } },
                { value: 'tunnel', label: { ar: 'Tunnel', en: 'Tunnel' } }],
      onchange: function (v) { st.tunnel = v === 'tunnel'; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'التشفير', en: 'Cipher' }, value: 'cbc',
      options: [{ value: 'cbc', label: { ar: 'AES-CBC', en: 'AES-CBC' } },
                { value: 'gcm', label: { ar: 'AES-GCM', en: 'AES-GCM' } }],
      onchange: function (v) { st.cipher = v; build(); }
    });

    function build() {
      var ivLen = st.cipher === 'cbc' ? 16 : 8;
      var icvLen = st.cipher === 'cbc' ? 12 : 16;
      // الحمولة الأصلية: TCP على 443 مع بيانات
      var inner = [];
      if (st.tunnel) {
        // هيدر IP داخلي كامل + TCP + بيانات
        inner = [0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x05, 0x5d, 0xb8, 0xd8, 0x22]
          .concat([0xc3, 0x50, 0x01, 0xbb].concat((function () { var b = []; for (var i = 0; i < 20; i++) b.push((0x11 + i) & 255); return b; })()));
      } else {
        inner = [0xc3, 0x50, 0x01, 0xbb].concat((function () { var b = []; for (var i = 0; i < 36; i++) b.push((0x11 + i) & 255); return b; })());
      }
      var padLen = (16 - ((inner.length + 2) % 16)) % 16;
      var trailer = [];
      for (var p = 0; p < padLen; p++) trailer.push(p + 1);
      trailer = trailer.concat([padLen, st.tunnel ? 4 : 6]); // Next Header: 4 = IP-in-IP، 6 = TCP
      var spi = [0x0a, 0x1b, 0x2c, 0x3d];
      var seq = [0x00, 0x00, 0x00, 0x2a];
      var iv = [];
      for (var i = 0; i < ivLen; i++) iv.push((0x80 + i * 7) & 255);
      var encLen = inner.length + trailer.length;
      var cipherText = [];
      for (var k = 0; k < encLen; k++) cipherText.push((0x5c + k * 13) & 255);
      var icv = [];
      for (var j = 0; j < icvLen; j++) icv.push((0x2e + j * 11) & 255);

      var esp = spi.concat(seq, iv, cipherText, icv);
      var bytes = esp;
      var outer = [];
      if (st.tunnel) {
        // هيدر IP خارجي (٥٠ = ESP)
        outer = [0x45, 0x00, 0x00, 0x00, 0x00, 0x01, 0x40, 0x00, 0x40, 0x32, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01, 0xc0, 0xa8, 0x01, 0x02];
        var total = 20 + esp.length;
        outer[2] = (total >> 8) & 255; outer[3] = total & 255;
        bytes = outer.concat(esp);
      }
      var offSpi = st.tunnel ? 20 : 0;
      var offIv = offSpi + 8;
      var offCt = offIv + ivLen;
      var offIcv = offCt + encLen;

      var fields = [];
      if (st.tunnel) fields.push({ key: 'ip', name: { ar: 'هيدر IP خارجي', en: 'Outer IP header' }, bit: 0, bits: 160, meaning: { ar: 'العناوين الظاهرة هي عناوين البوابتين بس، والبروتوكول ٥٠ = ESP.', en: 'The visible addresses are only the two gateways, and protocol 50 = ESP.' }, rfc: 'RFC 4303 §3.1.1' });
      fields = fields.concat([
        { key: 'spi', name: { ar: 'SPI', en: 'SPI' }, bit: offSpi * 8, bits: 32, meaning: { ar: '0x0a1b2c3d — معرّف اتفاقية الأمان: بيقول للمستقبل أي مفاتيح وخوارزميات.', en: '0x0a1b2c3d — the SA identifier: it tells the receiver which keys and algorithms apply.' }, rfc: 'RFC 4303 §2.1' },
        { key: 'seq', name: { ar: 'Sequence Number', en: 'Sequence number' }, bit: (offSpi + 4) * 8, bits: 32, meaning: { ar: '٤٢ — بيزيد لكل حزمة، وبيمنع إعادة الإرسال (النافذة ٦٤ افتراضيًا).', en: '42 — one per packet, and it blocks replay (the default window is 64).' }, rfc: 'RFC 4303 §3.3' },
        { key: 'iv', name: { ar: 'IV', en: 'IV' }, bit: offIv * 8, bits: ivLen * 8, meaning: { ar: ivLen + ' بايت — ' + (st.cipher === 'cbc' ? 'AES-CBC محتاج IV عشوائي لكل حزمة.' : 'AES-GCM بيستخدم IV ٨ بايت + الملح من الـ SA.'), en: ivLen + ' bytes — ' + (st.cipher === 'cbc' ? 'AES-CBC needs a random IV per packet.' : 'AES-GCM uses an 8-byte IV plus the salt from the SA.') }, rfc: 'RFC 3602' },
        { key: 'ct', name: { ar: 'الحمولة المشفّرة', en: 'Encrypted payload' }, bit: offCt * 8, bits: encLen * 8, meaning: { ar: (st.tunnel ? 'الحزمة الداخلية كاملة (IP + TCP + بيانات) + الـ trailer.' : 'TCP + بيانات + الـ trailer — والهيدر الأصلي ظاهر.'), en: (st.tunnel ? 'The whole inner packet (IP + TCP + data) plus the trailer.' : 'TCP + data + the trailer — the original header stays visible.') }, rfc: 'RFC 4303 §3.1.2' },
        { key: 'icv', name: { ar: 'ICV', en: 'ICV' }, bit: offIcv * 8, bits: icvLen * 8, meaning: { ar: icvLen + ' بايت مصادقة على ESP كله — أي تعديل بيترفض قبل الفك.', en: icvLen + ' bytes authenticating the whole ESP — any edit is rejected before decryption.' }, rfc: 'RFC 4303 §3.1.2' }
      ]);
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: 'ESP ' + (st.tunnel ? 'tunnel' : 'transport') + ' — ' + bytes.length + ' بايت', en: 'ESP ' + (st.tunnel ? 'tunnel' : 'transport') + ' — ' + bytes.length + ' bytes' } });

      tbl.set([
        { cells: [api.t('العناوين الظاهرة', 'Visible addresses'), api.t('الأصلية', 'the real ones'), api.t('البوابتين', 'the two gateways')], on: true },
        { cells: [api.t('البورت الظاهر', 'Visible port'), '443', api.t('مخفي', 'hidden')] },
        { cells: [api.t('Next Header', 'Next header'), api.t('في الـ trailer', 'in the trailer'), api.t('في الـ trailer', 'in the trailer')] },
        { cells: [api.t('الزيادة', 'Overhead'), api.t('~٣٧ بايت', '~37 bytes'), api.t('~٥٧ بايت', '~57 bytes')] }
      ]);
      mSize.set(String(bytes.length));
      mOver.set(String(st.tunnel ? 57 : 37));
      mSpi.set('0x0a1b2c3d');
      mIc.set(String(icvLen));
      log.clear();
      log.add(api.t('ESP ' + (st.tunnel ? 'tunnel' : 'transport') + ' · SPI 0x0a1b2c3d · seq 42 · ' + bytes.length + ' بايت', 'ESP ' + (st.tunnel ? 'tunnel' : 'transport') + ' · SPI 0x0a1b2c3d · seq 42 · ' + bytes.length + ' bytes'), 'send');
      if (st.tunnel) log.add(api.t('في النفق: المراقب شايف البوابتين بس — البورت والعنوان الداخلي مخفيين.', 'In a tunnel the observer sees only the two gateways — the port and inner address are hidden.'), 'ok');
      else log.add(api.t('في Transport: العناوين ظاهرة والبورت ظاهر — التشفير للحمولة بس.', 'In transport mode the addresses and port stay visible — only the payload is encrypted.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ESP بيشفّر وبيصادق في نفس الوقت: SPI بيقول أنهي اتفاقية، والتسلسل بيمنع التكرار، والـ ICV بيمنع التعديل. والفرق بين الوضعين مش شكلي: في النفق البورت والعنوان الداخلي بيختفوا — وده اللي بيخلي الـ VPN تخفي الترافيك فعلًا.',
      '<b>Takeaway:</b> ESP encrypts and authenticates at once: the SPI names the association, the sequence blocks replay, and the ICV blocks tampering. The difference between the modes is not cosmetic: in a tunnel the inner port and address vanish — which is what makes a VPN actually hide traffic.'));
  }
});
