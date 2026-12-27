// ==========================================================================
// المحطة ١٠٠ — الرحلة الكاملة: طلب HTTP من التطبيق للسلك
// خمس طبقات بتتغلّف واحدة جوه التانية: HTTP → TLS → TCP → IPv4 → Ethernet.
// كل طبقة بتزوّد رأسها، والمجموع هو اللي بيطلع على الكابل فعليًا.
// ==========================================================================
LAB.define({
  num: 100, id: 'fullstack', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="3" width="18" height="4" rx="1"/><rect x="5" y="9" width="14" height="4" rx="1"/><rect x="7" y="15" width="10" height="4" rx="1"/></svg>',
  title: { ar: 'الرحلة الكاملة: من الطلب للسلك', en: 'The whole journey: request to wire' },
  subtitle: { ar: 'التغليف · خمس طبقات', en: 'Encapsulation · five layers' },
  card: {
    ar: 'طلب HTTP واحد بيتغلّف أربع مرات: TLS ثم TCP ثم IPv4 ثم Ethernet — ٦٣ بايت رؤوس فوق كل طلب، قبل أي حاجة تتشفّر.',
    en: 'One HTTP request is wrapped four times: TLS, then TCP, then IPv4, then Ethernet — 63 bytes of headers on every request, before anything is encrypted.'
  },
  fact: {
    ar: 'ده ملخّص المختبر كله في محطة واحدة: طلب HTTP واحد وهو بينزل من التطبيق للسلك. الترتيب من فوق لتحت: (١) HTTP: الطلب نصّي — GET / HTTP/1.1 مع الترويسات. (٢) TLS: الرأس ٥ بايت (النوع، النسخة، الطول) والحمولة بتتشفّر وتتأكد بـ AEAD (AES-GCM أو ChaCha20-Poly1305)، وبيتزوّد ١٦ بايت tag. (٣) TCP: ٢٠ بايت رأس (بورتات، أرقام تسلسل، flags، نافذة، checksum) — ولو في خيارات (timestamps) بيزيد لـ ٣٢. (٤) IPv4: ٢٠ بايت (نسخة، طول، TTL، بروتوكول، عنوانان، checksum). (٥) Ethernet: ١٤ بايت (عنوانان + EtherType) + ٤ بايت FCS = ١٨. المجموع ٥٨ بايت رؤوس على السلك + ٥ بايت رأس TLS = ٦٣ بايت فوق الطلب نفسه، وده غير الـ ١٦ بايت tag بتاع التشفير. النتيجة العملية: طلب GET صغير ٧٠ بايت بيطلع على الكابل ١٤٩ بايت — أكتر من نصه رؤوس. عشان كده HTTP/2 وHTTP/3 ضغطوا الترويسات (HPACK وQPACK): في الطلبات المتكررة الترويسات بتتحوّل لأرقام صغيرة. ولاحظ إن كل طبقة ليها مسؤولية واحدة: TLS بيحمي، TCP بيرتّب ويعيد الإرسال، IPv4 بيوصّل بين الشبكات، Ethernet بيوصّل جوه الشبكة المحلية. ولو أي طبقة فشلت، اللي فوقها بتحس بالأثر من غير ما تعرف السبب — وده اللي بيخلي تشخيص الشبكات محتاج تشوف كل طبقة لوحدها.',
    en: 'This is the whole lab in one station: a single HTTP request on its way down from the application to the wire. From the top: (1) HTTP: a text request — GET / HTTP/1.1 with its headers. (2) TLS: a 5-byte record header (type, version, length) and the payload encrypted and authenticated with AEAD (AES-GCM or ChaCha20-Poly1305), adding a 16-byte tag. (3) TCP: a 20-byte header (ports, sequence numbers, flags, window, checksum), or 32 with options such as timestamps. (4) IPv4: 20 bytes (version, length, TTL, protocol, two addresses, checksum). (5) Ethernet: 14 bytes (two addresses plus EtherType) and a 4-byte FCS = 18. The total is 58 bytes of headers on the wire plus the 5-byte TLS header = 63 bytes above the request itself, not counting the 16-byte encryption tag. The practical result: a small 70-byte GET goes out as 149 bytes on the wire — more than half of it headers. That is why HTTP/2 and HTTP/3 compress headers (HPACK and QPACK): repeated headers collapse into small numbers. And notice each layer owns one job: TLS protects, TCP orders and retransmits, IPv4 carries between networks, Ethernet carries inside the local one. When a layer fails the one above feels it without knowing why — which is why diagnosing a network means looking at each layer on its own.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> صغّر الطلب لـ ٧٠ بايت وشوف نسبة الرؤوس بتطلع فوق ٤٠٪. بعد كده فعّل «HTTP/2 بضغط الترويسات» وشوف الرقم بينزل — ده سبب وجود HPACK.',
    en: '<b>Try this:</b> shrink the request to 70 bytes and watch headers climb past 40 percent of the frame. Then turn on HTTP/2 header compression and see it drop — that is why HPACK exists.'
  },
  rfcLabel: 'RFC 9112 §3',
  sourceLabel: 'RFC 9112 §3 (HTTP/1.1 message), RFC 8446 §5.1 (TLS record), RFC 9293 §3.1 (TCP header), RFC 791 §3.1 (IPv4), RFC 894 §3 (Ethernet), RFC 9113 §4.3 (HPACK)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9112.html#section-3',

  init: function (api) {
    var st = { size: 70, h2: false, tls: true };

    var wireBody = api.card('wire', { ar: 'الإطار على الكابل', en: 'The frame on the wire' }, 'RFC 894 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'حساب الرؤوس', en: 'The header budget' }, 'RFC 791 §3.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الطبقة', en: 'Layer' }, { ar: 'رأس', en: 'Header' }, { ar: 'زيادة', en: 'Added' }, { ar: 'وظيفتها', en: 'Its job' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mTotal = api.metric({ label: { ar: 'على الكابل', en: 'On the wire' }, unit: 'B' });
    var mHead = api.metric({ label: { ar: 'رؤوس', en: 'Headers' }, unit: 'B' });
    var mPct = api.metric({ label: { ar: 'نسبة الرؤوس', en: 'Header share' }, unit: '%' });
    var mEff = api.metric({ label: { ar: 'كفاءة', en: 'Efficiency' }, unit: '%' });

    api.ui.slider(api.panel, {
      label: { ar: 'حجم طلب HTTP', en: 'HTTP request size' }, min: 70, max: 1200, step: 10, value: 70,
      format: function (v) { return v + ' B'; },
      oninput: function (v) { st.size = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'HTTP/2 + HPACK', en: 'HTTP/2 + HPACK' }, value: false,
      onLabel: { ar: 'مضغوط', en: 'compressed' }, offLabel: { ar: 'HTTP/1.1', en: 'HTTP/1.1' },
      onchange: function (v) { st.h2 = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'TLS', en: 'TLS' }, value: true,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { st.tls = v; build(); }
    });

    function mac(s) { return s.split(':').map(function (x) { return parseInt(x, 16); }); }

    function build() {
      // حمولة HTTP: في HTTP/1.1 الرؤوس نص، وفي HTTP/2 الترويسات بقت رقم صغير (HPACK).
      var http = st.h2 ? Math.max(10, Math.round(st.size * 0.25)) : st.size;
      var tlsHead = st.tls ? 5 : 0;
      var tlsTag = st.tls ? 16 : 0;
      var tcp = 20;
      var ip = 20;
      var eth = 14;
      var fcs = 4;
      var payload = http;
      var total = eth + ip + tcp + tlsHead + payload + tlsTag + fcs;
      var headers = eth + ip + tcp + tlsHead + tlsTag + fcs;

      var rows = [
        { cells: ['HTTP', st.h2 ? 'HPACK' : 'نص', String(http) + ' B', st.h2 ? 'ترويسات مضغوطة لأرقام' : 'الطلب والترويسات كنص'] },
        { cells: ['TLS', String(tlsHead + tlsTag) + ' B', st.tls ? '+16 tag' : '—', st.tls ? 'تشفير وتأكيد (AEAD)' : 'مقفول'] },
        { cells: ['TCP', '20 B', '—', 'ترتيب وإعادة إرسال'], on: true },
        { cells: ['IPv4', '20 B', '—', 'توصيل بين الشبكات'] },
        { cells: ['Ethernet', '14 + 4 B', '—', 'توصيل جوه الشبكة'] }
      ];
      tbl.set(rows);

      var ethHdr = mac('02:42:0a:00:00:09').concat(mac('02:42:0a:00:00:05')).concat([0x08, 0x00]);
      var ipHdr = [0x45, 0x00, ((ip + tcp + tlsHead + payload + tlsTag) >> 8) & 255, (ip + tcp + tlsHead + payload + tlsTag) & 255,
        0x1C, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 0, 0, 5, 93, 184, 216, 34];
      var sum = 0;
      for (var i = 0; i < ipHdr.length; i += 2) {
        sum += (ipHdr[i] << 8) | ipHdr[i + 1];
        if (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >>> 16);
      }
      var c = (~sum) & 0xFFFF;
      ipHdr[10] = (c >> 8) & 255; ipHdr[11] = c & 255;
      var tcpHdr = [0xD4, 0x31, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00];
      var tlsHdr = st.tls ? [0x17, 0x03, 0x03, ((payload + tlsTag) >> 8) & 255, (payload + tlsTag) & 255] : [];
      var body = [];
      var TEXT = 'GET / HTTP/1.1\r\nhost: example.com\r\naccept: */*\r\n\r\n';
      for (var k = 0; k < payload; k++) body.push(st.h2 ? (0x0A + (k % 16)) : (TEXT.charCodeAt(k % TEXT.length) & 127));
      var tag = [];
      for (var t = 0; t < tlsTag; t++) tag.push(0x5A ^ t);
      var frame = ethHdr.concat(ipHdr).concat(tcpHdr).concat(tlsHdr).concat(body).concat(tag);
      // FCS حقيقي: CRC-32 زي 802.3 (بتبدأ 0xFFFFFFFF والنتيجة بتتعكس وتتعمله NOT)
      var crc = 0xFFFFFFFF;
      for (var q = 0; q < frame.length; q++) {
        crc ^= frame[q];
        for (var b = 0; b < 8; b++) crc = (crc & 1) ? ((crc >>> 1) ^ 0xEDB88320) : (crc >>> 1);
      }
      crc = (crc ^ 0xFFFFFFFF) >>> 0;
      var crcBytes = frame.concat([(crc >>> 24) & 255, (crc >>> 16) & 255, (crc >>> 8) & 255, crc & 255]);

      var fields = [
        { key: 'eth', name: { ar: 'رأس Ethernet', en: 'Ethernet header' }, bit: 0, bits: 112, meaning: { ar: '١٤ بايت: عنوانان + EtherType 0x0800 — التغليف الأول.', en: '14 bytes: two addresses plus EtherType 0x0800 — the first wrapper.' }, rfc: 'RFC 894 §3' },
        { key: 'ip', name: { ar: 'رأس IPv4', en: 'IPv4 header' }, bit: 112, bits: 160, meaning: { ar: '٢٠ بايت: TTL ٦٤، بروتوكول ٦ (TCP)، والـ checksum محسوب فعليًا — التغليف التاني.', en: '20 bytes: TTL 64, protocol 6 (TCP), and the checksum computed for real — the second wrapper.' }, rfc: 'RFC 791 §3.1' },
        { key: 'tcp', name: { ar: 'رأس TCP', en: 'TCP header' }, bit: 272, bits: 160, meaning: { ar: '٢٠ بايت: من 54321 لـ 443، PSH+ACK، نافذة ٢٩٢٠٠ — التغليف التالت.', en: '20 bytes: 54321 to 443, PSH+ACK, window 29200 — the third wrapper.' }, rfc: 'RFC 9293 §3.1' }
      ];
      if (st.tls) fields.push({ key: 'tls', name: { ar: 'رأس TLS', en: 'TLS record header' }, bit: 432, bits: 40, meaning: { ar: '٥ بايت: 0x17 = application data، والنسخة 0x0303، وطول الحمولة المشفّرة.', en: '5 bytes: 0x17 = application data, version 0x0303, and the encrypted payload length.' }, rfc: 'RFC 8446 §5.1' });
      fields.push({ key: 'http', name: { ar: 'الحمولة (HTTP)', en: 'The HTTP payload' }, bit: 432 + (st.tls ? 40 : 0), bits: payload * 8, meaning: { ar: payload + ' بايت ' + (st.h2 ? 'HPACK مضغوط' : 'نص HTTP/1.1') + ' — ده اللي التطبيق كتبه، وهو الحاجة الوحيدة اللي المستخدم بيهتم بيها.', en: payload + ' bytes of ' + (st.h2 ? 'compressed HPACK' : 'HTTP/1.1 text') + ' — what the application wrote, and the only part the user cares about.' }, rfc: st.h2 ? 'RFC 9113 §4.3' : 'RFC 9112 §3' });
      if (st.tls) fields.push({ key: 'tag', name: { ar: 'AEAD tag', en: 'AEAD tag' }, bit: (432 + 40 + payload * 8), bits: tlsTag * 8, meaning: { ar: '١٦ بايت: تأكيد سلامة وأصالة — أي تغيير في البايتات دي بيفشل الفك.', en: '16 bytes: integrity and authenticity — any change here makes decryption fail.' }, rfc: 'RFC 8446 §5.2' });
      fields.push({ key: 'fcs', name: { ar: 'FCS', en: 'FCS' }, bit: (frame.length) * 8, bits: 32, value: '0x' + ('00000000' + crc.toString(16).toUpperCase()).slice(-8), showDec: false, meaning: { ar: '٤ بايت CRC-32 — الغلاف الأخير اللي بيتشال أول ما الإطار يوصل.', en: '4 bytes of CRC-32 — the last wrapper, stripped the moment the frame arrives.' }, rfc: 'IEEE 802.3 §3.2.9' });

      wire.set({ bytes: crcBytes, fields: fields, bitWords: 4,
        title: { ar: 'طلب HTTP على الكابل — ' + (frame.length + 4) + ' بايت', en: 'An HTTP request on the wire — ' + (frame.length + 4) + ' bytes' } });

      mTotal.set(String(total));
      mHead.set(String(headers));
      mPct.set(String(Math.round(headers / total * 100)));
      mEff.set(String(Math.round(payload / total * 100)));

      log.clear();
      log.add(api.t('HTTP ' + payload + ' بايت → TLS ' + (tlsHead + tlsTag) + ' → TCP ٢٠ → IPv4 ٢٠ → Ethernet ١٨ = ' + total + ' بايت على الكابل.', 'HTTP ' + payload + ' bytes → TLS ' + (tlsHead + tlsTag) + ' → TCP 20 → IPv4 20 → Ethernet 18 = ' + total + ' bytes on the wire.'), 'send');
      log.add(api.t('الرؤوس ' + headers + ' بايت = ' + Math.round(headers / total * 100) + '٪ من الإطار، والحمولة المفيدة ' + Math.round(payload / total * 100) + '٪ بس.', 'Headers are ' + headers + ' bytes = ' + Math.round(headers / total * 100) + ' percent of the frame, and the useful payload only ' + Math.round(payload / total * 100) + ' percent.'), headers / total > 0.4 ? 'warn' : 'ok');
      if (st.h2) log.add(api.t('HTTP/2 بـ HPACK: الترويسات المتكررة بقت أرقام في جدول مشترك، فالحمولة نزلت لـ ' + payload + ' بايت.', 'HTTP/2 with HPACK: repeated headers became numbers in a shared table, so the payload fell to ' + payload + ' bytes.'), 'ok');
      log.add(api.t('كل طبقة بتشيل رأسها وبتحط رأسها — وده اللي بيخلي الطلب يوصل من تطبيق في جهازك لسيرفر في قارة تانية من غير ما أي طبقة تعرف تفاصيل اللي فوقها.', 'Each layer strips its own header and adds its own — which is how a request travels from an app on your machine to a server on another continent with no layer knowing the details above it.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> خمس طبقات، كل واحدة رأسها وشغلها: Ethernet بيوصّل جوه الشبكة، IPv4 بين الشبكات، TCP بيرتّب ويعيد، TLS بيحمي، وHTTP بيقول المطلوب. الرؤوس بتاكل من ٢٠ لـ ٤٠٪ من الترافيك — وعشان كده الضغط في HTTP/2 و3 مش رفاهية.',
      '<b>Takeaway:</b> Five layers, each with its header and its job: Ethernet carries inside the LAN, IPv4 between networks, TCP orders and retransmits, TLS protects, and HTTP states the request. Headers eat 20 to 40 percent of traffic — which is why compression in HTTP/2 and 3 is not a luxury.'));
  }
});
