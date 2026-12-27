// ==========================================================================
// المحطة ٢٧ — DHCP: أربع رسائل قبل ما يبقى للجهاز عنوان (RFC 2131 §4.3)
// DISCOVER بالبثّ، OFFER، REQUEST، ACK. الجهاز بيبدأ بـ 0.0.0.0 ومابيعرفش
// حتى عنوان السيرفر — عشان كده كل حاجة بتبدأ ببثّ.
// ==========================================================================
LAB.define({
  num: 27, id: 'dhcp-dora', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="7" width="18" height="10" rx="2"/><path d="M7 12h4M15 12h2"/></svg>',
  title: { ar: 'DHCP: اكتشاف وعرض وطلب وإقرار', en: 'DHCP: discover, offer, request, acknowledge' },
  subtitle: { ar: 'DHCP · الحصول على عنوان', en: 'DHCP · getting an address' },
  card: {
    ar: 'أربع رسائل: بحث بالبثّ، عرض، طلب، إقرار. كلها على UDP — منفذ ٦٧ للسيرفر و٦٨ للعميل.',
    en: 'Four messages: a broadcast search, an offer, a request, an acknowledgment. All over UDP — port 67 for the server, 68 for the client.'
  },
  fact: {
    ar: 'تسلسل DORA (RFC 2131 §4.3): العميل بيبعت DHCPDISCOVER من 0.0.0.0:68 إلى 255.255.255.255:67 (لأنه لسه ماعندوش عنوان ولا يعرف السيرفر)، والسيرفر بيرد DHCPOFFER فيه عنوان مقترح، والعميل بيبعت DHCPREQUEST (بثّ كذلك، عشان كل السيرفرات التانية تعرف إنها مش مختارة)، والسيرفر بيأكد بـ DHCPACK. رسالة DHCP هي رسالة BOOTP: op (١ = طلب، ٢ = رد)، htype (١ = إيثرنت)، hlen (٦)، hops، xid (٤ بايت — معرّف المعاملة)، secs، flags (أعلى بتة = بثّ)، ciaddr، yiaddr (العنوان المعروض)، siaddr، giaddr (عنوان مُرحِّل)، chaddr (١٦ بايت عنوان العتاد)، sname (٦٤)، file (١٢٨)، ثم الكوكي السحري 99.130.83.99 وبعده الخيارات بترميز TLV. خيارات أساسية: ٥٣ نوع الرسالة، ١ قناع الشبكة، ٣ البوابة، ٦ سيرفرات DNS، ٥١ مدة الإيجار، ٥٤ معرّف السيرفر.',
    en: 'The DORA sequence (RFC 2131 §4.3): the client sends DHCPDISCOVER from 0.0.0.0:68 to 255.255.255.255:67, since it has no address and does not know the server; the server answers DHCPOFFER with a proposed address; the client sends DHCPREQUEST, also broadcast, so every other server learns it was not chosen; the server confirms with DHCPACK. A DHCP message is a BOOTP message: op (1 request, 2 reply), htype (1 for Ethernet), hlen (6), hops, xid (4 bytes, the transaction ID), secs, flags (top bit means broadcast), ciaddr, yiaddr (the offered address), siaddr, giaddr (relay address), chaddr (16 bytes of hardware address), sname (64), file (128), then the magic cookie 99.130.83.99 followed by TLV-encoded options. Core options: 53 message type, 1 subnet mask, 3 router, 6 DNS servers, 51 lease time, 54 server identifier.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> امشي على الأربع خطوات بالترتيب وبص على yiaddr في كل رسالة: قبل OFFER هو 0.0.0.0، وبعد ACK بقى عنوانك. وبص على xid: نفس الرقم في الأربع رسائل — هو اللي بيربطهم ببعض.',
    en: '<b>Try this:</b> walk the four steps in order and watch yiaddr in each message: 0.0.0.0 before the offer, your address after the ACK. And watch xid: the same number in all four, which is what ties them together.'
  },
  rfcLabel: 'RFC 2131 §4.3',
  sourceLabel: 'RFC 2131 §4.1 (message format), §4.3 (DORA), §9.6 (options)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3',

  init: function (api) {
    var phase = 0;
    var XID = [0x39, 0x03, 0xf3, 0x26];
    var MAC = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
    var OFFER = [192, 168, 1, 100];

    var body = api.card('wire', { ar: 'رسالة DHCP على السلك', en: 'The DHCP message on the wire' }, 'RFC 2131 §4.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'الأربع رسائل', en: 'The four messages' }, 'RFC 2131 §4.3');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل 0.0.0.0:68', en: 'client 0.0.0.0:68' } }, { id: 's', label: { ar: 'السيرفر 192.168.1.1:67', en: 'server 192.168.1.1:67' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'نوع الرسالة', en: 'Message type' } });
    var mYi = api.metric({ label: { ar: 'العنوان المعروض', en: 'Offered address' } });
    var mXid = api.metric({ label: { ar: 'xid', en: 'xid' } });
    var mLease = api.metric({ label: { ar: 'مدة الإيجار', en: 'Lease' }, unit: 's' });

    var b1 = api.ui.button(api.panel, { label: { ar: '١. DISCOVER (بثّ)', en: '1. DISCOVER (broadcast)' }, onclick: function () { discover(); } });
    var b2 = api.ui.button(api.panel, { label: { ar: '٢. OFFER', en: '2. OFFER' }, kind: 'alt', onclick: function () { offer(); } });
    var b3 = api.ui.button(api.panel, { label: { ar: '٣. REQUEST (بثّ)', en: '3. REQUEST (broadcast)' }, onclick: function () { request(); } });
    var b4 = api.ui.button(api.panel, { label: { ar: '٤. ACK', en: '4. ACK' }, kind: 'alt', onclick: function () { ack(); } });
    var bR = api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { reset(); } });

    // رسالة DHCP: هيدر BOOTP ٢٣٦ بايت + كوكي + خيارات.
    function message(op, yiaddr, msgType, extraOpts) {
      var b = [op, 0x01, 0x06, 0x00].concat(XID, [0x00, 0x00, 0x80, 0x00]);
      b = b.concat([0, 0, 0, 0]);            // ciaddr
      b = b.concat(yiaddr);                  // yiaddr
      b = b.concat([0, 0, 0, 0]);            // siaddr
      b = b.concat([0, 0, 0, 0]);            // giaddr
      b = b.concat(MAC);
      for (var i = 0; i < 10; i++) b.push(0);   // باقي chaddr (١٦ بايت)
      for (var j = 0; j < 64; j++) b.push(0);   // sname
      for (var k = 0; k < 128; k++) b.push(0);  // file
      b = b.concat([99, 130, 83, 99]);          // الكوكي السحري
      b = b.concat([53, 1, msgType]);           // خيار ٥٣: نوع الرسالة
      b = b.concat([54, 4, 192, 168, 1, 1]);    // خيار ٥٤: معرّف السيرفر
      if (extraOpts) b = b.concat(extraOpts);
      b.push(255);                               // نهاية الخيارات
      return b;
    }

    function show(bytes, title, typeName) {
      var fields = [
        { key: 'op', name: { ar: 'op', en: 'op' }, bit: 0, bits: 8, meaning: { ar: '١ = طلب من العميل، ٢ = رد من السيرفر.', en: '1 = client request, 2 = server reply.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'htype', name: { ar: 'htype + hlen + hops', en: 'htype + hlen + hops' }, bit: 8, bits: 24, meaning: { ar: 'نوع العتاد (١ = إيثرنت)، طول العنوان (٦)، عدد المُرحِّلات.', en: 'Hardware type (1 = Ethernet), address length (6), relay hops.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'xid', name: { ar: 'xid', en: 'xid' }, bit: 32, bits: 32, meaning: { ar: 'معرّف المعاملة — نفس الرقم في الأربع رسائل.', en: 'Transaction ID — the same in all four messages.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'flags', name: { ar: 'secs + flags', en: 'secs + flags' }, bit: 64, bits: 32, meaning: { ar: 'أعلى بتة في flags = ١ معناها «ابعت الرد بثّ».', en: 'The top bit of flags set means “send the reply as broadcast”.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'addr', name: { ar: 'ciaddr + yiaddr + siaddr + giaddr', en: 'ciaddr + yiaddr + siaddr + giaddr' }, bit: 96, bits: 128, meaning: { ar: 'yiaddr = العنوان المعروض لك. giaddr = عنوان المُرحِّل لو الرسالة عدّت عليه.', en: 'yiaddr is the address offered to you; giaddr is the relay address if the message crossed one.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'chaddr', name: { ar: 'chaddr', en: 'chaddr' }, bit: 224, bits: 128, meaning: { ar: 'عنوان العتاد (MAC) — السيرفر بيعرف العميل بيه.', en: 'The hardware address; the server identifies the client by it.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'cookie', name: { ar: 'الكوكي + الخيارات', en: 'Cookie + options' }, bit: 224 + 128 + 64 * 8 + 128 * 8, bits: (bytes.length - 236) * 8,
          meaning: { ar: '99.130.83.99 ثم خيارات TLV: ٥٣ النوع، ٥٤ معرّف السيرفر، وبعدها حسب النوع.', en: '99.130.83.99 then TLV options: 53 type, 54 server identifier, and more per message type.' }, rfc: 'RFC 2131 §4.4, §9.6' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 4, title: title });
      mType.set(typeName);
      mYi.set(yiaddrText(bytes));
    }
    function yiaddrText(b) { return b.slice(16, 20).join('.'); }

    function discover() {
      if (phase !== 0) return;
      var b = message(1, [0, 0, 0, 0], 1);
      show(b, { ar: 'DHCPDISCOVER — بثّ للكل', en: 'DHCPDISCOVER — broadcast to everyone' }, 'DISCOVER (1)');
      seq.add({ from: 'c', to: 's', label: 'DISCOVER 0.0.0.0 → 255.255.255.255', note: { ar: 'مش عارف عنوان السيرفر', en: 'does not know the server address' } });
      log.add('→ DISCOVER xid=0x3903f326 from ' + MAC.map(function (x) { return LAB.hx(x); }).join(':'), 'send');
      phase = 1; paint();
    }
    function offer() {
      if (phase !== 1) return;
      var b = message(2, OFFER, 2, [51, 4, 0, 0, 0x0e, 0x10, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 6, 8, 192, 168, 1, 1, 8, 8, 8, 8]);
      show(b, { ar: 'DHCPOFFER — عنوان مقترح', en: 'DHCPOFFER — a proposed address' }, 'OFFER (2)');
      seq.add({ from: 's', to: 'c', label: 'OFFER  yiaddr=' + OFFER.join('.'), note: { ar: 'قناع وبوابة وDNS وإيجار ٣٦٠٠ ثانية', en: 'mask, router, DNS, lease 3600 s' } });
      log.add('← OFFER yiaddr=' + OFFER.join('.') + ' lease=3600s options: mask 255.255.255.0, router 192.168.1.1, dns 192.168.1.1, 8.8.8.8', 'recv');
      phase = 2; paint();
    }
    function request() {
      if (phase !== 2) return;
      var b = message(1, [0, 0, 0, 0], 3, [50, 4].concat(OFFER, [1, 4, 255, 255, 255, 0]));
      show(b, { ar: 'DHCPREQUEST — طلب رسمي (بثّ)', en: 'DHCPREQUEST — the formal request (broadcast)' }, 'REQUEST (3)');
      seq.add({ from: 'c', to: 's', label: 'REQUEST  option 50 = ' + OFFER.join('.'), note: { ar: 'بثّ عشان السيرفرات التانية تسحب عرضها', en: 'broadcast so other servers withdraw their offers' } });
      log.add('→ REQUEST option 50 (requested IP) = ' + OFFER.join('.') + ', broadcast', 'send');
      phase = 3; paint();
    }
    function ack() {
      if (phase !== 3) return;
      var b = message(2, OFFER, 5, [51, 4, 0, 0, 0x0e, 0x10, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 6, 8, 192, 168, 1, 1, 8, 8, 8, 8]);
      show(b, { ar: 'DHCPACK — الإيجار بدأ', en: 'DHCPACK — the lease begins' }, 'ACK (5)');
      seq.add({ from: 's', to: 'c', label: 'ACK  yiaddr=' + OFFER.join('.'), note: { ar: 'العنوان بقى لك', en: 'the address is yours' } });
      log.add('← ACK: address ' + OFFER.join('.') + ' bound for 3600 s (T1=1800, T2=3150)', 'recv');
      log.add('client can now use ' + OFFER.join('.') + ' and talk to the network', 'state');
      phase = 4; paint();
    }
    function reset() { phase = 0; seq.clear(); log.clear(); wire.set({ bytes: [], fields: [], bitWords: 4, title: { ar: 'ابدأ بـ DISCOVER', en: 'Start with DISCOVER' } }); paint(); }

    function paint() {
      b1.disable(phase !== 0); b2.disable(phase !== 1); b3.disable(phase !== 2); b4.disable(phase !== 3);
      mXid.set('0x3903f326');
      mLease.set(phase >= 4 ? '3600' : '—');
    }
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> DHCP مصمم لجهاز ماعندوش أي معلومة: مفيش عنوان، مفيش سيرفر، فكله بثّ. الأربع رسائل بتحل مشكلتين مع بعض: إعطاء العنوان، والتأكد إن مفيش سيرفرين ادّوك عناوين متضاربة — وده اللي بيعمله REQUEST بالبثّ.',
      '<b>Takeaway:</b> DHCP is designed for a machine that knows nothing: no address, no server, so everything is broadcast. The four messages solve two problems at once — handing out an address, and making sure two servers did not give you conflicting ones, which is what the broadcast REQUEST is for.'));
  }
});
