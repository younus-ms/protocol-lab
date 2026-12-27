// ==========================================================================
// المحطة ٩١ — إطار Ethernet II (RFC 894 §3، IEEE 802.3)
// كل حاجة على السلك بتبدأ من هنا: مقدمة للمزامنة، عنوانان، نوع، حمولة، وFCS.
// الـ FCS هو CRC-32 محسوب فعليًا على الإطار — غيّر بايت وشوفه بيتغيّر.
// ==========================================================================
LAB.define({
  num: 91, id: 'ethernet', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="2" y="8" width="20" height="8" rx="2"/><path d="M6 8v8M10 8v8M14 8v8M18 8v8"/></svg>',
  title: { ar: 'إطار Ethernet II', en: 'The Ethernet II frame' },
  subtitle: { ar: 'الطبقة الثانية · الإطار', en: 'Layer 2 · the frame' },
  card: {
    ar: 'مقدمة ٧ بايت للمزامنة، عنوان الوجهة والمرسل، نوع الحمولة، ثم FCS — ولو بايت واحد اتغيّر، الـ CRC بيرفض الإطار كله.',
    en: 'Seven preamble bytes to sync, the destination and source addresses, the payload type, then the FCS — change one byte and the CRC rejects the whole frame.'
  },
  fact: {
    ar: 'إطار Ethernet II (RFC 894 §3) هو الغلاف اللي كل IPv4 بيسافر جواه على الشبكة المحلية. ترتيبه: (١) Preamble ٧ بايت كلها 0xAA — نمط بتات متبادلة بيخلي كارت الشبكة يزامن ساعة الاستقبال. (٢) SFD بايت واحد 0xAB — نهايته بتقول «الإطار بيبدأ هنا». (٣) عنوان الوجهة ٦ بايت، والعنوان اللي كل بتاته ١ (ff:ff:ff:ff:ff:ff) هو البثّ العام. (٤) عنوان المرسل ٦ بايت. (٥) EtherType بايتان: 0x0800 = IPv4، 0x0806 = ARP، 0x86DD = IPv6، 0x8100 = إطار موسوم بـ VLAN. أي قيمة أقل من 0x0600 معناها «طول» مش «نوع» — وده إطار 802.3 الأصلي، ومكانه LLC. (٦) الحمولة من ٤٦ لـ ١٥٠٠ بايت. (٧) FCS ٤ بايت: CRC-32 بمعامل 0x04C11DB7 على كل الإطار ما عدا المقدمة والـ SFD، وبيتحسب بالعكس (LSB first). الحجم الأدنى للإطار ٦٤ بايت من غير المقدمة (يعني الحمولة لازم تكمّل لـ ٤٦ بايت على الأقل)، والأقصى ١٥١٨ بايت (١٥٢٢ مع وسم VLAN) — وده الـ MTU ١٥٠٠ اللي بتشوفه في IP. بين كل إطار والتاني فجوة ١٢ بايت (٩٦ زمن بت).',
    en: 'An Ethernet II frame (RFC 894 §3) is the wrapper every IPv4 packet travels inside on a LAN. The order: (1) a 7-byte preamble of 0xAA — an alternating bit pattern that lets the receiver lock its clock. (2) A one-byte SFD of 0xAB whose end says the frame starts here. (3) The 6-byte destination address; all-ones (ff:ff:ff:ff:ff:ff) is broadcast. (4) The 6-byte source address. (5) A 2-byte EtherType: 0x0800 = IPv4, 0x0806 = ARP, 0x86DD = IPv6, 0x8100 = a VLAN-tagged frame. Any value below 0x0600 means length, not type — that is the original 802.3 frame, where LLC lives. (6) A payload of 46 to 1500 bytes. (7) A 4-byte FCS: CRC-32 with polynomial 0x04C11DB7 over the whole frame except the preamble and SFD, computed least-significant-bit first. The minimum frame is 64 bytes without the preamble (so the payload is padded to 46), the maximum 1518 (1522 with a VLAN tag) — the MTU of 1500 you see in IP. Frames are separated by a 12-byte gap (96 bit times).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين IPv4 وARP وIPv6 وشوف الـ EtherType. بعد كده اضغط «غيّر بايت في الحمولة» — الـ FCS المحسوب بيختلف، والكارت هيرمي الإطار ويطلب إعادة إرسال من TCP.',
    en: '<b>Try this:</b> switch between IPv4, ARP and IPv6 and watch the EtherType. Then press corrupt a payload byte — the computed FCS changes, and the card drops the frame and leaves the retransmission to TCP.'
  },
  rfcLabel: 'RFC 894 §3',
  sourceLabel: 'RFC 894 §3 (Ethernet encapsulation), IEEE 802.3-2018 §3.2.9 (FCS), §4.1.1 (addresses), RFC 7042 §2.1.1 (EtherTypes)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc894.html#section-3',

  init: function (api) {
    var st = { type: '0800', corrupt: false };

    var wireBody = api.card('wire', { ar: 'الإطار على السلك', en: 'The frame on the wire' }, 'RFC 894 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mType = api.metric({ label: { ar: 'EtherType', en: 'EtherType' } });
    var mPad = api.metric({ label: { ar: 'حشو', en: 'Padding' }, unit: 'B' });
    var mFcs = api.metric({ label: { ar: 'FCS', en: 'FCS' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الحمولة', en: 'Payload type' }, value: '0800',
      options: [{ value: '0800', label: { ar: 'IPv4 (0x0800)', en: 'IPv4 (0x0800)' } },
                { value: '0806', label: { ar: 'ARP (0x0806)', en: 'ARP (0x0806)' } },
                { value: '86dd', label: { ar: 'IPv6 (0x86DD)', en: 'IPv6 (0x86DD)' } }],
      onchange: function (v) { st.type = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'خرّب بايت', en: 'Corrupt a byte' }, value: false,
      onLabel: { ar: 'متخرّب', en: 'corrupted' }, offLabel: { ar: 'سليم', en: 'clean' },
      onchange: function (v) { st.corrupt = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'أعد الإرسال', en: 'Resend' }, kind: 'primary', wide: true,
      onclick: function () { log.add(api.t('إعادة إرسال الإطار — الـ MAC بيتعامل مع الفقد من غير ما IP يعرف.', 'The frame is sent again — the MAC layer handles loss without IP ever knowing.'), 'ok'); }
    });

    // CRC-32 زي ما هو في 802.3: بتبدأ بـ 0xFFFFFFFF، والبتات بتدخل بالعكس (LSB first)،
    // والناتج بيتعكس ويتعمله NOT في الآخر.
    var CRC_TABLE = (function () {
      var t = [], c, n, k;
      for (n = 0; n < 256; n++) {
        c = n;
        for (k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        t[n] = c >>> 0;
      }
      return t;
    })();
    function crc32(bytes) {
      var crc = 0xFFFFFFFF;
      for (var i = 0; i < bytes.length; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
      return (crc ^ 0xFFFFFFFF) >>> 0;
    }
    function mac(s) { return s.split(':').map(function (x) { return parseInt(x, 16); }); }
    function u16(v) { return [(v >> 8) & 255, v & 255]; }
    function u32b(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }

    // حمولات جاهزة: IPv4 + TCP SYN، ARP request، IPv6 + ICMPv6 echo.
    function payload() {
      if (st.type === '0806') {
        return [0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01]
          .concat(mac('02:42:0a:00:00:05')).concat([10, 0, 0, 5])
          .concat([0x00, 0, 0, 0, 0, 0]).concat([10, 0, 0, 1]);
      }
      if (st.type === '86dd') {
        return [0x60, 0x00, 0x00, 0x00, 0x00, 0x08, 0x3A, 0x40]
          .concat([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
          .concat([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
          .concat([0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]);
      }
      // IPv4 + TCP SYN (20 + 20)
      return [0x45, 0x00, 0x00, 0x3C, 0x1C, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 0, 0, 5, 93, 184, 216, 34]
        .concat([0xD4, 0x31, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00]);
    }

    function build() {
      var pl = payload();
      var minPayload = 46;
      var pad = pl.length < minPayload ? minPayload - pl.length : 0;
      for (var p = 0; p < pad; p++) pl.push(0);
      var body = mac('ff:ff:ff:ff:ff:ff').concat(mac('02:42:0a:00:00:05'))
        .concat(u16(parseInt(st.type, 16))).concat(pl);
      if (st.corrupt) body[20] = (body[20] ^ 0x01) & 255;
      var fcs = crc32(body);
      var frame = body.concat(u32b(fcs));
      var preamble = [];
      for (var i = 0; i < 7; i++) preamble.push(0xAA);
      var all = preamble.concat([0xAB]).concat(frame);

      wire.set({ bytes: all, bitWords: 4,
        title: { ar: 'Ethernet II — ' + frame.length + ' بايت (من غير المقدمة)', en: 'Ethernet II — ' + frame.length + ' bytes (without the preamble)' },
        fields: [
          { key: 'pre', name: { ar: 'Preamble + SFD', en: 'Preamble + SFD' }, bit: 0, bits: 64, meaning: { ar: '٧ بايت 0xAA للمزامنة + بايت 0xAB يقول «ابدأ». مش جزء من الإطار ومش داخل في الـ CRC.', en: 'Seven 0xAA bytes to sync plus one 0xAB that says start. Not part of the frame and not covered by the CRC.' }, rfc: 'IEEE 802.3 §3.2.2' },
          { key: 'dst', name: { ar: 'الوجهة', en: 'Destination' }, bit: 64, bits: 48, value: 'ff:ff:ff:ff:ff:ff', showDec: false, meaning: { ar: 'كل البتات ١ = بثّ عام — كل كارت في النطاق بيقرأه. عنوان unicast بيبدأ عادة بـ 02 أو 00.', en: 'All bits set = broadcast — every card in the segment reads it. A unicast address usually starts with 02 or 00.' }, rfc: 'IEEE 802.3 §4.1.1' },
          { key: 'src', name: { ar: 'المرسل', en: 'Source' }, bit: 112, bits: 48, value: '02:42:0a:00:00:05', showDec: false, meaning: { ar: 'عنوان الكارت اللي بعت. البت التاني من أول بايت = 1 معناها عنوان محلي مُدار (زي عناوين الحاويات).', en: 'The sending card. Bit 1 of the first byte = 1 marks a locally administered address (container addresses look like this).' }, rfc: 'IEEE 802.3 §4.1.1' },
          { key: 'type', name: { ar: 'EtherType', en: 'EtherType' }, bit: 160, bits: 16, value: '0x' + st.type.toUpperCase(), meaning: { ar: '0x0800 = IPv4، 0x0806 = ARP، 0x86DD = IPv6، 0x8100 = VLAN. أقل من 0x0600 = طول الحمولة مش نوعها.', en: '0x0800 = IPv4, 0x0806 = ARP, 0x86DD = IPv6, 0x8100 = VLAN. Below 0x0600 the field is the payload length, not a type.' }, rfc: 'RFC 894 §3' },
          { key: 'pl', name: { ar: 'الحمولة', en: 'Payload' }, bit: 176, bits: (pl.length) * 8, meaning: { ar: pl.length + ' بايت (' + (pad ? 'فيها ' + pad + ' بايت حشو عشان الحمولة تكمّل ٤٦' : 'من غير حشو') + ') — الإطار كله لازم يبقى ٦٤ بايت على الأقل عشان تصادم الإطارات القصيرة يتشاف.', en: pl.length + ' bytes (' + (pad ? pad + ' of padding so the payload reaches 46' : 'no padding needed') + ') — the whole frame must be at least 64 bytes so collisions with short frames are detected.' }, rfc: 'IEEE 802.3 §3.2.7' },
          { key: 'fcs', name: { ar: 'FCS (CRC-32)', en: 'FCS (CRC-32)' }, bit: (176 + pl.length * 8), bits: 32, value: '0x' + ('00000000' + fcs.toString(16).toUpperCase()).slice(-8), showDec: false, meaning: { ar: 'CRC-32 على كل الإطار ما عدا المقدمة — الكارت بيعيد حسابه ويرمي الإطار لو اختلف.', en: 'CRC-32 over the whole frame minus the preamble — the card recomputes it and drops the frame if it differs.' }, rfc: 'IEEE 802.3 §3.2.9' }
        ] });

      mSize.set(String(frame.length));
      mType.set('0x' + st.type.toUpperCase());
      mPad.set(String(pad));
      mFcs.set('0x' + ('00000000' + fcs.toString(16).toUpperCase()).slice(-8));

      log.clear();
      log.add(api.t('إطار ' + frame.length + ' بايت · EtherType 0x' + st.type.toUpperCase() + ' · FCS 0x' + ('00000000' + fcs.toString(16).toUpperCase()).slice(-8), frame.length + '-byte frame · EtherType 0x' + st.type.toUpperCase() + ' · FCS 0x' + ('00000000' + fcs.toString(16).toUpperCase()).slice(-8)), 'send');
      if (st.corrupt) {
        log.add(api.t('بايت واحد في الحمولة اتغيّر — الـ FCS بقى مختلف، فالكارت بيرمي الإطار. TCP هو اللي هيعيد الإرسال بعد الـ RTO.', 'One payload byte flipped, so the FCS no longer matches and the card drops the frame. TCP is what retransmits, after its RTO.'), 'err');
      } else {
        log.add(api.t('الـ FCS مطابق: ' + frame.length + ' بايت على السلك، والحد الأدنى ٦٤ بايت متحقق.', 'The FCS matches: ' + frame.length + ' bytes on the wire, and the 64-byte minimum is met.'), 'ok');
      }
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> إطار Ethernet عقد بسيط: مقدمة للمزامنة، عنوانان، نوع، حمولة، وCRC. الـ MTU ١٥٠٠ اللي بتشوفه في IP جاي من حد الحمولة هنا، والـ ٦٤ بايت الأدنى هو اللي بيمنع الإطارات القصيرة من إنها تتلخبط مع أثر التصادم.',
      '<b>Takeaway:</b> An Ethernet frame is a simple contract: a preamble to sync, two addresses, a type, a payload, and a CRC. The 1500 MTU you see in IP comes from the payload limit here, and the 64-byte minimum is what keeps short frames from being mistaken for a collision fragment.'));
  }
});
