// ==========================================================================
// المحطة ١٣ — رزم QUIC: الهيدر الطويل والقصير ومعرّفات الاتصال (RFC 9000 §17)
// الهيدر الطويل بيحمل النوع والإصدار والطول، والقصير بيحمل مفتاح الحماية بس.
// ومعرّفات الاتصال هي اللي بتخلي الاتصال يعيش لو العنوان اتغيّر.
// ==========================================================================
LAB.define({
  num: 13, id: 'quic-packets', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="12" height="5" rx="1.5"/></svg>',
  title: { ar: 'رزم QUIC: هيدر طويل للبداية وقصير للبيانات', en: 'QUIC packets: a long header to start, a short one for data' },
  subtitle: { ar: 'QUIC · الرزم', en: 'QUIC · packets' },
  card: {
    ar: 'النوع والإصدار ومعرّفات الاتصال في الهيدر الطويل؛ وفي القصير مفيش نوع ولا طول — بس مفتاح الحماية ورقم الرزمة.',
    en: 'Type, version and connection IDs in the long header; in the short one there is no type and no length, just key phase and packet number.'
  },
  fact: {
    ar: 'الهيدر الطويل بيبدأ ببايت فيه: Header Form=١، Fixed Bit=١، نوع الرزمة (00 Initial، 01 0-RTT، 10 Handshake، 11 Retry)، بتّين محجوزين، وطول رقم الرزمة (٠٠ = بايت، ٠١ = ٢، ١٠ = ٣، ١١ = ٤). بعدها الإصدار وDCID وSCID والطول. الهيدر القصير (رزم 1-RTT) بيبدأ ببايت فيه Header Form=٠، Fixed Bit=١، Spin Bit (بتة واحدة لقياس RTT من غير تدخّل)، بتّين محجوزين، Key Phase (بتة تتبدّل عند تجديد المفاتيح)، وطول رقم الرزمة — وبعده DCID ورقم الرزمة والحمولة. مفيش Length في القصير: حدود الرزمة هي حدود الرسم البياني (datagram)، وده اللي بيخلي التشفير يغطي أكبر قدر. معرّف الاتصال (CID) هو اللي بيسمح بالهجرة: لو عنوان IP اتغيّر، الاتصال بيفضل مربوط بالـ CID مش بالعنوان — وده مستحيل في TCP.',
    en: 'A long header starts with a byte holding Header Form=1, Fixed Bit=1, the packet type (00 Initial, 01 0-RTT, 10 Handshake, 11 Retry), two reserved bits, and the packet number length (00 = 1 byte, 01 = 2, 10 = 3, 11 = 4). Then the version, DCID, SCID and length. The short header (1-RTT packets) starts with Header Form=0, Fixed Bit=1, the spin bit (one bit for passive RTT measurement), two reserved bits, the key phase bit (flipped on key update), and the packet number length, followed by the DCID, packet number and payload. There is no Length in the short header: the datagram boundary is the packet boundary, which lets encryption cover more. The connection ID is what makes migration possible: if the IP address changes the connection stays bound to the CID rather than the address, which TCP cannot do.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الهيدر الطويل والقصير — الهيدر بيقصر ١٠ بايتات وأكتر. بعدها غيّر طول رقم الرزمة من بايت ل٤ بايتات: الحقل بيكبر، والقدرة على تمييز الرزم المتأخرة بتزيد.',
    en: '<b>Try this:</b> switch between the long and short header: it shrinks by ten bytes and more. Then change the packet number length from one byte to four: the field grows and late-packet disambiguation improves.'
  },
  rfcLabel: 'RFC 9000 §17',
  sourceLabel: 'RFC 9000 §17.1–17.3 (packet formats), §5.1 (connection IDs)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9000.html#section-17',

  init: function (api) {
    var st = { long: true, type: 'initial', dcidLen: 8, pnLen: 1, keyPhase: 0, spin: 0 };
    var DCID = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81, 0x92, 0xa3, 0xb4, 0xc5];
    var SCID = [0x11, 0x22, 0x33, 0x44];

    var body = api.card('wire', { ar: 'الرزمة على السلك', en: 'The packet on the wire' }, 'RFC 9000 §17');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 2 });

    var mapBody = api.card('stage', { ar: 'تقسيم الهيدر', en: 'How the header is split' }, '');
    var map = LAB.fieldmap(mapBody, {});

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mHdr = api.metric({ label: { ar: 'طول الهيدر', en: 'Header size' }, unit: 'B' });
    var mCid = api.metric({ label: { ar: 'طول DCID', en: 'DCID length' }, unit: 'B' });
    var mPn = api.metric({ label: { ar: 'طول رقم الرزمة', en: 'PN length' }, unit: 'B' });
    var mKind = api.metric({ label: { ar: 'النوع', en: 'Type' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'شكل الهيدر', en: 'Header form' }, value: 'long',
      options: [{ value: 'long', label: { ar: 'طويل', en: 'long' } }, { value: 'short', label: { ar: 'قصير (1-RTT)', en: 'short (1-RTT)' } }],
      onchange: function (v) { st.long = v === 'long'; update(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الرزمة (في الطويل)', en: 'Packet type (long header)' }, value: 'initial',
      options: [
        { value: 'initial', label: { ar: 'Initial', en: 'Initial' } },
        { value: 'handshake', label: { ar: 'Handshake', en: 'Handshake' } },
        { value: '0rtt', label: { ar: '0-RTT', en: '0-RTT' } },
        { value: 'retry', label: { ar: 'Retry', en: 'Retry' } }
      ],
      onchange: function (v) { st.type = v; update(); }
    });
    api.ui.slider(api.panel, { label: { ar: 'طول DCID', en: 'DCID length' }, min: 0, max: 20, value: st.dcidLen, format: function (v) { return v + ' B'; }, oninput: function (v) { st.dcidLen = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'طول رقم الرزمة', en: 'Packet number length' }, min: 1, max: 4, value: st.pnLen, format: function (v) { return v + ' B'; }, oninput: function (v) { st.pnLen = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'Key Phase (تجديد المفاتيح)', en: 'Key phase (key update)' }, value: false, onchange: function (v) { st.keyPhase = v ? 1 : 0; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'Spin bit', en: 'Spin bit' }, value: false, onchange: function (v) { st.spin = v ? 1 : 0; update(); } });

    function pnCode(n) { return n === 1 ? 0 : n === 2 ? 1 : n === 3 ? 2 : 3; }
    function typeCode(t) { return t === 'initial' ? 0 : t === '0rtt' ? 1 : t === 'handshake' ? 2 : 3; }

    function update() {
      var dcid = DCID.slice(0, st.dcidLen);
      var bytes, fields = [], hdrLen;
      if (st.long) {
        var first = 0xC0 | (typeCode(st.type) << 4) | pnCode(st.pnLen);
        bytes = [first, 0x00, 0x00, 0x00, 0x01, dcid.length].concat(dcid, [SCID.length], SCID);
        if (st.type === 'initial') bytes = bytes.concat([0x00]);           // Token Length = 0
        var payloadLen = st.pnLen + 4;
        bytes = bytes.concat([0x40 | (payloadLen >> 8), payloadLen & 255]);
        for (var i = 0; i < st.pnLen; i++) bytes.push(0x00);
        bytes = bytes.concat([0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);  // PING + PADDING
        hdrLen = bytes.length - 7;
        fields = [
          { key: 'first', name: { ar: 'البايت الأول', en: 'First byte' }, bit: 0, bits: 8,
            meaning: { ar: 'Form=١، Fixed=١، النوع=' + st.type + '، محجوز=00، طول الرقم=' + st.pnLen + ' بايت.', en: 'Form=1, Fixed=1, type=' + st.type + ', reserved=00, PN length=' + st.pnLen + ' byte(s).' }, rfc: 'RFC 9000 §17.2' },
          { key: 'ver', name: { ar: 'الإصدار', en: 'Version' }, bit: 8, bits: 32, meaning: { ar: '0x00000001 = QUIC v1.', en: '0x00000001 is QUIC v1.' }, rfc: 'RFC 9000 §15' },
          { key: 'dcil', name: { ar: 'طول DCID', en: 'DCID length' }, bit: 40, bits: 8, meaning: { ar: 'صفر معناها مفيش معرّف (يُستخدم في أول رزمة فقط).', en: 'Zero means no connection ID, used only in the very first packet.' }, rfc: 'RFC 9000 §17.2' },
          { key: 'dcid', name: { ar: 'DCID', en: 'DCID' }, bit: 48, bits: Math.max(8, dcid.length * 8), meaning: { ar: 'معرّف الاتصال عند الوجهة — بيفضل ثابت حتى لو العنوان اتغيّر.', en: 'The destination connection ID — it stays the same even if the address changes.' }, rfc: 'RFC 9000 §5.1' },
          { key: 'rest', name: { ar: 'SCID + Length + PN', en: 'SCID + Length + PN' }, bit: 48 + Math.max(1, dcid.length) * 8, bits: (bytes.length - 6 - Math.max(1, dcid.length)) * 8,
            meaning: { ar: 'معرّف المصدر، ثم الطول (varint)، ثم رقم الرزمة، ثم الحمولة.', en: 'Source connection ID, then the varint length, then the packet number, then the payload.' }, rfc: 'RFC 9000 §17.2' }
        ];
      } else {
        var firstS = 0x40 | (st.spin << 5) | (st.keyPhase << 2) | pnCode(st.pnLen);
        bytes = [firstS].concat(dcid);
        for (var j = 0; j < st.pnLen; j++) bytes.push(0x00);
        bytes = bytes.concat([0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
        hdrLen = 1 + dcid.length + st.pnLen;
        fields = [
          { key: 'first', name: { ar: 'البايت الأول', en: 'First byte' }, bit: 0, bits: 8,
            meaning: { ar: 'Form=٠، Fixed=١، Spin=' + st.spin + '، محجوز=00، Key Phase=' + st.keyPhase + '، طول الرقم=' + st.pnLen + '.', en: 'Form=0, Fixed=1, spin=' + st.spin + ', reserved=00, key phase=' + st.keyPhase + ', PN length=' + st.pnLen + '.' }, rfc: 'RFC 9000 §17.3' },
          { key: 'dcid', name: { ar: 'DCID', en: 'DCID' }, bit: 8, bits: Math.max(8, dcid.length * 8), meaning: { ar: 'مفيش SCID ولا إصدار ولا طول في الهيدر القصير.', en: 'No SCID, no version and no length in the short header.' }, rfc: 'RFC 9000 §17.3' },
          { key: 'pn', name: { ar: 'رقم الرزمة', en: 'Packet number' }, bit: 8 + Math.max(1, dcid.length) * 8, bits: st.pnLen * 8, meaning: { ar: 'الرقم مشفّر مع الحمولة (header protection).', en: 'The number is encrypted together with the payload (header protection).' }, rfc: 'RFC 9001 §5.4' },
          { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: 8 + (Math.max(1, dcid.length) + st.pnLen) * 8, bits: 56, meaning: { ar: 'إطارات مشفّرة. حدودها هي حدود الرسم البياني.', en: 'Encrypted frames, bounded by the datagram rather than a length field.' }, rfc: 'RFC 9000 §17.3' }
        ];
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 2,
        title: { ar: (st.long ? 'هيدر طويل — ' : 'هيدر قصير — ') + st.type + '، ' + bytes.length + ' بايت', en: (st.long ? 'Long header — ' : 'Short header — ') + st.type + ', ' + bytes.length + ' bytes' } });
      map.set(fields.filter(function (f) { return f.bits > 8; }).map(function (f) { return { key: f.key, name: f.name, bit: f.bit, bits: f.bits }; }));
      mHdr.set(String(hdrLen)); mCid.set(String(dcid.length)); mPn.set(String(st.pnLen));
      mKind.set(st.long ? st.type : '1-RTT');
      log.add((st.long ? 'long' : 'short') + ' header, type=' + (st.long ? st.type : '1-RTT') + ', DCID ' + dcid.length + ' B, PN ' + st.pnLen + ' B → header ' + hdrLen + ' B', 'send');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الهيدر القصير هو الافتراضي لأن أغلب الرزم بيانات: كل بايت زيادة في الهيدر بيتدفع ملايين المرات. والهيدر الطويل محتاجينه في البداية بس — عشان نتفق على الإصدار ونعرف مين بيكلم مين. ومعرّف الاتصال هو اللي بيحوّل الاتصال من «عنوان» لـ«هوية»، وده اللي بيخلي الهجرة ممكنة.',
      '<b>Takeaway:</b> The short header is the default because most packets are data: every extra header byte is paid millions of times. The long header is only needed at the start, to agree on a version and learn who is talking to whom. And the connection ID turns a connection from an address into an identity, which is what makes migration possible.'));
  }
});
