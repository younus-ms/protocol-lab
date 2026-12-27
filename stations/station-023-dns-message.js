// ==========================================================================
// المحطة ٢٣ — رسالة DNS: استعلام ورد (RFC 1035 §4)
// رأس ١٢ بايت بـ ١٦ حقل، وبعده سؤال، وبعده إجابات. الأسماء مش نصوص —
// سلسلة مقاطع كل واحد بطوله، والاسم المتكرر بيتكتب كمؤشر (pointer).
// ==========================================================================
LAB.define({
  num: 23, id: 'dns-message', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c3 3 3 13 0 16M12 4c-3 3-3 13 0 16"/></svg>',
  title: { ar: 'رسالة DNS: رأس من ١٦ حقل وسؤال وأجوبة', en: 'The DNS message: a 16-field header, a question, answers' },
  subtitle: { ar: 'DNS · الرسالة', en: 'DNS · the message' },
  card: {
    ar: 'نفس الشكل للاستعلام والرد. الفرق في بتة واحدة: QR. والأسماء بتتكتب كمقاطع بطولها، والاسم المتكرر بيتكتب كمؤشر ٢ بايت.',
    en: 'The same shape for query and response. The difference is one bit: QR. Names are written as length-prefixed labels, and a repeated name becomes a two-byte pointer.'
  },
  fact: {
    ar: 'رأس DNS (RFC 1035 §4.1.1) ١٢ بايت: المعرّف (١٦ بت، بيربط الرد بالطلب)، ثم أعلام: QR (٠ استعلام/١ رد)، Opcode (٤ بتات، ٠ = استعلام قياسي)، AA (إجابة موثوقة)، TC (مقطوعة — لازم TCP)، RD (مطلوب استعلام تعاودي)، RA (التعاود متاح)، Z (٣ بتات محجوزة)، RCODE (٤ بتات: ٠ نجاح، ٣ الاسم غير موجود NXDOMAIN، ٢ فشل السيرفر)، ثم أربعة عدّادات: QDCOUNT وANCOUNT وNSCOUNT وARCOUNT. بعد الرأس السؤال (§4.1.2): QNAME (مقاطع، كل مقطع بايت طول + حروف، وينتهي بصفر)، QTYPE، QCLASS (١ = IN). الاسم المتكرر في الإجابة بيتكتب كمؤشر: البايتان 0xC0 0x0C معناهما «روح للإزاحة ١٢» — وده ضغط الأسماء في §4.1.4، وهو اختياري في الكتابة وإلزامي في القراءة.',
    en: 'The DNS header (RFC 1035 §4.1.1) is 12 bytes: an ID (16 bits, tying response to query), then flags: QR (0 query, 1 response), Opcode (4 bits, 0 for a standard query), AA (authoritative answer), TC (truncated, use TCP), RD (recursion desired), RA (recursion available), Z (3 reserved bits), RCODE (4 bits: 0 success, 3 NXDOMAIN, 2 server failure), then four counters: QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT. The question follows (§4.1.2): QNAME as labels, each a length byte plus characters, terminated by zero, then QTYPE and QCLASS (1 for IN). A repeated name in the answer is written as a pointer: the bytes 0xC0 0x0C mean “go to offset 12”, which is name compression (§4.1.4) — optional to write, mandatory to read.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل النوع من A لـ MX: السؤال بيتغيّر والرد بيرجع بسجلات MX. بعدها اقفل RD: السيرفر مش obliged يكمّل الاستعلام — الرد بيرجع بدون إجابة (أو referral).',
    en: '<b>Try this:</b> change the type from A to MX: the question changes and the answer comes back with MX records. Then clear RD: the server is not obliged to resolve for you, so the answer comes back empty or as a referral.'
  },
  rfcLabel: 'RFC 1035 §4',
  sourceLabel: 'RFC 1035 §4.1.1 (header), §4.1.2 (question), §4.1.4 (compression)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1',

  init: function (api) {
    var st = { name: 'example.com', qtype: 1, rd: true, response: false };

    var body = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 1035 §4.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 3 });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'حجم الرسالة', en: 'Message size' }, unit: 'B' });
    var mAns = api.metric({ label: { ar: 'الإجابات', en: 'Answers' } });
    var mRcode = api.metric({ label: { ar: 'RCODE', en: 'RCODE' } });
    var mSaved = api.metric({ label: { ar: 'وفر الضغط', en: 'Compression saved' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'اسم الاستعلام', en: 'Query name' }, value: '0',
      options: [
        { value: '0', label: { ar: 'example.com', en: 'example.com' } },
        { value: '1', label: { ar: 'www.example.com', en: 'www.example.com' } },
        { value: '2', label: { ar: 'mail.example.com', en: 'mail.example.com' } }
      ],
      onchange: function (v) { st.name = ['example.com', 'www.example.com', 'mail.example.com'][Number(v)]; update(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'نوع السؤال', en: 'Query type' }, value: '1',
      options: [{ value: '1', label: { ar: 'A', en: 'A' } }, { value: '28', label: { ar: 'AAAA', en: 'AAAA' } }, { value: '15', label: { ar: 'MX', en: 'MX' } }],
      onchange: function (v) { st.qtype = Number(v); update(); }
    });
    api.ui.toggle(api.panel, { label: { ar: 'RD (استعلام تعاودي)', en: 'RD (recursion desired)' }, value: true, onchange: function (v) { st.rd = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'اعرض الرد بدل الاستعلام', en: 'Show the response' }, value: false, onchange: function (v) { st.response = v; update(); } });

    function encodeName(name) {
      var out = [];
      name.split('.').forEach(function (label) {
        out.push(label.length);
        for (var i = 0; i < label.length; i++) out.push(label.charCodeAt(i));
      });
      out.push(0);
      return out;
    }

    function update() {
      var qname = encodeName(st.name);
      var id = [0x1a, 0x2b];
      var flags = st.response
        ? [(0x80 | 0x04 | (st.rd ? 0x01 : 0) | 0x80 | 0x00), 0x00]   // QR=1, AA=1, RD, RA
        : [0x01, (st.rd ? 0x01 : 0x00)];                              // RD فقط
      var counts = st.response ? [0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
        : [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
      var bytes = id.concat(flags, counts, qname, [0x00, st.qtype, 0x00, 0x01]);
      var answer = [];
      if (st.response) {
        // مؤشر للاسم (0xC00C) + النوع + الصنف + TTL + الطول + البيانات
        answer = [0xc0, 0x0c, 0x00, st.qtype, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10];
        if (st.qtype === 1) answer = answer.concat([0x00, 0x04, 93, 184, 216, 34]);
        else if (st.qtype === 28) answer = answer.concat([0x00, 0x10, 0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46]);
        else answer = answer.concat([0x00, 0x09, 0x00, 0x0a, 0x04, 0x6d, 0x61, 0x69, 0x6c, 0xc0, 0x0c]);
        bytes = bytes.concat(answer);
      }

      var fields = [
        { key: 'id', name: { ar: 'المعرِّف', en: 'ID' }, bit: 0, bits: 16, meaning: { ar: 'بيربط الرد بالطلب — نفس الرقم لازم يرجع.', en: 'Ties the response to the query; the same number must come back.' }, rfc: 'RFC 1035 §4.1.1' },
        { key: 'flags', name: { ar: 'الأعلام', en: 'Flags' }, bit: 16, bits: 16, meaning: { ar: 'QR، Opcode، AA، TC، RD، RA، Z، RCODE — كلها في ١٦ بت.', en: 'QR, Opcode, AA, TC, RD, RA, Z, RCODE — all in 16 bits.' }, rfc: 'RFC 1035 §4.1.1' },
        { key: 'counts', name: { ar: 'العدّادات', en: 'Counts' }, bit: 32, bits: 64, meaning: { ar: 'QDCOUNT، ANCOUNT، NSCOUNT، ARCOUNT — كل واحد ١٦ بت.', en: 'QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT, each 16 bits.' }, rfc: 'RFC 1035 §4.1.1' },
        { key: 'qname', name: { ar: 'QNAME', en: 'QNAME' }, bit: 96, bits: qname.length * 8, meaning: { ar: 'الاسم كمقاطع: بايت طول + حروف، وينتهي بصفر.', en: 'The name as labels: a length byte, then characters, terminated by zero.' }, rfc: 'RFC 1035 §4.1.2' },
        { key: 'qtype', name: { ar: 'QTYPE + QCLASS', en: 'QTYPE + QCLASS' }, bit: 96 + qname.length * 8, bits: 32, meaning: { ar: 'نوع السؤال (A=1، MX=15، AAAA=28) والصنف (IN=1).', en: 'Question type (A=1, MX=15, AAAA=28) and class (IN=1).' }, rfc: 'RFC 1035 §4.1.2' }
      ];
      if (st.response) {
        fields.push({ key: 'answer', name: { ar: 'الإجابة', en: 'Answer' }, bit: 96 + (qname.length + 4) * 8, bits: answer.length * 8,
          meaning: { ar: 'اسم كمؤشر 0xC00C (روح للإزاحة ١٢)، ثم النوع والصنف وTTL وطول البيانات والبيانات.', en: 'The name as pointer 0xC00C (go to offset 12), then type, class, TTL, data length and data.' }, rfc: 'RFC 1035 §4.1.3' });
      }

      wire.set({ bytes: bytes, fields: fields, bitWords: 3,
        title: { ar: (st.response ? 'رد DNS' : 'استعلام DNS') + ' لـ ' + st.name, en: (st.response ? 'DNS response' : 'DNS query') + ' for ' + st.name } });

      mSize.set(String(bytes.length));
      mAns.set(st.response ? '1' : '0');
      mRcode.set('0 (NOERROR)');
      // لو الاسم اتكرر في الإجابة كامل كان هيبقى أطول بـ (qname.length - 2) بايت.
      mSaved.set(st.response ? String(Math.max(0, qname.length - 2)) : '0');
      log.add((st.response ? '← response' : '→ query') + ' id=0x1a2b ' + st.name + ' type=' + st.qtype + ' rd=' + (st.rd ? 1 : 0) + ' · ' + bytes.length + ' B', st.response ? 'recv' : 'send');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> رسالة DNS صغيرة ومنتظمة: رأس ثابت ١٢ بايت، وبعده أقسام. اللي بيفرق الاستعلام عن الرد بتة واحدة (QR)، واللي بيوفر الحجم هو ضغط الأسماء بالمؤشرات. لما الرسالة تكبر عن حجم UDP، بتة TC بتقول «استخدم TCP» — والمحطة ٢٦ بتغطي ده.',
      '<b>Takeaway:</b> A DNS message is small and regular: a fixed 12-byte header, then sections. One bit (QR) separates a query from a response, and name compression with pointers is what keeps it small. When a message outgrows the UDP size the TC bit says “use TCP”, which station 26 covers.'));
  }
});
