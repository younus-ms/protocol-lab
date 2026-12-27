// ==========================================================================
// المحطة ٤٩ — SNMP: ترميز BER (RFC 3416, ASN.1 BER)
// SNMP مش نصّي زي SMTP: كل حاجة TLV — نوع، طول، قيمة. والقيمة ممكن تكون
// متداخلة، فالمعنى كله في الشجرة مش في السطر.
// ==========================================================================
LAB.define({
  num: 49, id: 'snmp-ber', category: 'telemetry',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="7" height="7" rx="1"/><rect x="13" y="13" width="7" height="7" rx="1"/><path d="M11 7h3v6"/></svg>',
  title: { ar: 'SNMP: كل حاجة نوع وطول وقيمة', en: 'SNMP: everything is a type, a length and a value' },
  subtitle: { ar: 'SNMP · ترميز BER', en: 'SNMP · BER encoding' },
  card: {
    ar: 'مفيش أسطر ولا أسماء: رسالة SNMP شجرة من ثلاثيات (نوع، طول، قيمة)، والـ OID هو العنوان.',
    en: 'No lines and no names: an SNMP message is a tree of (type, length, value) triples, and the OID is the address.'
  },
  fact: {
    ar: 'SNMP (RFC 3416) بيستخدم ترميز ASN.1 BER — كل عنصر TLV: بايت النوع، ثم الطول (بايت واحد لو أقل من ١٢٨، أو 0x81/0x82 ثم الطول)، ثم القيمة. الأنواع: 0x02 INTEGER، 0x04 OCTET STRING، 0x05 NULL، 0x06 OID، 0x30 SEQUENCE، 0x40 IpAddress، 0x41 Counter32، 0x42 Gauge32، 0x43 TimeTicks، 0x46 Counter64. الرسالة: SEQUENCE { version (INTEGER، ١ = v2c)، community (OCTET STRING — "public" عادة)، PDU }. أنواع PDU: 0xA0 GetRequest، 0xA1 GetNextRequest، 0xA2 GetResponse، 0xA3 SetRequest، 0xA5 GetBulkRequest. جوّه الـ PDU: request-id (INTEGER)، error-status، error-index، ثم varbinds (SEQUENCE من أزواج name/value). الـ OID بيترمّز بذكاء: أول رقمين بيتحوّلوا لبايت واحد (40×الأول + التاني)، والباقي كل رقم في قاعدة ١٢٨ (٧ بت لكل بايت، وأعلى بت علامة "فيه بايت بعده"). مثال: 1.3.6.1.2.1.1.1.0 = 2B 06 01 02 01 01 01 00. وده اللي بيخلي MIB كامل يتلخّص في مسار قصير. وCounter32 بيلف عند ٢^٣٢-١، وCounter64 للسرعات العالية — واستخدام النوع الغلط بيخلي القراءات تبان كأنها نزلت فجأة.',
    en: 'SNMP (RFC 3416) uses ASN.1 BER: every element is TLV — a type byte, then a length (one byte under 128, or 0x81/0x82 plus the length), then the value. Types: 0x02 INTEGER, 0x04 OCTET STRING, 0x05 NULL, 0x06 OID, 0x30 SEQUENCE, 0x40 IpAddress, 0x41 Counter32, 0x42 Gauge32, 0x43 TimeTicks, 0x46 Counter64. The message: SEQUENCE { version (INTEGER, 1 = v2c), community (OCTET STRING — usually “public”), PDU }. PDU types: 0xA0 GetRequest, 0xA1 GetNextRequest, 0xA2 GetResponse, 0xA3 SetRequest, 0xA5 GetBulkRequest. Inside the PDU: request-id (INTEGER), error-status, error-index, then varbinds (a SEQUENCE of name/value pairs). The OID encoding is clever: the first two numbers collapse into one byte (40×first + second), and each remaining number uses base 128 (7 bits per byte, top bit set when another byte follows). So 1.3.6.1.2.1.1.1.0 = 2B 06 01 02 01 01 01 00. That is how a whole MIB fits in a short path. Counter32 wraps at 2^32−1 and Counter64 covers high rates — using the wrong type makes readings look like they suddenly dropped.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل الـ OID وشوف البايتات بتتغيّر: أول رقمين بيتحوّلوا لبايت واحد، والباقي بقاعدة ١٢٨. بعد كده بدّل نوع الـ PDU من GetRequest لـ GetResponse وشوف النوع بيتغيّر من A0 لـ A2 والقيمة بترجع.',
    en: '<b>Try this:</b> change the OID and watch the bytes: the first two numbers collapse into one byte and the rest use base 128. Then switch the PDU from GetRequest to GetResponse and see the type go from A0 to A2 with a value coming back.'
  },
  rfcLabel: 'RFC 3416 §4',
  sourceLabel: 'RFC 3416 §4 (protocol operations), §3 (PDUs), X.690 (BER), RFC 2578 §3 (OIDs and types)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3416.html#section-4',

  init: function (api) {
    var st = { oid: '1.3.6.1.2.1.1.5.0', resp: false };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 3416 §4');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'شجرة TLV', en: 'The TLV tree' }, 'X.690');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'النوع', en: 'Type' }, { ar: 'بايت', en: 'Byte' }, { ar: 'الطول', en: 'Len' }, { ar: 'القيمة', en: 'Value' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mPdu = api.metric({ label: { ar: 'PDU', en: 'PDU' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mOidLen = api.metric({ label: { ar: 'بايتات الـ OID', en: 'OID bytes' } });
    var mVer = api.metric({ label: { ar: 'النسخة', en: 'Version' } });

    var OIDS = {
      '1.3.6.1.2.1.1.5.0': { ar: 'اسم الجهاز', en: 'sysName' },
      '1.3.6.1.2.1.1.3.0': { ar: 'زمن التشغيل', en: 'sysUpTime' },
      '1.3.6.1.2.1.2.2.1.10.1': { ar: 'بايتات داخلة', en: 'ifInOctets' },
      '1.3.6.1.2.1.1.1.0': { ar: 'وصف النظام', en: 'sysDescr' }
    };

    api.ui.segmented(api.panel, {
      label: { ar: 'الـ OID', en: 'The OID' }, value: '1.3.6.1.2.1.1.5.0',
      options: [{ value: '1.3.6.1.2.1.1.5.0', label: { ar: 'sysName', en: 'sysName' } },
                { value: '1.3.6.1.2.1.1.3.0', label: { ar: 'sysUpTime', en: 'sysUpTime' } },
                { value: '1.3.6.1.2.1.2.2.1.10.1', label: { ar: 'ifInOctets.1', en: 'ifInOctets.1' } },
                { value: '1.3.6.1.2.1.1.1.0', label: { ar: 'sysDescr', en: 'sysDescr' } }],
      onchange: function (v) { st.oid = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'الرد (GetResponse)', en: 'The reply (GetResponse)' }, value: false,
      onLabel: { ar: 'رد', en: 'response' }, offLabel: { ar: 'طلب', en: 'request' },
      onchange: function (v) { st.resp = v; build(); }
    });

    // ترميز OID: 40×أول + تاني، ثم قاعدة ١٢٨
    function oidBytes(oid) {
      var parts = oid.split('.').map(Number);
      var out = [40 * parts[0] + parts[1]];
      for (var i = 2; i < parts.length; i++) {
        var v = parts[i], stack = [];
        do { stack.unshift(v & 0x7f); v = v >> 7; } while (v > 0);
        for (var k = 0; k < stack.length - 1; k++) stack[k] |= 0x80;
        out = out.concat(stack);
      }
      return out;
    }
    function tlv(type, body) {
      var len = body.length;
      var lenBytes = len < 128 ? [len] : [0x81, len];
      return [type].concat(lenBytes, body);
    }
    function intBytes(v) {
      var b = [];
      if (v === 0) b = [0];
      else { while (v > 0) { b.unshift(v & 255); v = v >> 8; } if (b[0] & 0x80) b.unshift(0); }
      return tlv(0x02, b);
    }
    function strBytes(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return tlv(0x04, b);
    }

    function build() {
      var ob = oidBytes(st.oid);
      var valueBytes;
      var valueText;
      if (st.oid.indexOf('1.3.6.1.2.1.1.3.0') === 0) {
        // TimeTicks: ١/١٠٠ ثانية
        valueBytes = tlv(0x43, [0x00, 0x12, 0x4f, 0x80]);
        valueText = '1234560 (١٢٣٤٥.٦ ثانية)';
      } else if (st.oid.indexOf('1.3.6.1.2.1.2.2.1.10') === 0) {
        // Counter32
        valueBytes = tlv(0x41, [0x3b, 0x9a, 0xca, 0x00]);
        valueText = '1000000000';
      } else if (st.oid.indexOf('1.3.6.1.2.1.1.1.0') === 0) {
        valueBytes = strBytes('Linux router 6.1');
        valueText = '"Linux router 6.1"';
      } else {
        valueBytes = strBytes('core-sw-01');
        valueText = '"core-sw-01"';
      }
      var varbind = tlv(0x30, tlv(0x06, ob).concat(st.resp ? valueBytes : tlv(0x05, [])));
      var vblist = tlv(0x30, varbind);
      var pduBody = intBytes(0x4a2b1c).concat(intBytes(0), intBytes(0), vblist);
      var pduType = st.resp ? 0xa2 : 0xa0;
      var pdu = tlv(pduType, pduBody);
      var version = intBytes(1); // SNMPv2c
      var community = strBytes('public');
      var msg = tlv(0x30, version.concat(community, pdu));

      var offVer = 2, offComm = offVer + version.length;
      var offPdu = offComm + community.length;
      var offOid = offPdu + 2 + 2 + 3 + 3 + 3 + 2;
      wire.set({ bytes: msg, fields: [
        { key: 'seq', name: { ar: 'SEQUENCE', en: 'SEQUENCE' }, bit: 0, bits: 16,
          meaning: { ar: '0x30 — الرسالة كلها في تسلسل واحد.', en: '0x30 — the whole message in one sequence.' }, rfc: 'X.690 §8.9' },
        { key: 'ver', name: { ar: 'النسخة', en: 'Version' }, bit: offVer * 8, bits: version.length * 8,
          meaning: { ar: 'INTEGER ١ = SNMPv2c.', en: 'INTEGER 1 = SNMPv2c.' }, rfc: 'RFC 3416 §4.1' },
        { key: 'comm', name: { ar: 'community', en: 'Community' }, bit: offComm * 8, bits: community.length * 8,
          meaning: { ar: '"public" — كلمة سر نصّية واضحة. ده أكبر عيب في v1 وv2c.', en: '“public” — a plaintext password. The biggest flaw of v1 and v2c.' }, rfc: 'RFC 1157 §4' },
        { key: 'pdu', name: { ar: 'نوع الـ PDU', en: 'PDU type' }, bit: offPdu * 8, bits: 16,
          meaning: { ar: st.resp ? '0xA2 = GetResponse — الرد ومعاه القيمة.' : '0xA0 = GetRequest — طلب بدون قيمة (NULL).', en: st.resp ? '0xA2 = GetResponse — the reply, with the value.' : '0xA0 = GetRequest — a request with no value (NULL).' }, rfc: 'RFC 3416 §3' },
        { key: 'reqid', name: { ar: 'request-id', en: 'request-id' }, bit: (offPdu + 2) * 8, bits: 5 * 8,
          meaning: { ar: '0x4a2b1c — بيربط الرد بالطلب.', en: '0x4a2b1c — ties the reply to the request.' }, rfc: 'RFC 3416 §4.1' },
        { key: 'oid', name: { ar: 'OID', en: 'OID' }, bit: offOid * 8, bits: (ob.length + 2) * 8,
          meaning: { ar: st.oid + ' = ' + ob.map(function (x) { return LAB.hx(x); }).join(' ') + ' — أول رقمين في بايت واحد، والباقي قاعدة ١٢٨.', en: st.oid + ' = ' + ob.map(function (x) { return LAB.hx(x); }).join(' ') + ' — the first two numbers in one byte, the rest base 128.' }, rfc: 'RFC 2578 §3.5' },
        { key: 'val', name: { ar: 'القيمة', en: 'Value' }, bit: (offOid + ob.length + 2) * 8, bits: (st.resp ? valueBytes.length : 2) * 8,
          meaning: { ar: st.resp ? valueText : 'NULL (05 00) — الطلب مبيشيلش قيمة.', en: st.resp ? valueText : 'NULL (05 00) — a request carries no value.' }, rfc: 'RFC 3416 §4.1' }
      ].filter(function (f) { return f.bit < msg.length * 8; }), bitWords: 4,
        title: { ar: (st.resp ? 'GetResponse' : 'GetRequest') + ' — ' + msg.length + ' بايت', en: (st.resp ? 'GetResponse' : 'GetRequest') + ' — ' + msg.length + ' bytes' } });

      mPdu.set(st.resp ? 'A2' : 'A0');
      mSize.set(String(msg.length));
      mOidLen.set(String(ob.length));
      mVer.set('v2c');
      tbl.set([
        { cells: ['SEQUENCE', '30', String(msg.length - 2), 'الرسالة'] },
        { cells: ['INTEGER', '02', String(version.length - 2), 'version = 1'] },
        { cells: ['OCTET STRING', '04', String(community.length - 2), 'public'] },
        { cells: ['PDU', st.resp ? 'A2' : 'A0', String(pdu.length - 2), st.resp ? 'GetResponse' : 'GetRequest'], on: true },
        { cells: ['OID', '06', String(ob.length), st.oid] },
        { cells: [st.resp ? (st.oid.indexOf('1.3.6.1.2.1.1.3') === 0 ? 'TimeTicks 43' : st.oid.indexOf('2.2.1.10') > 0 ? 'Counter32 41' : 'OCTET STRING 04') : 'NULL', st.resp ? (st.oid.indexOf('1.3.6.1.2.1.1.3') === 0 ? '43' : st.oid.indexOf('2.2.1.10') > 0 ? '41' : '04') : '05', st.resp ? String(valueBytes.length - 2) : '0', st.resp ? valueText : '—'] }
      ]);
      log.clear();
      log.add(api.t('OID: ' + st.oid + ' = ' + ob.map(function (x) { return LAB.hx(x); }).join(' '), 'OID: ' + st.oid + ' = ' + ob.map(function (x) { return LAB.hx(x); }).join(' ')), 'send');
      log.add(api.t('أول بايت = 40×١ + ٣ = 0x2b، وبعدها ٦ ١ ٢ ١ ١ ٥ ٠ كل واحد في بايت.', 'First byte = 40×1 + 3 = 0x2b, then 6 1 2 1 1 5 0 each in one byte.'), 'recv');
      if (st.resp) log.add(api.t('الرد بيشيل نفس الـ OID والقيمة — والنوع بيقول للقارئ يفسّرها إزاي.', 'The reply carries the same OID plus the value — and the type tells the reader how to interpret it.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SNMP بيعتمد على BER: نوع وطول وقيمة، ومتداخل لحد ما توصل للورقة. والـ OID ترميزه مضغوط بقاعدة ١٢٨، عشان مسار طويل زي 1.3.6.1.2.1.2.2.1.10.1 يمشي في ١١ بايت. والنوع (Counter مقابل Gauge) هو اللي بيحدد إزاي تقرا الرقم — والنوع الغلط بيخلي القراءات تبان كأنها نزلت.',
      '<b>Takeaway:</b> SNMP rests on BER: type, length, value, nested until you reach a leaf. OIDs compress with base 128 so a long path like 1.3.6.1.2.1.2.2.1.10.1 travels in 11 bytes. And the type (Counter vs Gauge) decides how you read the number — the wrong type makes readings look like they dropped.'));
  }
});
