// ==========================================================================
// المحطة ٥٤ — OSPFv3 (RFC 5340)
// نفس الفكرة، لكن IPv6 فرض تغييرات: العنوان مش في الهيدر، والمصادقة خرجت
// لـ IPsec، والـ LSA بقى ليه نطاق (scope) في أول رقم من النوع.
// ==========================================================================
LAB.define({
  num: 54, id: 'ospfv3', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4v16"/></svg>',
  title: { ar: 'OSPFv3: نفس OSPF على IPv6', en: 'OSPFv3: the same OSPF on IPv6' },
  subtitle: { ar: 'OSPFv3 · الاختلافات الحقيقية', en: 'OSPFv3 · the real differences' },
  card: {
    ar: 'قناع الشبكة اختفى (العنوان بقى في الهيدر)، والمصادقة خرجت لـ IPsec، والـ LSA نطاقه في نوعه.',
    en: 'The network mask is gone (addresses live in the header), authentication moved to IPsec, and an LSA carries its scope in its type.'
  },
  fact: {
    ar: 'OSPFv3 (RFC 5340) شغّال على IPv6 برقم بروتوكول ٨٩ برضه، وبيتبعت لعناوين multicast: FF02::5 (كل أجهزة OSPFv3) وFF02::6 (DR/BDR). الفروق الحقيقية: (١) الرأس بقى ١٦ بايت بدل ٢٤: النسخة ٣، النوع، الطول، Router ID (٣٢ بت — لسه بصيغة IPv4 لأنه معرّف مش عنوان)، Area ID، المجموع الاختباري، ونوع المصادقة وحقلها اتشالوا وحلّ محلهم Instance ID (٨ بت) وReserved (٨ بت). (٢) المصادقة بقت شغل IPsec (AH/ESP) مش OSPF نفسه. (٣) جسم الـ Hello مبقاش فيه قناع شبكة — لأن IPv6 بيستخدم البادئات، والعنوان موجود في هيدر IPv6. (٤) الـ LSA: النوع بقى ١٦ بت، وأول ٣ بت منه بتحدد النطاق (scope): 0x2001 = Router LSA، 0x2002 = Network LSA، 0x2003 = Inter-Area Prefix، 0x2004 = Inter-Area Router، 0x4005 = AS-External، 0x2009 = Intra-Area Prefix. (٥) الوصلات بقت معرّفة بـ Interface ID بدل عنوان IP، والعناوين بتتعلن في LSA منفصل (Intra-Area Prefix). والنتيجة العملية: الراوتر بيقدر يبقى على وصلتين بنفس العنوان link-local من غير أي مشكلة — لأن العنوان مش هوية الواجهة.',
    en: 'OSPFv3 (RFC 5340) runs on IPv6 as protocol 89 as well, sent to the multicast groups FF02::5 (all OSPFv3 routers) and FF02::6 (DR/BDR). The real differences: (1) The header is 16 bytes instead of 24: version 3, type, length, Router ID (32 bits — still IPv4-shaped because it is an identifier, not an address), Area ID, checksum, and the authentication type and field are gone, replaced by an Instance ID (8 bits) and reserved (8 bits). (2) Authentication is IPsec’s job (AH/ESP), not OSPF’s. (3) The Hello body no longer carries a network mask — IPv6 uses prefixes and the addresses live in the IPv6 header. (4) LSAs: the type is now 16 bits and its top three bits give the scope: 0x2001 = Router LSA, 0x2002 = Network LSA, 0x2003 = Inter-Area Prefix, 0x2004 = Inter-Area Router, 0x4005 = AS-External, 0x2009 = Intra-Area Prefix. (5) Links are identified by Interface ID instead of an IP address, and addresses are advertised in a separate LSA (Intra-Area Prefix). The practical result: a router can sit on two links with the same link-local address without trouble — the address is no longer the interface’s identity.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين OSPFv2 وOSPFv3 وشوف الرأس بيقصر من ٢٤ لـ ١٦ بايت، وحقل المصادقة بيتحوّل لـ Instance ID. وبص على نوع الـ LSA: 0x2001 بدل ١ — النطاق في أول رقم.',
    en: '<b>Try this:</b> switch between OSPFv2 and OSPFv3 and watch the header shrink from 24 to 16 bytes while the authentication field becomes an Instance ID. And read the LSA type: 0x2001 instead of 1 — the scope lives in the top bits.'
  },
  rfcLabel: 'RFC 5340 §A.3',
  sourceLabel: 'RFC 5340 §A.3 (header), §A.3.2 (Hello), §4.2 (LSA types and scope), §A.4.9 (link-LSA)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5340.html#section-A.3',

  init: function (api) {
    var st = { v3: true, instance: 0 };

    var wireBody = api.card('wire', { ar: 'حزمة Hello على السلك', en: 'The Hello packet on the wire' }, 'RFC 5340 §A.3.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الفروق', en: 'The differences' }, 'RFC 5340');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'البند', en: 'Item' }, { ar: 'OSPFv2', en: 'OSPFv2' }, { ar: 'OSPFv3', en: 'OSPFv3' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mHdr = api.metric({ label: { ar: 'الرأس', en: 'Header' }, unit: 'B' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mLsa = api.metric({ label: { ar: 'نوع LSA', en: 'LSA type' } });
    var mAuth = api.metric({ label: { ar: 'المصادقة', en: 'Authentication' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'النسخة', en: 'Version' }, value: '3',
      options: [{ value: '2', label: { ar: 'OSPFv2', en: 'OSPFv2' } },
                { value: '3', label: { ar: 'OSPFv3', en: 'OSPFv3' } }],
      onchange: function (v) { st.v3 = v === '3'; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'Instance ID', en: 'Instance ID' }, min: 0, max: 32, value: 0,
      oninput: function (v) { st.instance = v; build(); }
    });

    function build() {
      var bytes, fields;
      if (st.v3) {
        // رأس OSPFv3: 16 بايت
        var body = [0, 0, 0, 0]                            // interface ID (بدل قناع الشبكة)
          .concat([0, 10])                                  // Hello interval
          .concat([0x13])                                   // options (R + E + V6)
          .concat([1])                                      // priority
          .concat([0, 0, 0, 40])                            // dead interval
          .concat([10, 0, 0, 1])                            // DR
          .concat([10, 0, 0, 2])                            // BDR
          .concat([10, 0, 0, 2]);                           // جار
        var total = 16 + body.length;
        bytes = [3, 1, (total >> 8) & 255, total & 255]
          .concat([10, 0, 0, 1])                            // Router ID
          .concat([0, 0, 0, 0])                             // Area ID
          .concat([0, 0])                                   // checksum
          .concat([st.instance & 255, 0])                   // Instance ID + reserved
          .concat(body);
        var sum = LAB.checksum(bytes);
        bytes[12] = (sum >> 8) & 255; bytes[13] = sum & 255;
        fields = [
          { key: 'ver', name: { ar: 'النسخة والنوع', en: 'Version and type' }, bit: 0, bits: 16, meaning: { ar: '٣ = OSPFv3، النوع ١ = Hello.', en: '3 = OSPFv3, type 1 = Hello.' }, rfc: 'RFC 5340 §A.3.1' },
          { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 16, bits: 16, meaning: { ar: total + ' بايت — رأس ١٦ بس.', en: total + ' bytes — only a 16-byte header.' }, rfc: 'RFC 5340 §A.3.1' },
          { key: 'rid', name: { ar: 'Router ID', en: 'Router ID' }, bit: 32, bits: 32, meaning: { ar: '10.0.0.1 — لسه ٣٢ بت بصيغة IPv4: معرّف مش عنوان.', en: '10.0.0.1 — still 32 bits in IPv4 form: an identifier, not an address.' }, rfc: 'RFC 5340 §A.3.1' },
          { key: 'area', name: { ar: 'Area ID', en: 'Area ID' }, bit: 64, bits: 32, meaning: { ar: '0.0.0.0 — المنطقة ٠.', en: '0.0.0.0 — area 0.' }, rfc: 'RFC 5340 §A.3.1' },
          { key: 'sum', name: { ar: 'المجموع', en: 'Checksum' }, bit: 96, bits: 16, meaning: { ar: '0x' + LAB.hx(sum, 4) + ' — على الحزمة كلها (مفيش حقل مصادقة يُستثنى).', en: '0x' + LAB.hx(sum, 4) + ' — over the whole packet (no authentication field to exclude).' }, rfc: 'RFC 5340 §A.3.1' },
          { key: 'inst', name: { ar: 'Instance ID', en: 'Instance ID' }, bit: 112, bits: 16, meaning: { ar: st.instance + ' — بيسمح بأكثر من عملية OSPFv3 على نفس الوصلة، زي VRFs.', en: st.instance + ' — allows several OSPFv3 processes on one link, like VRFs.' }, rfc: 'RFC 5340 §A.3.1' },
          { key: 'iid', name: { ar: 'Interface ID', en: 'Interface ID' }, bit: 128, bits: 32, meaning: { ar: 'صفر — بدل قناع الشبكة: هوية الواجهة مش عنوانها.', en: 'Zero — instead of a network mask: the interface’s identity is not its address.' }, rfc: 'RFC 5340 §A.3.2' },
          { key: 'timers', name: { ar: 'المؤقتات', en: 'Timers' }, bit: 160, bits: 32, meaning: { ar: 'Hello ١٠ ثواني، Dead ٤٠ ثانية، والأولوية ١.', en: 'Hello 10 seconds, dead 40, priority 1.' }, rfc: 'RFC 5340 §A.3.2' }
        ];
        mHdr.set('16');
        mSize.set(String(bytes.length));
        mLsa.set('0x2001');
        mAuth.set('IPsec');
      } else {
        var body2 = [255, 255, 255, 0, 0, 10, 0x02, 1, 0, 0, 0, 40, 10, 0, 0, 1, 10, 0, 0, 2, 10, 0, 0, 2];
        var total2 = 24 + body2.length;
        bytes = [2, 1, (total2 >> 8) & 255, total2 & 255]
          .concat([10, 0, 0, 1], [0, 0, 0, 0], [0, 0], [0, 0], [0, 0, 0, 0, 0, 0, 0, 0])
          .concat(body2);
        var sum2 = LAB.checksum(bytes.slice(0, 16).concat(body2));
        bytes[12] = (sum2 >> 8) & 255; bytes[13] = sum2 & 255;
        fields = [
          { key: 'ver', name: { ar: 'النسخة والنوع', en: 'Version and type' }, bit: 0, bits: 16, meaning: { ar: '٢ = OSPFv2، النوع ١ = Hello.', en: '2 = OSPFv2, type 1 = Hello.' }, rfc: 'RFC 2328 §A.3.1' },
          { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 16, bits: 16, meaning: { ar: total2 + ' بايت — رأس ٢٤ بايت.', en: total2 + ' bytes — a 24-byte header.' }, rfc: 'RFC 2328 §A.3.1' },
          { key: 'rid', name: { ar: 'Router ID', en: 'Router ID' }, bit: 32, bits: 32, meaning: { ar: '10.0.0.1.', en: '10.0.0.1.' }, rfc: 'RFC 2328 §A.3.1' },
          { key: 'area', name: { ar: 'Area ID', en: 'Area ID' }, bit: 64, bits: 32, meaning: { ar: '0.0.0.0.', en: '0.0.0.0.' }, rfc: 'RFC 2328 §A.3.1' },
          { key: 'sum', name: { ar: 'المجموع', en: 'Checksum' }, bit: 96, bits: 16, meaning: { ar: '0x' + LAB.hx(sum2, 4) + ' — ما عدا حقل المصادقة.', en: '0x' + LAB.hx(sum2, 4) + ' — excluding the authentication field.' }, rfc: 'RFC 2328 §A.3.1' },
          { key: 'auth', name: { ar: 'المصادقة', en: 'Authentication' }, bit: 112, bits: 80, meaning: { ar: 'النوع ٠ وحقل ٨ بايت — في v3 اتحوّلوا لـ Instance ID.', en: 'Type 0 plus an 8-byte field — in v3 these became the Instance ID.' }, rfc: 'RFC 2328 §D' },
          { key: 'mask', name: { ar: 'قناع الشبكة', en: 'Network mask' }, bit: 192, bits: 32, meaning: { ar: '255.255.255.0 — في v3 مفيش الحقل ده خالص.', en: '255.255.255.0 — in v3 this field does not exist at all.' }, rfc: 'RFC 2328 §A.3.2' }
        ];
        mHdr.set('24');
        mSize.set(String(bytes.length));
        mLsa.set('1');
        mAuth.set(api.t('في البروتوكول', 'in-protocol'));
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: (st.v3 ? 'OSPFv3' : 'OSPFv2') + ' Hello — ' + bytes.length + ' بايت', en: (st.v3 ? 'OSPFv3' : 'OSPFv2') + ' Hello — ' + bytes.length + ' bytes' } });

      tbl.set([
        { cells: [api.t('الرأس', 'Header'), '24 B', '16 B'], on: true },
        { cells: [api.t('قناع الشبكة في Hello', 'Mask in Hello'), api.t('موجود', 'present'), api.t('اتشال', 'removed')] },
        { cells: [api.t('المصادقة', 'Authentication'), api.t('نوع + ٨ بايت', 'type + 8 bytes'), 'IPsec (AH/ESP)'] },
        { cells: [api.t('نوع الـ LSA', 'LSA type'), '٨ بت (١، ٢، ٣، ٥)', '١٦ بت (0x2001…)'] },
        { cells: [api.t('هوية الوصلة', 'Link identity'), api.t('عنوان IP', 'IP address'), 'Interface ID'] },
        { cells: [api.t('Instance ID', 'Instance ID'), '—', api.t('موجود', 'present')] }
      ]);
      log.clear();
      log.add(api.t('OSPFv' + (st.v3 ? '3' : '2') + ': رأس ' + (st.v3 ? '١٦' : '٢٤') + ' بايت، ' + bytes.length + ' بايت إجمالًا.', 'OSPFv' + (st.v3 ? '3' : '2') + ': ' + (st.v3 ? '16' : '24') + '-byte header, ' + bytes.length + ' bytes total.'), 'send');
      if (st.v3) log.add(api.t('المصادقة بقت شغل IPsec — OSPF نفسه ما بقاش بيتعامل معاها.', 'Authentication is now IPsec’s job — OSPF itself no longer handles it.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> OSPFv3 مش OSPFv2 محشور في IPv6 — ده بروتوكول اتعاد تصميمه: العنوان خرج من البروتوكول (بقى في هيدر IP)، والمصادقة راحت لـ IPsec، والـ LSA بقى ليه نطاق واضح في نوعه. النتيجة إن الراوتر يقدر يشيل نفس الـ link-local على وصلتين من غير مشكلة.',
      '<b>Takeaway:</b> OSPFv3 is not OSPFv2 stuffed into IPv6 — it was redesigned: the address left the protocol (it lives in the IP header), authentication went to IPsec, and the LSA type carries an explicit scope. The result is that a router can carry the same link-local address on two links without trouble.'));
  }
});
