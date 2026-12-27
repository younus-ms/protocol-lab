// ==========================================================================
// المحطة ٥٦ — BGP UPDATE (RFC 4271 §4.3)
// رسالة واحدة بتحمل نوعين من المعلومة: مسارات سقطت (Withdrawn) ومسارات
// جديدة (NLRI) — والمسارات الجديدة بتيجي مع صفاتها (AS_PATH وNEXT_HOP).
// ==========================================================================
LAB.define({
  num: 56, id: 'bgp-update', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h12l-3-3M20 16H8l3 3"/></svg>',
  title: { ar: 'BGP UPDATE: سقوط وإعلان في رسالة', en: 'BGP UPDATE: withdrawals and announcements in one message' },
  subtitle: { ar: 'BGP · الصفات والـ NLRI', en: 'BGP · attributes and NLRI' },
  card: {
    ar: 'المسار مش عنوان وخلاص: معاه AS_PATH بيقول عدّى على إيه، وNEXT_HOP بيقول يروح فين.',
    en: 'A route is not just a prefix: it carries an AS_PATH saying what it crossed and a NEXT_HOP saying where to send.'
  },
  fact: {
    ar: 'رسالة UPDATE (RFC 4271 §4.3) هي اللي بتنقل المسارات. تركيبها: Withdrawn Routes Length (١٦ بت) + قائمة البادئات المسحوبة، ثم Total Path Attribute Length (١٦ بت) + الصفات، ثم NLRI (البادئات المعلنة). البادئة بتترمّز مضغوطة: طول البادئة بالبت (بايت) ثم عدد البايتات الكافية — 192.0.2.0/24 = 18 C0 00 02، و10.0.0.0/8 = 08 0A. الصفات الأساسية: ORIGIN (النوع ١ — ٠ IGP، ١ EGP، ٢ INCOMPLETE)، AS_PATH (٢ — سلسلة أرقام AS؛ وفي eBGP الرقم بيتضاف في الأول)، NEXT_HOP (٣)، MULTI_EXIT_DISC أو MED (٤ — نصيحة للـ AS الجار بس)، LOCAL_PREF (٥ — جوّه الـ AS بس، مش بيطلع برّه)، ATOMIC_AGGREGATE (٦)، AGGREGATOR (٧)، COMMUNITIES (٨). كل صفة ليها Flags: Optional (O)، Transitive (T)، Partial (P)، Extended Length (E). القاعدة الحاسمة: لو صفة Optional وغير Transitive وواحد ما فهمهاش، بيتجاهلها؛ ولو Transitive وما فهمهاش، لازم يبعتها زي ما هي. وAS_PATH هو اللي بيمنع الحلقات: لو الراوتر شاف رقم AS بتاعه في المسار بيرفض الإعلان.',
    en: 'The UPDATE message (RFC 4271 §4.3) carries routes. Its shape: Withdrawn Routes Length (16 bits) plus the withdrawn prefixes, then Total Path Attribute Length (16 bits) plus the attributes, then the NLRI (announced prefixes). A prefix is encoded compactly: a length byte in bits then just enough bytes — 192.0.2.0/24 is 18 C0 00 02 and 10.0.0.0/8 is 08 0A. The core attributes: ORIGIN (type 1 — 0 IGP, 1 EGP, 2 INCOMPLETE), AS_PATH (2 — the list of AS numbers, with the local AS prepended on eBGP), NEXT_HOP (3), MULTI_EXIT_DISC or MED (4 — a hint to the neighbouring AS only), LOCAL_PREF (5 — inside the AS only, never advertised out), ATOMIC_AGGREGATE (6), AGGREGATOR (7), COMMUNITIES (8). Each attribute has flags: Optional (O), Transitive (T), Partial (P), Extended Length (E). The decisive rule: an optional non-transitive attribute that a router does not understand is ignored; a transitive one it does not understand must still be passed on unchanged. And AS_PATH is what prevents loops: a router that finds its own AS number in the path rejects the announcement.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شيل NEXT_HOP وشوف البايتات بتقصر والمسارات بتبقى غير قابلة للاستخدام. بعد كده بدّل بين eBGP وiBGP وشوف AS_PATH: في الأول بيتضاف رقمك، وفي التاني بيفضل فاضي — وده بالظبط اللي بيحتاج full mesh أو route reflector.',
    en: '<b>Try this:</b> drop NEXT_HOP and watch the bytes shrink while the route becomes unusable. Then switch between eBGP and iBGP and watch AS_PATH: your own AS gets prepended in the first and stays empty in the second — exactly what forces a full mesh or a route reflector.'
  },
  rfcLabel: 'RFC 4271 §4.3',
  sourceLabel: 'RFC 4271 §4.3 (UPDATE), §5 (path attributes), §5.1.2 (AS_PATH), RFC 1997 (communities)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4271.html#section-4.3',

  init: function (api) {
    var st = { ebgp: true, nextHop: true, med: false, withdraw: false };

    var wireBody = api.card('wire', { ar: 'رسالة UPDATE على السلك', en: 'The UPDATE message on the wire' }, 'RFC 4271 §4.3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الصفات بالترتيب', en: 'The attributes in order' }, 'RFC 4271 §5');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الصفة', en: 'Attribute' }, { ar: 'النوع', en: 'Type' }, { ar: 'Flags', en: 'Flags' }, { ar: 'القيمة', en: 'Value' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mAttrs = api.metric({ label: { ar: 'صفات', en: 'Attributes' } });
    var mAsPath = api.metric({ label: { ar: 'AS_PATH', en: 'AS_PATH' } });
    var mPrefix = api.metric({ label: { ar: 'NLRI', en: 'NLRI' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'جلسة eBGP', en: 'eBGP session' }, value: true,
      onLabel: { ar: 'eBGP', en: 'eBGP' }, offLabel: { ar: 'iBGP', en: 'iBGP' },
      onchange: function (v) { st.ebgp = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'NEXT_HOP', en: 'NEXT_HOP' }, value: true,
      onLabel: { ar: 'موجودة', en: 'present' }, offLabel: { ar: 'غايبة', en: 'absent' },
      onchange: function (v) { st.nextHop = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'MED', en: 'MED' }, value: false,
      onLabel: { ar: 'موجودة', en: 'present' }, offLabel: { ar: 'غايبة', en: 'absent' },
      onchange: function (v) { st.med = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'فيه مسار مسحوب', en: 'A withdrawn route' }, value: false,
      onLabel: { ar: 'فيه', en: 'yes' }, offLabel: { ar: 'مفيش', en: 'no' },
      onchange: function (v) { st.withdraw = v; build(); }
    });

    function attr(flags, type, value) {
      return [flags, type, value.length].concat(value);
    }
    function prefix(p) {
      // p = { len, bytes }
      return [p.len].concat(p.bytes);
    }

    function build() {
      var marker = [];
      for (var i = 0; i < 16; i++) marker.push(0xff);
      var withdrawn = st.withdraw ? prefix({ len: 24, bytes: [203, 0, 113] }) : [];
      var attrs = [];
      // ORIGIN: well-known transitive (0x40)، النوع ١، القيمة ٠ = IGP
      attrs = attrs.concat(attr(0x40, 1, [0]));
      // AS_PATH: eBGP => sequence بـ AS 64512؛ iBGP => فاضي
      var asPath = st.ebgp ? [2, 2, 0xfc, 0x00] : [];
      attrs = attrs.concat(attr(0x40, 2, asPath.length ? [2, asPath.length].concat(asPath) : []));
      // NEXT_HOP: optional transitive (0x40) نوع ٣
      if (st.nextHop) attrs = attrs.concat(attr(0x40, 3, [192, 0, 2, 1]));
      // MED: optional non-transitive (0x80) نوع ٤
      if (st.med) attrs = attrs.concat(attr(0x80, 4, [0, 0, 0, 100]));
      var nlri = prefix({ len: 24, bytes: [192, 0, 2] });
      var body = [(withdrawn.length >> 8) & 255, withdrawn.length & 255]
        .concat(withdrawn)
        .concat([(attrs.length >> 8) & 255, attrs.length & 255])
        .concat(attrs, nlri);
      var total = 19 + body.length;
      var msg = marker.concat([(total >> 8) & 255, total & 255, 2], body);
      var offW = 19, offA = offW + 2 + withdrawn.length;
      var offNlri = offA + 2 + attrs.length;

      wire.set({ bytes: msg, fields: [
        { key: 'hdr', name: { ar: 'الرأس', en: 'Header' }, bit: 0, bits: 152,
          meaning: { ar: 'Marker 0xFF×16، الطول ' + total + '، النوع ٢ = UPDATE.', en: 'Marker 0xFF×16, length ' + total + ', type 2 = UPDATE.' }, rfc: 'RFC 4271 §4.1' },
        { key: 'wlen', name: { ar: 'طول المسحوبات', en: 'Withdrawn length' }, bit: offW * 8, bits: 16,
          meaning: { ar: withdrawn.length + ' بايت — ' + (st.withdraw ? 'فيه مسار مسحوب.' : 'مفيش مسحوبات.'), en: withdrawn.length + ' bytes — ' + (st.withdraw ? 'one route withdrawn.' : 'nothing withdrawn.') }, rfc: 'RFC 4271 §4.3' },
        { key: 'w', name: { ar: 'المسحوبات', en: 'Withdrawn routes' }, bit: (offW + 2) * 8, bits: withdrawn.length * 8,
          meaning: { ar: '203.0.113.0/24 — بادئة مضغوطة: ١٨ ثم ٣ بايتات.', en: '203.0.113.0/24 — a compact prefix: 0x18 then three bytes.' }, rfc: 'RFC 4271 §4.3' },
        { key: 'alen', name: { ar: 'طول الصفات', en: 'Attribute length' }, bit: offA * 8, bits: 16,
          meaning: { ar: attrs.length + ' بايت.', en: attrs.length + ' bytes.' }, rfc: 'RFC 4271 §4.3' },
        { key: 'origin', name: { ar: 'ORIGIN', en: 'ORIGIN' }, bit: (offA + 2) * 8, bits: 32,
          meaning: { ar: 'flags 0x40 (transitive)، القيمة ٠ = IGP.', en: 'Flags 0x40 (transitive), value 0 = IGP.' }, rfc: 'RFC 4271 §5.1.1' },
        { key: 'aspath', name: { ar: 'AS_PATH', en: 'AS_PATH' }, bit: (offA + 6) * 8, bits: (4 + 2 + asPath.length) * 8,
          meaning: { ar: st.ebgp ? 'AS_SEQUENCE فيه 64512 — رقمنا اتضاف في الأول.' : 'فاضي في iBGP: الرقم ما بيتضافش جوه نفس الـ AS.', en: st.ebgp ? 'An AS_SEQUENCE holding 64512 — our own AS prepended.' : 'Empty in iBGP: the AS number is not prepended inside the same AS.' }, rfc: 'RFC 4271 §5.1.2' },
        { key: 'nh', name: { ar: 'NEXT_HOP', en: 'NEXT_HOP' }, bit: (offA + 12 + asPath.length) * 8, bits: st.nextHop ? 32 : 0,
          meaning: { ar: st.nextHop ? '192.0.2.1 — العنوان اللي بيتبعت له الحزم.' : 'غايبة: المسار مش قابل للاستخدام، ومش هيتحسب في الجدول.', en: st.nextHop ? '192.0.2.1 — where packets for the prefix go.' : 'Absent: the route is unusable and will not enter the table.' }, rfc: 'RFC 4271 §5.1.3' },
        { key: 'med', name: { ar: 'MED', en: 'MED' }, bit: (offA + 12 + asPath.length + (st.nextHop ? 8 : 0)) * 8, bits: st.med ? 32 : 0,
          meaning: { ar: 'optional غير transitive (0x80): نصيحة للجار بس، وما بينتقلش لأبعد منه.', en: 'Optional non-transitive (0x80): a hint to the neighbour only, not carried further.' }, rfc: 'RFC 4271 §5.1.4' },
        { key: 'nlri', name: { ar: 'NLRI', en: 'NLRI' }, bit: offNlri * 8, bits: (msg.length - offNlri) * 8,
          meaning: { ar: '192.0.2.0/24 — نفس ترميز البادئة: ١٨ C0 00 02.', en: '192.0.2.0/24 — the same prefix encoding: 0x18 C0 00 02.' }, rfc: 'RFC 4271 §4.3' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'BGP UPDATE — ' + msg.length + ' بايت', en: 'BGP UPDATE — ' + msg.length + ' bytes' } });

      var rows = [
        { cells: ['ORIGIN', '1', '0x40', 'IGP'] },
        { cells: ['AS_PATH', '2', '0x40', st.ebgp ? '64512' : api.t('فاضي', 'empty')], on: true },
        { cells: ['NEXT_HOP', '3', '0x40', st.nextHop ? '192.0.2.1' : api.t('غايبة', 'absent')] }
      ];
      if (st.med) rows.push({ cells: ['MED', '4', '0x80', '100'] });
      tbl.set(rows);
      mSize.set(String(msg.length));
      mAttrs.set(String(rows.length));
      mAsPath.set(st.ebgp ? '64512' : '—');
      mPrefix.set('192.0.2.0/24');
      log.clear();
      log.add(api.t('UPDATE: ' + (st.withdraw ? 'سحب 203.0.113.0/24، ' : '') + 'إعلان 192.0.2.0/24 · ' + msg.length + ' بايت', 'UPDATE: ' + (st.withdraw ? 'withdraw 203.0.113.0/24, ' : '') + 'announce 192.0.2.0/24 · ' + msg.length + ' bytes'), 'send');
      if (!st.nextHop) log.add(api.t('بلا NEXT_HOP: المسار مش هيدخل الجدول — الجار مش عارف يبعت فين.', 'No NEXT_HOP: the route will not enter the table — the peer has nowhere to send.'), 'err');
      if (st.ebgp) log.add(api.t('eBGP: رقم AS بتاعنا اتضاف للمسار، والجار بيرفضه لو شافه تاني — كده الحلقة مستحيلة.', 'eBGP: our AS was prepended, and a peer seeing it again rejects it — so loops cannot form.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> رسالة UPDATE واحدة بتحمل السقوط والإعلان، والصفات هي اللي بتحمل المعنى: AS_PATH بيمنع الحلقات، NEXT_HOP بيقول فين الخطوة الجاية، وMED نصيحة للجار بس. والبادئة بتترمّز بعدد البتات مش بأربع بايتات — عشان ٢٠٠ ألف مسار يمشوا في جدول صغير.',
      '<b>Takeaway:</b> One UPDATE carries both withdrawals and announcements, and the attributes carry the meaning: AS_PATH prevents loops, NEXT_HOP says where the next step is, and MED is a hint to the neighbour only. Prefixes encode their length in bits rather than four bytes — which is how 200,000 routes fit in a small table.'));
  }
});
