// ==========================================================================
// المحطة ٩٥ — وسم VLAN (IEEE 802.1Q §9.6)
// ٤ بايت بتتحشر بعد عنوان المرسل: TPID وPCP وDEI وVID.
// الـ VID هو اللي بيفصل الشبكات على نفس الكابل، والـ PCP هو اللي بيرتب الأولويات.
// ==========================================================================
LAB.define({
  num: 95, id: 'vlan', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="2" y="8" width="20" height="8" rx="2"/><path d="M8 8v8M12 8v8M16 8v8"/><path d="M6 4h12"/></svg>',
  title: { ar: 'وسم VLAN: ٤ بايت بتفصل الشبكات', en: 'The VLAN tag: 4 bytes that split a network' },
  subtitle: { ar: 'IEEE 802.1Q · الوسم والأولوية', en: 'IEEE 802.1Q · tag and priority' },
  card: {
    ar: '٤ بايت بين العنوانين والنوع: ٣ بت أولوية، ١ بت لعلامة الحذف، و١٢ بت رقم الشبكة — لحد ٤٠٩٤ شبكة على نفس السلك.',
    en: 'Four bytes between the addresses and the type: 3 bits of priority, 1 drop-eligible bit, and 12 bits of network id — up to 4094 networks on one wire.'
  },
  fact: {
    ar: 'وسم VLAN (IEEE 802.1Q-2018 §9.6) بيتحشر بعد عنوان المرسل وقبل EtherType: (١) TPID بايتان = 0x8100 — بيقول «اللي جاي وسم، مش EtherType». (٢) PCP (٣ بت) — أولوية من ٠ لـ٧، والـ ٧ هي الأعلى (صوت وتحكم)، والـ ٠ هي الافتراضية (best effort). (٣) DEI (بت واحد) — لو ١، الإطار أول واحد يترمي لما الشبكة تزدحم. (٤) VID (١٢ بت) — رقم الشبكة من ١ لـ ٤٠٩٤. القيم ٠ و٤٠٩٥ محجوزة، فالعدد الفعلي ٤٠٩٤. الـ EtherType الحقيقي بيتنقل بعد الوسم زي ما هو (0x0800 لـ IPv4). على الوصلة trunk الإطارات كلها موسومة، وعلى وصلة access الوسم بيتشال قبل ما يروح للجهاز (untagged). وفيه QinQ (802.1ad): وسم خارجي بـ TPID = 0x88A8 ووسم داخلي 0x8100، فمزوّد الخدمة بيحط وسمه فوق وسم العميل — ٤٠٩٤ × ٤٠٩٤ شبكة. الوسم بيزوّد الإطار ٤ بايت، فالـ MTU الفعلي على الوصلة الموسومة ١٥٠٠ للحمولة بس، وده اللي بيعمل مشاكل مع إطارات ١٥١٨ جاهزة. والـ PCP بيشتغل مع 802.1p: ٨ مستويات أولوية، والـ switches بتصطف الإطارات في ٨ طوابير.',
    en: 'A VLAN tag (IEEE 802.1Q-2018 §9.6) is inserted after the source address and before the EtherType: (1) A 2-byte TPID of 0x8100 — it says a tag follows, not an EtherType. (2) PCP (3 bits) — priority 0 to 7, where 7 is highest (voice and control) and 0 is default best effort. (3) DEI (1 bit) — when set, the frame is first to drop under congestion. (4) VID (12 bits) — the network id from 1 to 4094. Values 0 and 4095 are reserved, so 4094 usable. The real EtherType then follows the tag unchanged (0x0800 for IPv4). On a trunk every frame is tagged; on an access port the tag is stripped before the frame reaches the device. QinQ (802.1ad) stacks an outer tag with TPID 0x88A8 over an inner 0x8100 tag, so a provider can carry its own tag above the customer one — 4094 × 4094 networks. The tag adds 4 bytes, so a tagged link carries 1500 bytes of payload, which is where pre-built 1518-byte frames cause trouble. PCP works with 802.1p: eight priority levels, and switches keep eight queues.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الـ VID وشوف البايتات بتتغيّر — القيمة ١٢ بت بتقعد في نص البايت التالت. بعد كده فعّل QinQ: بقى في وسمين، والخارجي بـ 0x88A8.',
    en: '<b>Try this:</b> change the VID and watch the bytes move — the 12-bit value straddles the middle of the third byte. Then turn on QinQ: two tags now, the outer one with 0x88A8.'
  },
  rfcLabel: 'IEEE 802.1Q §9.6',
  sourceLabel: 'IEEE 802.1Q-2018 §9.6 (tag format), §6.9.3 (PCP), IEEE 802.1ad (QinQ), RFC 7042 §2.1.4 (EtherTypes 0x8100 and 0x88A8)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7042.html#section-2.1.4',

  init: function (api) {
    var st = { vid: 42, pcp: 0, dei: false, qinq: false };

    var wireBody = api.card('wire', { ar: 'الإطار الموسوم', en: 'The tagged frame' }, 'IEEE 802.1Q §9.6');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'مستويات الأولوية', en: 'Priority levels' }, 'IEEE 802.1Q §6.9.3');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'PCP', en: 'PCP' }, { ar: 'الاستخدام المعتاد', en: 'Typical use' }, { ar: 'الطابور', en: 'Queue' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mVid = api.metric({ label: { ar: 'VID', en: 'VID' } });
    var mSize = api.metric({ label: { ar: 'الوسم', en: 'Tag size' }, unit: 'B' });
    var mPcp = api.metric({ label: { ar: 'PCP', en: 'PCP' } });
    var mMax = api.metric({ label: { ar: 'أقصى شبكات', en: 'Max VLANs' } });

    api.ui.slider(api.panel, {
      label: { ar: 'VID', en: 'VID' }, min: 1, max: 4094, step: 1, value: 42,
      oninput: function (v) { st.vid = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'الأولوية PCP', en: 'Priority PCP' }, min: 0, max: 7, step: 1, value: 0,
      oninput: function (v) { st.pcp = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'DEI', en: 'DEI' }, value: false,
      onLabel: { ar: 'يترمي الأول', en: 'drop first' }, offLabel: { ar: 'عادي', en: 'normal' },
      onchange: function (v) { st.dei = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'QinQ (وسمين)', en: 'QinQ (two tags)' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { st.qinq = v; build(); }
    });

    function mac(s) { return s.split(':').map(function (x) { return parseInt(x, 16); }); }

    function tag(tpid, pcp, dei, vid) {
      // TCI = PCP(3) | DEI(1) | VID(12)  → بايتان
      var tci = ((pcp & 7) << 13) | ((dei ? 1 : 0) << 12) | (vid & 0x0FFF);
      return [(tpid >> 8) & 255, tpid & 255, (tci >> 8) & 255, tci & 255];
    }

    var PCP_ROWS = [
      ['7', 'تحكم الشبكة (STP، LLDP)', 'الأعلى'],
      ['6', 'صوت تفاعلي (RTP)', 'عالية'],
      ['5', 'فيديو', 'عالية'],
      ['4', 'مكالمات مُدارَة (call signalling)', 'متوسطة'],
      ['3', 'إشارة تحكم', 'متوسطة'],
      ['2', 'بيانات مهمة', 'منخفضة'],
      ['1', 'خلفية (backup)', 'منخفضة'],
      ['0', 'best effort (الافتراضي)', 'الأدنى']
    ];

    function build() {
      var ipv4 = [0x45, 0x00, 0x00, 0x28, 0x1C, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 0, 0, 5, 93, 184, 216, 34,
        0xD4, 0x31, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00];
      var body = mac('02:42:0a:00:00:09').concat(mac('02:42:0a:00:00:05'));
      var offTag1 = body.length;
      var t1 = tag(0x8100, st.pcp, st.dei, st.vid);
      var offTag2 = -1, t2 = [];
      if (st.qinq) {
        offTag2 = body.length;
        t2 = tag(0x88a8, st.pcp, st.dei, 100);      // وسم المزوّد
      }
      var frame = body.concat(st.qinq ? t2 : []).concat(t1).concat([0x08, 0x00]).concat(ipv4);
      var tagBytes = st.qinq ? 8 : 4;

      var fields = [
        { key: 'dst', name: { ar: 'الوجهة', en: 'Destination' }, bit: 0, bits: 48, value: '02:42:0a:00:00:09', showDec: false, meaning: { ar: 'عنوان MAC للمستقبل — الوسم بييجي بعده.', en: 'The receiver MAC — the tag comes after it.' }, rfc: 'IEEE 802.3 §4.1.1' },
        { key: 'src', name: { ar: 'المرسل', en: 'Source' }, bit: 48, bits: 48, value: '02:42:0a:00:00:05', showDec: false, meaning: { ar: 'عنوان المرسل — والوسم بيتحشر بعده على طول، قبل النوع.', en: 'The sender MAC — and the tag is inserted right after it, before the type.' }, rfc: 'IEEE 802.3 §4.1.1' }
      ];
      if (st.qinq) {
        fields.push({ key: 'otpid', name: { ar: 'TPID الخارجي', en: 'Outer TPID' }, bit: offTag2 * 8, bits: 16, value: '0x88A8', meaning: { ar: '0x88A8 = وسم المزوّد (802.1ad). العميل مش شايفه، والمزوّد بيستخدمه لتقسيم شبكته.', en: '0x88A8 = the provider tag (802.1ad). The customer never sees it; the provider uses it to slice its own network.' }, rfc: 'RFC 7042 §2.1.4' });
        fields.push({ key: 'otci', name: { ar: 'TCI الخارجي', en: 'Outer TCI' }, bit: offTag2 * 8 + 16, bits: 16, meaning: { ar: 'PCP = ' + st.pcp + ' · DEI = ' + (st.dei ? 1 : 0) + ' · VID = 100 — شبكة المزوّد.', en: 'PCP = ' + st.pcp + ' · DEI = ' + (st.dei ? 1 : 0) + ' · VID = 100 — the provider network.' }, rfc: 'IEEE 802.1Q §9.6' });
      }
      fields.push({ key: 'tpid', name: { ar: 'TPID', en: 'TPID' }, bit: offTag1 * 8, bits: 16, value: '0x8100', meaning: { ar: '0x8100 = «اللي جاي وسم». الـ EtherType الحقيقي بيتأجل لبعد الوسم.', en: '0x8100 = a tag follows. The real EtherType waits until after the tag.' }, rfc: 'RFC 7042 §2.1.4' });
      fields.push({ key: 'pcp', name: { ar: 'PCP', en: 'PCP' }, bit: offTag1 * 8 + 16, bits: 3, value: String(st.pcp), meaning: { ar: 'أولوية ' + st.pcp + ' من ٨ — الـ switch بيحطها في طابور ' + st.pcp + '، فالإطار بيروح قبل أو بعد حسب الرقم ده.', en: 'Priority ' + st.pcp + ' of eight — the switch queues it as ' + st.pcp + ', so it goes before or after other traffic by this number.' }, rfc: 'IEEE 802.1Q §6.9.3' });
      fields.push({ key: 'dei', name: { ar: 'DEI', en: 'DEI' }, bit: offTag1 * 8 + 19, bits: 1, value: st.dei ? '1' : '0', meaning: { ar: st.dei ? '١ = أول إطار يترمي لو الطابور اتملى.' : '٠ = إطار عادي، مش مرشّح للرمي.', en: st.dei ? '1 = first to drop when the queue fills.' : '0 = ordinary frame, not a drop candidate.' }, rfc: 'IEEE 802.1Q §6.9.3' });
      fields.push({ key: 'vid', name: { ar: 'VID', en: 'VID' }, bit: offTag1 * 8 + 20, bits: 12, value: String(st.vid), meaning: { ar: 'شبكة ' + st.vid + ' — الإطار ده مش هيعدّي لبورت في شبكة تانية إلا لو البورت في الاتنين (trunk).', en: 'Network ' + st.vid + ' — this frame will not cross into another VLAN port unless that port carries both (a trunk).' }, rfc: 'IEEE 802.1Q §9.6' });
      fields.push({ key: 'type', name: { ar: 'EtherType', en: 'EtherType' }, bit: (offTag1 + tagBytes) * 8, bits: 16, value: '0x0800', meaning: { ar: '0x0800 = IPv4 — النوع الحقيقي بعد الوسم، مش قبله.', en: '0x0800 = IPv4 — the real type after the tag, not before it.' }, rfc: 'RFC 894 §3' });
      fields.push({ key: 'pl', name: { ar: 'الحمولة', en: 'Payload' }, bit: (offTag1 + tagBytes + 2) * 8, bits: ipv4.length * 8, meaning: { ar: '٤٠ بايت IPv4+TCP — الوسم زوّد الإطار ٤ بايت، فالحمولة المتاحة على الوصلة قلت ٤.', en: '40 bytes of IPv4+TCP — the tag added 4 bytes, so the payload a link can carry drops by 4.' }, rfc: 'IEEE 802.1Q §9.6' });

      wire.set({ bytes: frame, fields: fields, bitWords: 4,
        title: { ar: 'إطار موسوم — VID ' + st.vid + ' · PCP ' + st.pcp + ' · ' + frame.length + ' بايت', en: 'Tagged frame — VID ' + st.vid + ' · PCP ' + st.pcp + ' · ' + frame.length + ' bytes' } });

      tbl.set(PCP_ROWS.map(function (r, i) { return { cells: r, on: i === (7 - st.pcp) }; }));

      mVid.set(String(st.vid));
      mSize.set(String(tagBytes));
      mPcp.set(String(st.pcp));
      mMax.set(st.qinq ? '4094 × 4094' : '4094');

      log.clear();
      log.add(api.t('وسم ' + (st.qinq ? 'مزدوج' : 'واحد') + ' · VID ' + st.vid + ' · PCP ' + st.pcp + (st.dei ? ' · DEI 1' : ''), (st.qinq ? 'Double tag' : 'Single tag') + ' · VID ' + st.vid + ' · PCP ' + st.pcp + (st.dei ? ' · DEI 1' : '')), 'send');
      if (st.pcp >= 5) log.add(api.t('أولوية عالية: الإطار ده بيسبق بيانات best effort في طوابير الـ switch — ده اللي بيخلي الصوت ما يتقطّعش.', 'High priority: this frame overtakes best-effort traffic in switch queues — which is what keeps voice from breaking up.'), 'ok');
      if (st.vid === 1) log.add(api.t('VID = 1 هو الافتراضي في معظم الـ switches — ومش فكرة حلوة إنك تسيب كل حاجة عليه، لأنه بيخلط الإدارة مع المستخدمين.', 'VID 1 is the default on most switches — and leaving everything on it is a bad idea, because it mixes management with users.'), 'warn');
      if (st.qinq) log.add(api.t('QinQ: وسم 0x88A8 للمزوّد فوق وسم 0x8100 للعميل — العميل بيحتفظ بشبكته والمزوّد بيقسّم شبكته براحته.', 'QinQ: the provider 0x88A8 tag rides above the customer 0x8100 tag — the customer keeps their VLANs and the provider slices its own.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ٤ بايت بس بتديك ٤٠٩٤ شبكة معزولة على نفس السلك، و٨ مستويات أولوية. الـ VID بيفصل، والـ PCP بيرتّب، والـ DEI بيقول مين يترمي الأول — والتلاتة في نفس الوسم.',
      '<b>Takeaway:</b> Four bytes give you 4094 isolated networks on one wire and eight priority levels. The VID separates, the PCP orders, and the DEI says who drops first — all in one tag.'));
  }
});
