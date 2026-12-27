// ==========================================================================
// المحطة ٩٤ — رأس IPv6 ورؤوس الامتداد (RFC 8200 §3، §4)
// الرأس ثابت ٤٠ بايت ومفيش فيه checksum ولا خيارات — الخيارات بقت سلسلة
// رؤوس امتداد، وNext Header هو اللي بيمشي في السلسلة دي.
// ==========================================================================
LAB.define({
  num: 94, id: 'ipv6', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="4" width="18" height="5" rx="1"/><rect x="3" y="11" width="11" height="4" rx="1"/><rect x="3" y="17" width="14" height="4" rx="1"/></svg>',
  title: { ar: 'IPv6: رأس ثابت وسلسلة امتدادات', en: 'IPv6: a fixed header and a chain of extensions' },
  subtitle: { ar: 'IPv6 · الرأس والـ Next Header', en: 'IPv6 · header and next header' },
  card: {
    ar: '٤٠ بايت بس، بدون checksum وبدون خيارات. كل حاجة زيادة بقت رأس امتداد في سلسلة، والراوتر بيقرأ اللي يخصه بس.',
    en: 'Just 40 bytes, no checksum and no options. Everything extra became an extension header in a chain, and a router reads only what concerns it.'
  },
  fact: {
    ar: 'رأس IPv6 (RFC 8200 §3) ثابت ٤٠ بايت بالظبط: (١) Version (٤ بت) = 6. (٢) Traffic Class (٨ بت) — نفس فكرة DSCP/ECN. (٣) Flow Label (٢٠ بت) — بيعرّف تدفق عشان الراوترز تعامله بنفس الطريقة من غير ما تفتح الترويسات الداخلية. (٤) Payload Length (١٦ بت) — طول اللي بعد الرأس بس، ورأس الامتداد داخل في الطول ده. (٥) Next Header (٨ بت) — نفس أرقام بروتوكولات IPv4 (6 = TCP، 17 = UDP، 58 = ICMPv6) بالإضافة لأرقام رؤوس الامتداد (0 = Hop-by-Hop، 43 = Routing، 44 = Fragment، 50 = ESP، 51 = AH، 60 = Destination Options). (٦) Hop Limit (٨ بت) — نفس وظيفة الـ TTL. (٧ و٨) Source وDestination، كل واحد ١٢٨ بت. اللي اتشال من IPv4: الـ checksum (الطبقات اللي فوق بتتحقق)، وخيارات الرأس (بقت امتدادات)، وتفتيت الراوترز (بقى على المرسل). السلسلة: كل رأس امتداد بيبدأ بـ Next Header (بايت) وHdr Ext Len (بايت)، فالراوتر بيمشي في السلسلة لحد ما يوصل للي يخصه أو يلاقي TCP/UDP. الترتيب الموصى به (§4.1): IPv6 → Hop-by-Hop → Destination Options (للراوترز) → Routing → Fragment → AH → ESP → Destination Options (للمستقبل) → الطبقة العليا. وكل راوتر لازم يقرأ Hop-by-Hop فقط، والباقي بيتخطاه. وده اللي بيخلي التوجيه أسرع من IPv4.',
    en: 'The IPv6 header (RFC 8200 §3) is exactly 40 bytes: (1) Version (4 bits) = 6. (2) Traffic Class (8 bits) — the DSCP/ECN idea. (3) Flow Label (20 bits) — names a flow so routers treat it the same way without opening inner headers. (4) Payload Length (16 bits) — the length of everything after the header, extension headers included. (5) Next Header (8 bits) — the same protocol numbers as IPv4 (6 = TCP, 17 = UDP, 58 = ICMPv6) plus the extension numbers (0 = Hop-by-Hop, 43 = Routing, 44 = Fragment, 50 = ESP, 51 = AH, 60 = Destination Options). (6) Hop Limit (8 bits) — the TTL job. (7 and 8) Source and Destination, 128 bits each. What left IPv4: the checksum (upper layers verify), header options (now extensions), and router fragmentation (now the sender). The chain: every extension header starts with Next Header (one byte) and Hdr Ext Len (one byte), so a router walks the chain until it reaches what concerns it or finds TCP/UDP. Recommended order (§4.1): IPv6 → Hop-by-Hop → Destination Options (for routers) → Routing → Fragment → AH → ESP → Destination Options (for the destination) → upper layer. Every router must read only Hop-by-Hop and skip the rest — which is what makes forwarding faster than IPv4.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل سلسلة الامتدادات بين «مفيش» و«Hop-by-Hop + Fragment» وشوف الـ Next Header بيتغيّر إزاي في كل رأس. لاحظ إن الرأس ثابت ٤٠ بايت في كل الحالات — الطول الزيادة في الحمولة.',
    en: '<b>Try this:</b> switch the extension chain between none and Hop-by-Hop plus Fragment and watch Next Header change in each header. Notice the main header stays 40 bytes every time — the extra length lives in the payload.'
  },
  rfcLabel: 'RFC 8200 §3',
  sourceLabel: 'RFC 8200 §3 (header), §4.1 (extension order), §4.3 (Hop-by-Hop), §4.5 (Fragment), §4.6 (Destination Options), RFC 8201 (PMTUD for IPv6), IANA protocol numbers',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8200.html#section-3',

  init: function (api) {
    var st = { chain: 'none', hop: 64 };

    var wireBody = api.card('wire', { ar: 'الحزمة على السلك', en: 'The packet on the wire' }, 'RFC 8200 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'سلسلة الرؤوس', en: 'The header chain' }, 'RFC 8200 §4.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الرأس', en: 'Header' }, { ar: 'Next Header', en: 'Next header' }, { ar: 'الحجم', en: 'Size' }, { ar: 'مين بيقرأه', en: 'Who reads it' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الرأس الأساسي', en: 'Main header' }, unit: 'B' });
    var mExt = api.metric({ label: { ar: 'الامتدادات', en: 'Extensions' }, unit: 'B' });
    var mHops = api.metric({ label: { ar: 'Hop Limit', en: 'Hop limit' } });
    var mAddr = api.metric({ label: { ar: 'طول العنوان', en: 'Address bits' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'سلسلة الامتدادات', en: 'Extension chain' }, value: 'none',
      options: [{ value: 'none', label: { ar: 'مفيش', en: 'none' } },
                { value: 'hbh', label: { ar: 'Hop-by-Hop', en: 'Hop-by-Hop' } },
                { value: 'frag', label: { ar: 'Hop-by-Hop + Fragment', en: 'Hop-by-Hop + Fragment' } }],
      onchange: function (v) { st.chain = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'Hop Limit', en: 'Hop limit' }, min: 1, max: 255, step: 1, value: 64,
      oninput: function (v) { st.hop = v; build(); }
    });

    function hex16(a) { return a; }
    function addr(list) { return list; }
    function u16(v) { return [(v >> 8) & 255, v & 255]; }

    // عناوين: 2001:db8::1 و 2001:db8::2 (نطاق التوثيق من RFC 3849)
    var SRC = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    var DST = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    function build() {
      var payload = [0xD4, 0x31, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00];
      var rows = [];
      var nextAfterMain = 6;           // TCP لو مفيش امتدادات
      var ext = [];

      if (st.chain === 'hbh' || st.chain === 'frag') {
        // Hop-by-Hop: Next Header = 6 (أو 44 لو في Fragment بعده)، Hdr Ext Len = 0 (٨ بايت)
        var afterHbh = st.chain === 'frag' ? 44 : 6;
        var pad = [0x01, 0x04, 0x00, 0x00, 0x00, 0x00];   // PadN للتوضيح
        ext = ext.concat([afterHbh, 0]).concat(pad);
        rows.push({ cells: ['Hop-by-Hop Options', '6 / 44', '8 B', 'كل راوتر في الطريق'], on: true });
        nextAfterMain = 0;
      }
      if (st.chain === 'frag') {
        // Fragment header: Next Header = 6، Reserved، Fragment Offset + M، Identification
        ext = ext.concat([6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        rows.push({ cells: ['Fragment', '6 (TCP)', '8 B', 'المستقبل بس'] });
      }
      rows.push({ cells: ['TCP', '— (آخر رأس)', '20 B', 'المستقبل'] });

      var payloadLen = ext.length + payload.length;
      var h = [0x60, 0x00, 0x00, 0x00]
        .concat(u16(payloadLen))
        .concat([nextAfterMain, st.hop])
        .concat(addr(SRC)).concat(addr(DST));
      var bytes = h.concat(ext).concat(payload);
      tbl.set(rows);

      var mainBits = 320;
      var fields = [
        { key: 'ver', name: { ar: 'Version', en: 'Version' }, bit: 0, bits: 4, value: '6', meaning: { ar: '6 — وخلاص. IPv6 مش بيحتفظ برقم إصدار قديم.', en: '6 — and that is it. IPv6 carries no old version number.' }, rfc: 'RFC 8200 §3' },
        { key: 'tc', name: { ar: 'Traffic Class', en: 'Traffic class' }, bit: 4, bits: 8, meaning: { ar: '0x00 — نفس DSCP/ECN بتاع IPv4، فسياسات الأولوية بتشتغل زي ما هي.', en: '0x00 — the same DSCP/ECN as IPv4, so priority policy carries over.' }, rfc: 'RFC 8200 §3' },
        { key: 'fl', name: { ar: 'Flow Label', en: 'Flow label' }, bit: 12, bits: 20, meaning: { ar: 'صفر = مش محدد. لو محدد، الراوترز بتعامله كتدفق واحد وده بيوفر فتح الترويسات.', en: 'Zero = unset. When set, routers treat it as one flow and skip opening inner headers.' }, rfc: 'RFC 8200 §3' },
        { key: 'pl', name: { ar: 'Payload Length', en: 'Payload length' }, bit: 32, bits: 16, meaning: { ar: payloadLen + ' بايت — كل اللي بعد الرأس الأساسي، والامتدادات داخلة في الرقم ده.', en: payloadLen + ' bytes — everything after the main header, extensions included.' }, rfc: 'RFC 8200 §3' },
        { key: 'nh', name: { ar: 'Next Header', en: 'Next header' }, bit: 48, bits: 8, value: nextAfterMain + (nextAfterMain === 0 ? ' (Hop-by-Hop)' : nextAfterMain === 44 ? ' (Fragment)' : ' (TCP)'), meaning: { ar: 'مفتاح السلسلة: كل رأس بيقول اللي بعده. الراوتر بيمشي لحد ما يلاقي اللي يخصه.', en: 'The chain key: every header names the next. A router walks until it finds what concerns it.' }, rfc: 'RFC 8200 §4.1' },
        { key: 'hl', name: { ar: 'Hop Limit', en: 'Hop limit' }, bit: 56, bits: 8, value: String(st.hop), meaning: { ar: st.hop + ' — نفس وظيفة TTL: بيقل عند كل راوتر، وعند الصفر ICMPv6 Time Exceeded.', en: st.hop + ' — the TTL job: decremented per router, and at zero ICMPv6 Time Exceeded comes back.' }, rfc: 'RFC 8200 §3' },
        { key: 'src', name: { ar: 'Source', en: 'Source' }, bit: 64, bits: 128, value: '2001:db8::1', showDec: false, meaning: { ar: '١٢٨ بت — أربع أضعاف IPv4. المساحة كلها 2^128 عنوان.', en: '128 bits — four times IPv4. The space is 2^128 addresses.' }, rfc: 'RFC 8200 §3' },
        { key: 'dst', name: { ar: 'Destination', en: 'Destination' }, bit: 192, bits: 128, value: '2001:db8::2', showDec: false, meaning: { ar: '2001:db8::/32 نطاق مخصص للتوثيق (RFC 3849)، مش بيتوجه على الإنترنت.', en: '2001:db8::/32 is the documentation range (RFC 3849); it is never routed on the internet.' }, rfc: 'RFC 3849 §2' }
      ];
      if (ext.length) {
        fields.push({ key: 'ext', name: { ar: 'رؤوس الامتداد', en: 'Extension headers' }, bit: mainBits, bits: ext.length * 8, meaning: { ar: ext.length + ' بايت — كل رأس ٨ بايت هنا. الراوتر بيقرأ Hop-by-Hop بس وبيتخطى الباقي.', en: ext.length + ' bytes — 8 per header here. A router reads only Hop-by-Hop and skips the rest.' }, rfc: 'RFC 8200 §4.1' });
      }
      fields.push({ key: 'tcp', name: { ar: 'TCP', en: 'TCP' }, bit: mainBits + ext.length * 8, bits: payload.length * 8, meaning: { ar: '٢٠ بايت — آخر السلسلة، وبعدها الراوتر ملهوش دعوة.', en: '20 bytes — the end of the chain, and past it the router has no business.' }, rfc: 'RFC 8200 §4.1' });

      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: 'IPv6 · ' + bytes.length + ' بايت · امتدادات ' + ext.length + ' بايت', en: 'IPv6 · ' + bytes.length + ' bytes · ' + ext.length + ' bytes of extensions' } });

      mSize.set('40');
      mExt.set(String(ext.length));
      mHops.set(String(st.hop));
      mAddr.set('128');

      log.clear();
      log.add(api.t('IPv6 ثابت ٤٠ بايت · Payload Length = ' + payloadLen + ' · Next Header = ' + nextAfterMain, 'IPv6 is always 40 bytes · Payload Length = ' + payloadLen + ' · Next Header = ' + nextAfterMain), 'send');
      if (st.chain === 'none') {
        log.add(api.t('مفيش امتدادات: Next Header = 6 مباشرة، فالراوتر بيدخل على TCP من غير أي مشي.', 'No extensions: Next Header = 6 directly, so a router reaches TCP without walking anything.'), 'ok');
      } else {
        log.add(api.t('السلسلة: IPv6 → Hop-by-Hop' + (st.chain === 'frag' ? ' → Fragment' : '') + ' → TCP. الراوتر بيقرأ Hop-by-Hop بس والباقي بيتخطاه بسرعة.', 'The chain: IPv6 → Hop-by-Hop' + (st.chain === 'frag' ? ' → Fragment' : '') + ' → TCP. A router reads only Hop-by-Hop and skips the rest quickly.'), 'ok');
      }
      log.add(api.t('مفيش checksum في الرأس: الطبقات اللي فوق بتتحقق، والراوترز مش بتعيد حسابه عند كل قفزة — ده اللي بيخلي التوجيه أسرع.', 'No header checksum: upper layers verify, and routers never recompute one per hop — which is what makes forwarding faster.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> IPv6 بسّط عمل الراوتر: رأس ثابت الحجم بيتقرأ بسرعة، بدون checksum، والامتدادات سلسلة الراوتر بيدخلها بس لو محتاجها. المقابل إن التفتيت بقى على المرسل، والـ MTU لازم يتكتشف بـ PMTUD (RFC 8201).',
      '<b>Takeaway:</b> IPv6 simplified a router job: a fixed-size header that parses fast, no checksum, and extensions as a chain a router enters only if it must. The trade: fragmentation moved to the sender, and the MTU must be discovered with PMTUD (RFC 8201).'));
  }
});
