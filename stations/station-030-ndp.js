// ==========================================================================
// المحطة ٣٠ — NDP: جار الجيران في IPv6 (RFC 4861)
// IPv6 شال البثّ (broadcast) بالكامل، فـ ARP مابقاش له وجود. مكانه ICMPv6:
// طلب إعلان جار يُبعت لعنوان مجموعة multicast مشتق من آخر ٢٤ بت من العنوان.
// ==========================================================================
LAB.define({
  num: 30, id: 'ndp', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="7" cy="12" r="3"/><circle cx="17" cy="12" r="3"/><path d="M10 12h4"/></svg>',
  title: { ar: 'NDP: الجيران في IPv6 بلا بثّ', en: 'NDP: neighbours in IPv6 without broadcast' },
  subtitle: { ar: 'IPv6 · اكتشاف الجيران', en: 'IPv6 · neighbour discovery' },
  card: {
    ar: 'مفيش ARP ومفيش بثّ: الطلب بيروح لعنوان multicast مشتق من آخر ٢٤ بت من العنوان المستهدف.',
    en: 'No ARP and no broadcast: the request goes to a multicast address built from the last 24 bits of the target address.'
  },
  fact: {
    ar: 'NDP (RFC 4861) هو مجموعة رسائل ICMPv6 بتحل محل ARP وRouter Discovery: Router Solicitation (النوع ١٣٣) وRouter Advertisement (١٣٤)، Neighbor Solicitation (١٣٥) وNeighbor Advertisement (١٣٦)، وRedirect (١٣٧). رسالة طلب الجار: النوع ١٣٥، الكود ٠، المجموع الاختباري، ثم ٤ بايت محجوزة، ثم العنوان المستهدف ١٢٨ بت، ثم خيارات (النوع ١ = عنوان العتاد للمصدر، ٢ = عنوان العتاد للهدف). الطلب بيتبعت لعنوان «solicited-node multicast»: ff02::1:ff00:0/104 مع آخر ٢٤ بت من العنوان المستهدف — يعني ff02::1:ffXX:XXXX. ده معناه إن الطلب بيوصل للأجهزة اللي آخر ٢٤ بت عندها مطابقة بس، مش لكل الشبكة. وNDP بيستخدم كذلك في كشف العناوين المتكررة (DAD): الجهاز بيبعت طلب جار لعنوانه هو قبل ما يستخدمه، ولو حد رد يبقى العنوان مستخدم. الرد (١٣٦) فيه بتات R وS وO: R = جهاز توجيه، S = solicited (رد على طلب)، O = override (حدّث الكاش).',
    en: 'NDP (RFC 4861) is a set of ICMPv6 messages that replaces ARP and router discovery: Router Solicitation (type 133) and Advertisement (134), Neighbor Solicitation (135) and Advertisement (136), and Redirect (137). A neighbour solicitation is type 135, code 0, a checksum, four reserved bytes, the 128-bit target address, and options (type 1 for the source link-layer address, type 2 for the target’s). The request is sent to the solicited-node multicast address: ff02::1:ff00:0/104 combined with the last 24 bits of the target — that is, ff02::1:ffXX:XXXX. So the request reaches only the hosts whose last 24 bits match, not the whole network. NDP also carries duplicate address detection (DAD): a host sends a solicitation for its own address before using it, and any answer means the address is taken. The advertisement (136) carries R, S and O bits: R for router, S for solicited (an answer to a request), O for override (update the cache).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الأنواع الأربعة وشوف الحقول بتتغيّر. وبص على عنوان الـ multicast في طلب الجار: آخر ٢٤ بت هي نفسها آخر ٢٤ بت من العنوان المستهدف — ده اللي بيخلي الطلب يوصل للجيران المحتملين بس.',
    en: '<b>Try this:</b> switch between the four types and watch the fields change. And look at the multicast address in a solicitation: its last 24 bits are the last 24 bits of the target, which is what keeps the request limited to likely neighbours.'
  },
  rfcLabel: 'RFC 4861',
  sourceLabel: 'RFC 4861 §4.3–4.4 (NS/NA), §4.1–4.2 (RS/RA), §7.2 (solicited-node multicast)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4861.html#section-4.3',

  init: function (api) {
    var st = { type: 135, target: 0x20 };
    var TARGET = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x02, 0x1a, 0x2b, 0xff, 0xfe, 0x3c, 0x4d, 0x5e];

    var body = api.card('wire', { ar: 'رسالة ICMPv6 داخل IPv6', en: 'The ICMPv6 message inside IPv6' }, 'RFC 4861 §4.3');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 4 });

    var mapBody = api.card('stage', { ar: 'عنوان الـ multicast المشتق', en: 'The derived multicast address' }, 'RFC 4861 §7.2');
    var map = LAB.fieldmap(mapBody, {});

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' } });
    var mMulti = api.metric({ label: { ar: 'multicast', en: 'multicast' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mOpt = api.metric({ label: { ar: 'الخيارات', en: 'Options' } });

    var NAMES = { 133: 'Router Solicitation', 134: 'Router Advertisement', 135: 'Neighbor Solicitation', 136: 'Neighbor Advertisement' };
    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الرسالة', en: 'Message type' }, value: '135',
      options: [{ value: '135', label: { ar: 'NS 135', en: 'NS 135' } }, { value: '136', label: { ar: 'NA 136', en: 'NA 136' } }, { value: '133', label: { ar: 'RS 133', en: 'RS 133' } }, { value: '134', label: { ar: 'RA 134', en: 'RA 134' } }],
      onchange: function (v) { st.type = Number(v); update(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'آخر ٢٤ بت من العنوان', en: 'Last 24 bits of the address' }, value: '1',
      options: [{ value: '1', label: { ar: '3c:4d:5e', en: '3c:4d:5e' } }, { value: '2', label: { ar: '00:00:01', en: '00:00:01' } }],
      onchange: function (v) {
        if (v === '1') { TARGET[13] = 0x3c; TARGET[14] = 0x4d; TARGET[15] = 0x5e; }
        else { TARGET[13] = 0x00; TARGET[14] = 0x00; TARGET[15] = 0x01; }
        update();
      }
    });

    function multiAddr() {
      // ff02::1:ff00:0/104 + آخر ٢٤ بت
      return [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, TARGET[13], TARGET[14], TARGET[15]];
    }

    function update() {
      var icmp, opts, fields;
      var multi = multiAddr();
      if (st.type === 135) {
        // NS: type, code, checksum, reserved(4), target(16), option type 1 (source link-layer) + 6 bytes
        icmp = [135, 0, 0x4a, 0x3b, 0, 0, 0, 0].concat(TARGET, [1, 1, 0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        opts = [{ ar: 'خيار ١: عنوان العتاد للمصدر', en: 'option 1: source link-layer address' }];
      } else if (st.type === 136) {
        // NA: type, code, checksum, flags R+S+O, target(16), option 2 (target link-layer)
        icmp = [136, 0, 0x9c, 0x11, 0x60, 0, 0, 0].concat(TARGET, [2, 1, 0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        opts = [{ ar: 'خيار ٢: عنوان العتاد للهدف', en: 'option 2: target link-layer address' }];
      } else if (st.type === 133) {
        icmp = [133, 0, 0x7f, 0x2a, 0, 0, 0, 0, 1, 1, 0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
        opts = [{ ar: 'خيار ١: عنوان العتاد للمصدر', en: 'option 1: source link-layer address' }];
      } else {
        icmp = [134, 0, 0x1b, 0x44, 0x40, 0x00, 0x07, 0x08, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x00, 0x03, 0x84].concat([1, 1, 0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        opts = [{ ar: 'خيار ١ + بادئة + MTU', en: 'option 1 plus prefix and MTU' }];
      }
      // تغليف IPv6: ٤٠ بايت هيدر (نسخة/فئة/تدفق، طول الحمولة، الهيدر التالي ٥٨، حد القفزات، المصدر، الوجهة)
      var plen = icmp.length;
      var ip6 = [0x60, 0x00, 0x00, 0x00, (plen >> 8) & 255, plen & 255, 58, 255]
        .concat([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x1a, 0x2b, 0xff, 0xfe, 0x3c, 0x4d, 0x5e])
        .concat(st.type === 135 ? multi : TARGET);
      var bytes = ip6.concat(icmp);

      fields = [
        { key: 'ip6', name: { ar: 'هيدر IPv6', en: 'IPv6 header' }, bit: 0, bits: 320, meaning: { ar: '٤٠ بايت: الإصدار ٦، الهيدر التالي ٥٨ (ICMPv6)، حد القفزات ٢٥٥، والوجهة عنوان multicast في الطلب.', en: '40 bytes: version 6, next header 58 (ICMPv6), hop limit 255, and a multicast destination for a solicitation.' }, rfc: 'RFC 8200 §3' },
        { key: 'type', name: { ar: 'نوع ICMPv6', en: 'ICMPv6 type' }, bit: 320, bits: 8, meaning: { ar: st.type + ' = ' + NAMES[st.type] + '.', en: st.type + ' = ' + NAMES[st.type] + '.' }, rfc: 'RFC 4861 §4' },
        { key: 'code', name: { ar: 'الكود + المجموع', en: 'Code + checksum' }, bit: 328, bits: 24, meaning: { ar: 'الكود ٠، والمجموع الاختباري على الهيدر الزائف لـ IPv6.', en: 'Code 0, and the checksum over the IPv6 pseudo-header.' }, rfc: 'RFC 4443 §2.3' },
        { key: 'res', name: { ar: 'محجوز/أعلام', en: 'Reserved / flags' }, bit: 352, bits: 32, meaning: { ar: st.type === 136 ? 'بتات R (جهاز توجيه) وS (solicited) وO (override).' : st.type === 134 ? 'حد القفزات والرايات ومدد أجهزة التوجيه.' : 'محجوز — لازم أصفار.', en: st.type === 136 ? 'R (router), S (solicited) and O (override) bits.' : st.type === 134 ? 'Hop limit, flags and router lifetimes.' : 'Reserved, must be zero.' }, rfc: 'RFC 4861 §4.4' },
        { key: 'target', name: { ar: 'العنوان المستهدف', en: 'Target address' }, bit: 384, bits: st.type === 133 ? 0 : 128, meaning: { ar: 'العنوان اللي بنسأل عنه (أو بنعلنه).', en: 'The address being asked about, or announced.' }, rfc: 'RFC 4861 §4.3' },
        { key: 'opt', name: { ar: 'الخيارات', en: 'Options' }, bit: st.type === 133 ? 384 : 512, bits: (bytes.length * 8) - (st.type === 133 ? 384 : 512), meaning: { ar: api.pick(opts[0]), en: opts[0].en }, rfc: 'RFC 4861 §4.6' }
      ].filter(function (f) { return f.bits > 0; });

      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: NAMES[st.type] + ' — ' + bytes.length + ' بايت (٤٠ IPv6 + ' + plen + ' ICMPv6)', en: NAMES[st.type] + ' — ' + bytes.length + ' bytes (40 IPv6 + ' + plen + ' ICMPv6)' } });

      map.set([
        { key: 'p1', name: { ar: 'ff02::', en: 'ff02::' }, bit: 0, bits: 96 },
        { key: 'p2', name: { ar: '1:ff00:0/104', en: '1:ff00:0/104' }, bit: 96, bits: 16 },
        { key: 'p3', name: { ar: 'آخر ٢٤ بت', en: 'last 24 bits' }, bit: 112, bits: 24 }
      ]);
      mType.set(NAMES[st.type]);
      mMulti.set('ff02::1:ff' + LAB.hx(TARGET[13]) + ':' + LAB.hx(TARGET[14]) + LAB.hx(TARGET[15]));
      mSize.set(String(bytes.length));
      mOpt.set(String(opts.length));
      log.add(NAMES[st.type] + ' → ' + (st.type === 135 ? 'ff02::1:ff' + LAB.hx(TARGET[13]) + ':' + LAB.hx(TARGET[14]) + LAB.hx(TARGET[15]) : TARGET.slice(0, 4).map(function (x) { return LAB.hx(x); }).join(':')) + '…', 'send');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> IPv6 ما نقلش ARP زي ما هو — استبدله بـ ICMPv6 على عنوان multicast محسوب، فشال البثّ تمامًا. وكسب حاجتين: الطلب بيوصل لنطاق أضيق (آخر ٢٤ بت)، والبروتوكول بقى قادر يعمل حاجات أكبر من مجرد تحويل عنوان: اكتشاف أجهزة التوجيه، وكشف العناوين المتكررة، وإعادة التوجيه.',
      '<b>Takeaway:</b> IPv6 did not carry ARP over — it replaced it with ICMPv6 over a computed multicast address, which removed broadcast entirely. Two things were gained: the request reaches a much narrower set (the last 24 bits), and the protocol can do more than map addresses — router discovery, duplicate address detection, and redirects.'));
  }
});
