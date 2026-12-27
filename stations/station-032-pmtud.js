// ==========================================================================
// المحطة ٣٢ — اكتشاف MTU المسار (PMTUD) عبر ICMP
// المشكلة: كل وصلة ليها MTU مختلف، والحزمة الكبيرة اللي عليها DF بترتطش.
// الحل: جهاز التوجيه يرجّع رسالة "محتاج تجزئة" ومعاها MTU بتاع الوصلة،
// والمرسل يقلّل حجمه ويكرّر. IPv6 عمل نفس الحاجة برسالة Packet Too Big.
// ==========================================================================
LAB.define({
  num: 32, id: 'pmtud', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h16M4 16h16"/><path d="M9 4l-3 4 3 4M15 20l3-4-3-4"/></svg>',
  title: { ar: 'PMTUD: اكتشاف أكبر حزمة تعدّي', en: 'PMTUD: discovering the largest packet that fits' },
  subtitle: { ar: 'ICMP · MTU والمسار', en: 'ICMP · MTU along the path' },
  card: {
    ar: 'الحزمة الكبيرة بترتطش، والراوتر بيقول للمرسل «أكبر حجم تعدّي هو كذا» — والمرسل يقلّل ويعيد.',
    en: 'The big packet is dropped and the router tells the sender “the largest size that passes is this” — the sender shrinks and retries.'
  },
  fact: {
    ar: 'كل وصلة شبكة ليها MTU، وأصغر MTU على المسار هو Path MTU. في IPv4 الحزمة اللي عليها بت DF (Don\u2019t Fragment) وما بتعدّيش بترتطش، والراوتر بيرجّع ICMP نوع ٣ كود ٤ (Fragmentation Needed) ومعاها حقل «MTU القفزة التالية» (RFC 1191). في IPv6 التجزئة عند أجهزة التوجيه اتشالت تمامًا (RFC 8200 §4.5): الراوتر ممنوع يجزّئ، فلازم يرجّع ICMPv6 نوع ٢ (Packet Too Big) وفيها حقل MTU ٣٢ بت بعد المجموع الاختباري، وبعدها أكبر قدر ممكن من الحزمة الأصلية. IPv6 كمان بيفترض DF دايمًا، والحد الأدنى للـ MTU في IPv6 هو ١٢٨٠ بايت (RFC 8200 §5) — يعني أي وصلة لازم تعدّي ١٢٨٠ على الأقل. الـ MSS في TCP = MTU − ٤٠ (IPv6) أو − ٢٠ (IPv4) ناقص ٢٠ لهيدر TCP. المشكلة الشهيرة: لو رسائل ICMP متفلترة (blackhole)، المرسل بيفضل يبعت حزم كبيرة وتضيع في صمت — والحل الاحتياطي هو PLPMTUD (RFC 8899) اللي بيجرّب أحجام متزايدة بنفسه من غير ما يعتمد على ICMP.',
    en: 'Every link has an MTU, and the smallest MTU on the path is the path MTU. In IPv4 a packet with DF (Don’t Fragment) set that does not fit is dropped, and the router returns ICMP type 3 code 4 (Fragmentation Needed) with a next-hop MTU field (RFC 1191). In IPv6 router fragmentation was removed entirely (RFC 8200 §4.5): a router must not fragment, so it must return ICMPv6 type 2 (Packet Too Big), which carries a 32-bit MTU field after the checksum, followed by as much of the original packet as fits. IPv6 also assumes DF always, and the minimum link MTU in IPv6 is 1280 bytes (RFC 8200 §5) — every link must pass 1280. TCP’s MSS is MTU minus 40 (IPv6) or 20 (IPv4), minus the 20-byte TCP header. The classic failure: if ICMP is filtered (a blackhole), the sender keeps sending large packets and they vanish silently — the fallback is PLPMTUD (RFC 8899), which probes increasing sizes itself without relying on ICMP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي MTU على ١٥٠٠ واضغط «ابعت حزمة ١٥٠٠» — هترتطش والراوتر هيرجّع Packet Too Big بـ MTU ١٤٠٠. اضغط «اقبل وأعيد» وشوف الحزمة بتصغر وبتعدّي. بعد كده شيل علامة ICMP (محاكاة فلتر) وشوف الحزمة بتضيع في صمت — دي المشكلة اللي PLPMTUD اتعمل عشانها.',
    en: '<b>Try this:</b> leave the MTU at 1500 and press “send a 1500-byte packet”: it is dropped and the router returns Packet Too Big with MTU 1400. Press “accept and retry” and watch the packet shrink and pass. Then clear the ICMP box (a filtered path) and watch the packet vanish silently — that is the problem PLPMTUD exists for.'
  },
  rfcLabel: 'RFC 1191 / RFC 8201',
  sourceLabel: 'RFC 1191 (IPv4 PMTUD), RFC 8201 (packetization), RFC 4443 §3.2 (Packet Too Big), RFC 8200 §4.5, §5',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8201.html',

  init: function (api) {
    var st = { link: 1400, size: 1500, icmp: true, current: 1500 };

    var wireBody = api.card('wire', { ar: 'رسالة Packet Too Big', en: 'The Packet Too Big message' }, 'RFC 4443 §3.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var stageBody = api.card('stage', { ar: 'المسار وحجم الحزمة', en: 'The path and the packet size' }, 'RFC 8201');
    var canvasHost = api.el('div');
    stageBody.appendChild(canvasHost);

    var logBody = api.card('log', { ar: 'سجل المحاولات', en: 'Attempt log' }, '');
    var log = LAB.log(logBody);

    var mMtu = api.metric({ label: { ar: 'MTU المسار', en: 'Path MTU' }, unit: 'B' });
    var mPkt = api.metric({ label: { ar: 'حجم الحزمة', en: 'Packet size' }, unit: 'B' });
    var mMss = api.metric({ label: { ar: 'MSS المقترح', en: 'Suggested MSS' }, unit: 'B' });
    var mTries = api.metric({ label: { ar: 'المحاولات', en: 'Attempts' } });

    var tries = 0;
    api.ui.slider(api.panel, {
      label: { ar: 'MTU أضيق وصلة في المسار', en: 'Narrowest link MTU' }, min: 1280, max: 1500, step: 20, value: 1400,
      format: function (v) { return v + ' B'; },
      oninput: function (v) { st.link = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم الحزمة اللي بتبعتها', en: 'Size you send' }, min: 1280, max: 1500, step: 20, value: 1500,
      format: function (v) { return v + ' B'; },
      oninput: function (v) { st.size = v; st.current = v; draw(); }
    });
    var icmpToggle = api.ui.toggle(api.panel, {
      label: { ar: 'رسائل ICMP بتوصل', en: 'ICMP gets through' }, value: true,
      onLabel: { ar: 'بتوصل', en: 'delivered' }, offLabel: { ar: 'متفلترة', en: 'filtered' },
      onchange: function (v) { st.icmp = v; }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت الحزمة', en: 'Send the packet' }, kind: 'primary', wide: true,
      onclick: function () { send(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'اقبل MTU وأعد المحاولة', en: 'Accept the MTU and retry' }, wide: true,
      onclick: function () { accept(); }
    });

    // رسم المسار: ثلاث وصلات بأحجام مختلفة، والحزمة بتتوقف عند أضيقها.
    var stage = LAB.stage(canvasHost, {
      height: 190,
      onDraw: function (ctx, W, H) {
        var links = [{ name: { ar: 'إيثرنت 1500', en: 'Ethernet 1500' }, mtu: 1500 },
                     { name: { ar: 'نفق VPN 1400', en: 'VPN tunnel 1400' }, mtu: 1400 },
                     { name: { ar: 'IPv6 1280', en: 'IPv6 1280' }, mtu: 1280 }];
        var y = H * 0.52, gap = W / (links.length + 1);
        ctx.font = '12px system-ui, sans-serif';
        links.forEach(function (l, i) {
          var x = gap * (i + 0.5);
          var narrow = l.mtu < st.current;
          ctx.strokeStyle = narrow ? 'rgba(239,100,114,.85)' : 'rgba(90,215,190,.6)';
          ctx.lineWidth = 2;
          ctx.beginPath(); ctx.moveTo(x - gap * 0.32, y); ctx.lineTo(x + gap * 0.32, y); ctx.stroke();
          ctx.fillStyle = narrow ? 'rgba(239,100,114,.9)' : 'rgba(200,215,230,.85)';
          ctx.textAlign = 'center';
          ctx.fillText(api.pick(l.name), x, y - 22);
          ctx.fillStyle = 'rgba(160,185,215,.8)';
          ctx.fillText(l.mtu + ' B', x, y + 24);
        });
        // الحزمة: مستطيل بارتفاع ثابت وعرض نسبي للحجم
        var w = Math.max(40, (st.current / 1500) * (W - 60));
        ctx.fillStyle = 'rgba(247,178,63,.85)';
        ctx.fillRect(30, y - 7, w, 14);
        ctx.fillStyle = 'rgba(20,26,36,.95)';
        ctx.textAlign = 'left';
        ctx.font = '11px ui-monospace, monospace';
        ctx.fillText(st.current + ' B', 36, y + 4);
        ctx.fillStyle = 'rgba(160,185,215,.75)';
        ctx.font = '12px system-ui, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(api.t('المسار: أضيق وصلة = ' + st.link + ' بايت', 'Path: narrowest link = ' + st.link + ' bytes'), W / 2, H - 12);
      }
    });

    // بناء رسالة ICMPv6 Packet Too Big: النوع ٢، الكود ٠، المجموع، MTU ٣٢ بت، ثم ٤٠ بايت من الأصلية.
    function buildPkt() {
      var icmp = [2, 0, 0, 0,
                  (st.link >>> 24) & 255, (st.link >>> 16) & 255, (st.link >>> 8) & 255, st.link & 255];
      // ٤٠ بايت من الحزمة الأصلية (هيدر IPv6)
      var orig = [0x60, 0x00, 0x00, 0x00, 0x05, 0xdc, 0x06, 0x40];
      for (var i = 0; i < 32; i++) orig.push(0x20 + i);
      icmp = icmp.concat(orig);
      var pseudo = LAB.pseudo6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 58, icmp.length);
      var sum = LAB.checksum(pseudo.concat(icmp));
      icmp[2] = (sum >> 8) & 255; icmp[3] = sum & 255;
      var ip6 = [0x60, 0x00, 0x00, 0x00, 0, icmp.length, 58, 64]
        .concat([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x1a, 0x2b, 0xff, 0xfe, 0x3c, 0x4d, 0x5e])
        .concat([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x1a, 0x2b, 0xff, 0xfe, 0x3c, 0x4d, 0x5f]);
      return { bytes: ip6.concat(icmp), icmp: icmp, sum: sum };
    }

    function draw() {
      var b = buildPkt();
      wire.set({ bytes: b.bytes, fields: [
        { key: 'ip6', name: { ar: 'هيدر IPv6', en: 'IPv6 header' }, bit: 0, bits: 320,
          meaning: { ar: '٤٠ بايت، الهيدر التالي ٥٨ = ICMPv6.', en: '40 bytes, next header 58 = ICMPv6.' }, rfc: 'RFC 8200 §3' },
        { key: 'type', name: { ar: 'النوع', en: 'Type' }, bit: 320, bits: 8,
          meaning: { ar: '٢ = Packet Too Big.', en: '2 = Packet Too Big.' }, rfc: 'RFC 4443 §3.2' },
        { key: 'code', name: { ar: 'الكود + المجموع', en: 'Code + checksum' }, bit: 328, bits: 24,
          meaning: { ar: 'الكود ٠ والمجموع على الهيدر الزائف لـ IPv6.', en: 'Code 0, checksum over the IPv6 pseudo-header.' }, rfc: 'RFC 4443 §2.3' },
        { key: 'mtu', name: { ar: 'MTU', en: 'MTU' }, bit: 352, bits: 32,
          meaning: { ar: st.link + ' بايت — أكبر حزمة تعدّي الوصلة دي.', en: st.link + ' bytes — the largest packet this link passes.' }, rfc: 'RFC 4443 §3.2' },
        { key: 'orig', name: { ar: 'الحزمة الأصلية', en: 'Invoking packet' }, bit: 384, bits: (b.icmp.length - 8) * 8,
          meaning: { ar: 'أكبر قدر ممكن من الحزمة اللي اتسبّبت في الرسالة، عشان المرسل يطابقها.', en: 'As much of the invoking packet as fits, so the sender can match it.' }, rfc: 'RFC 4443 §2.4' }
      ], bitWords: 4,
        title: { ar: 'ICMPv6 Packet Too Big — ' + b.bytes.length + ' بايت', en: 'ICMPv6 Packet Too Big — ' + b.bytes.length + ' bytes' } });
      mMtu.set(String(st.link));
      mPkt.set(String(st.current));
      mMss.set(String(Math.max(0, st.current - 60)));
      mTries.set(String(tries));
      stage.redraw();
    }

    function send() {
      tries++;
      st.current = st.size;
      draw();
      if (st.size <= st.link) {
        log.add(api.t('حزمة ' + st.size + ' B عدّت — المسار يقبلها', st.size + ' B packet passed — the path accepts it'), 'ok');
      } else if (!st.icmp) {
        log.add(api.t('حزمة ' + st.size + ' B ضاعت في صمت: الراوتر رجّع رسالة لكنها متفلترة', st.size + ' B lost silently: the router answered but the message was filtered'), 'warn');
      } else {
        log.add(api.t('حزمة ' + st.size + ' B ارتطشت — Packet Too Big: MTU = ' + st.link, st.size + ' B dropped — Packet Too Big: MTU = ' + st.link), 'err');
      }
    }
    function accept() {
      st.current = Math.min(st.size, st.link);
      st.size = st.current;
      draw();
      log.add(api.t('قبلنا MTU ' + st.link + ' — الحزمة الجديدة ' + st.current + ' B', 'Accepted MTU ' + st.link + ' — new packet ' + st.current + ' B'), 'ok');
    }
    draw();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> PMTUD بيعتمد على رسالة واحدة: «مش داخل، جرّب بالحجم ده». لو الرسالة دي اتفلترت، الحزمة بتضيع في صمت — وده أشهر عطل شبكات خفي. IPv6 ما بيسمحش بتجزئة الراوتر خالص، فالرسالة بقت إلزامية، والبديل الحديث هو PLPMTUD اللي بيقيس بنفسه من غير ICMP.',
      '<b>Takeaway:</b> PMTUD rests on one message: “this does not fit, try this size.” Filter that message and packets vanish silently — the most common invisible network fault. IPv6 forbids router fragmentation outright, which makes the message mandatory, and the modern fallback is PLPMTUD, which probes the size itself without ICMP.'));
  }
});
