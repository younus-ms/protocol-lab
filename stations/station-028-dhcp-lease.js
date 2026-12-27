// ==========================================================================
// المحطة ٢٨ — الإيجار وتجديده والمُرحِّل (RFC 2131 §4.4، §4.1)
// الإيجار مش دايم: عند ٥٠٪ من المدة بيحاول يجدّد لسيرفره مباشرة، وعند ٨٧.٥٪
// بيبثّ للكل، ولو خلص بيرجع من الأول. والمُرحِّل بيحوّل البثّ لرسالة عادية.
// ==========================================================================
LAB.define({
  num: 28, id: 'dhcp-lease', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 8v4l3 2"/></svg>',
  title: { ar: 'الإيجار وتجديده: T1 وT2 والمُرحِّل', en: 'The lease: T1, T2 and the relay' },
  subtitle: { ar: 'DHCP · الإيجار', en: 'DHCP · lease' },
  card: {
    ar: 'نص المدة: تجديد مباشر، وبعدها بثّ، وبعدها فقدان العنوان. والمُرحِّل هو اللي بيوصّل البثّ لشبكة تانية.',
    en: 'Half the lease: renew directly. Seven eighths: broadcast. Then the address is gone. And a relay is what carries the broadcast to another subnet.'
  },
  fact: {
    ar: 'مؤقتات الإيجار (RFC 2131 §4.4.5): T1 = ٥٠٪ من المدة وT2 = ٨٧.٥٪. عند T1 العميل بيبعت DHCPREQUEST مباشرة (unicast) للسيرفر اللي أدّاه العنوان — لو رد، الإيجار اتجدد. عند T2 بيبعت DHCPREQUEST بالبثّ (REBIND) لأي سيرفر يسمع، لأن السيرفر الأصلي ممكن يكون مش موجود. لو المدة خلصت من غير رد، العميل لازم يوقف استخدام العنوان ويرجع لـ DISCOVER. المُرحِّل (relay agent، RFC 2131 §4.1 وRFC 3046): لما يكون السيرفر في شبكة تانية، جهاز التوجيه بيستقبل البثّ ويحوّله unicast للسيرفر، وبيحطّ عنوانه في giaddr، والسيرفر بيختار نطاق العناوين بناءً على giaddr وبيرد على المُرحِّل. الخيار ٨٢ (RFC 3046) بيزوّد معلومات إضافية: دائرة الدخول، معرّف المُرحِّل، ومعرّف المشترك — وده اللي بيسمح بتخصيص عنوان لكل منفذ.',
    en: 'Lease timers (RFC 2131 §4.4.5): T1 is 50% of the lease and T2 is 87.5%. At T1 the client unicasts DHCPREQUEST to the server that gave it the address; if it answers, the lease is renewed. At T2 it broadcasts DHCPREQUEST (REBIND) to any server that will listen, because the original server may be gone. If the lease expires with no answer, the client must stop using the address and go back to DISCOVER. A relay agent (RFC 2131 §4.1, RFC 3046): when the server is on another subnet, the router receives the broadcast and forwards it as unicast, putting its own address in giaddr; the server picks an address pool from giaddr and replies to the relay. Option 82 (RFC 3046) adds circuit ID, relay ID and subscriber ID, which is what allows an address to be tied to a specific port.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك الوقت على الشريط: عند ٥٠٪ بيحصل تجديد مباشر، وعند ٨٧.٥٪ بثّ، وبعد النهاية العنوان بيروح. بعدها شغّل «مُرحِّل»: كل الرسائل بقت عبر جهاز التوجيه وgiaddr بقى مليان.',
    en: '<b>Try this:</b> slide the clock: at 50% a unicast renewal, at 87.5% a broadcast, and after the end the address is gone. Then switch the relay on: every message now crosses a router and giaddr is filled in.'
  },
  rfcLabel: 'RFC 2131 §4.4',
  sourceLabel: 'RFC 2131 §4.4.5 (timers), §4.1 (relay, giaddr); RFC 3046 (option 82)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.5',

  init: function (api) {
    var st = { lease: 3600, t: 0, relay: false };
    var state = 'BOUND';

    var stageBody = api.card('stage', { ar: 'خط زمن الإيجار', en: 'The lease timeline' }, 'RFC 2131 §4.4.5');
    var st1 = LAB.stage(stageBody, { height: 190, onDraw: draw });

    var body = api.card('wire', { ar: 'رسالة التجديد', en: 'The renewal message' }, 'RFC 2131 §4.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 3 });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });
    var mT1 = api.metric({ label: { ar: 'T1 (٥٠٪)', en: 'T1 (50%)' }, unit: 's' });
    var mT2 = api.metric({ label: { ar: 'T2 (٨٧.٥٪)', en: 'T2 (87.5%)' }, unit: 's' });
    var mLeft = api.metric({ label: { ar: 'الباقي', en: 'Remaining' }, unit: 's' });

    api.ui.slider(api.panel, { label: { ar: 'مدة الإيجار', en: 'Lease length' }, min: 600, max: 86400, step: 600, value: 3600, format: function (v) { return LAB.fmt(v) + ' s'; }, oninput: function (v) { st.lease = v; st.t = Math.min(st.t, v); update(); } });
    api.ui.slider(api.panel, { label: { ar: 'الوقت', en: 'Clock' }, min: 0, max: 3600, step: 60, value: 0, format: function (v) { return LAB.fmt(v) + ' s'; }, oninput: function (v) { st.t = Math.min(v, st.lease); evaluate(); } });
    api.ui.toggle(api.panel, { label: { ar: 'مُرحِّل بين الشبكتين', en: 'Relay between subnets' }, value: false, onchange: function (v) { st.relay = v; update(); } });
    api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { st.t = 0; state = 'BOUND'; log.clear(); update(); } });

    function t1() { return Math.round(st.lease * 0.5); }
    function t2() { return Math.round(st.lease * 0.875); }

    function draw(ctx, W, H) {
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = '#04070d'; ctx.fillRect(0, 0, W, H);
      var pad = 26, y = H * 0.42, barW = W - pad * 2;
      var x = function (t) { return pad + (t / st.lease) * barW; };
      // شريط الإيجار
      ctx.fillStyle = 'rgba(55,214,194,.18)';
      ctx.fillRect(pad, y - 12, barW, 24);
      ctx.strokeStyle = 'rgba(55,214,194,.7)';
      ctx.strokeRect(pad, y - 12, barW, 24);
      // علامات T1 وT2
      [[t1(), '#f7b23f', 'T1'], [t2(), '#ef6472', 'T2']].forEach(function (m) {
        ctx.strokeStyle = m[1]; ctx.lineWidth = 1.6;
        ctx.beginPath(); ctx.moveTo(x(m[0]), y - 20); ctx.lineTo(x(m[0]), y + 20); ctx.stroke();
        ctx.fillStyle = m[1]; ctx.font = '700 10px system-ui,sans-serif'; ctx.textAlign = 'center';
        ctx.fillText(m[2] + ' ' + m[0] + 's', x(m[0]), y - 26);
      });
      // المؤشر الحالي
      ctx.fillStyle = '#eaf1fa';
      ctx.beginPath(); ctx.arc(x(st.t), y, 6, 0, Math.PI * 2); ctx.fill();
      ctx.font = '700 11px system-ui,sans-serif'; ctx.textAlign = 'center';
      ctx.fillText(api.t('الآن ' + LAB.fmt(st.t) + ' ث', 'now ' + LAB.fmt(st.t) + ' s'), x(st.t), y + 40);
      ctx.fillStyle = 'rgba(147,166,192,.8)'; ctx.textAlign = 'left'; ctx.font = '10px system-ui,sans-serif';
      ctx.fillText(api.t('بداية الإيجار', 'lease start'), pad, y + 40);
      ctx.textAlign = 'right';
      ctx.fillText(api.t('انتهاء ' + LAB.fmt(st.lease) + ' ث', 'expiry ' + LAB.fmt(st.lease) + ' s'), pad + barW, y + 40);
    }

    function buildRenew(type) {
      var b = [1, 0x01, 0x06, st.relay ? 0x01 : 0x00];
      b = b.concat([0x39, 0x03, 0xf3, 0x26, 0x00, 0x00, 0x80, 0x00]);
      b = b.concat(type === 'renew' ? [192, 168, 1, 100] : [0, 0, 0, 0]);   // ciaddr
      b = b.concat([0, 0, 0, 0, 0, 0, 0, 0]);                                // yiaddr + siaddr
      b = b.concat(st.relay ? [10, 0, 0, 1] : [0, 0, 0, 0]);                 // giaddr
      b = b.concat([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
      for (var i = 0; i < 10; i++) b.push(0);
      for (var j = 0; j < 192; j++) b.push(0);
      b = b.concat([99, 130, 83, 99, 53, 1, type === 'renew' ? 3 : 3]);
      b = b.concat([54, 4, 192, 168, 1, 1]);
      if (st.relay) b = b.concat([82, 6, 1, 4, 0x00, 0x01, 0x00, 0x02]);   // option 82
      b.push(255);
      return b;
    }

    function showRenew(type) {
      var bytes = buildRenew(type);
      wire.set({ bytes: bytes, fields: [
        { key: 'hops', name: { ar: 'hops', en: 'hops' }, bit: 24, bits: 8, meaning: { ar: 'عدد المُرحِّلات اللي عدّت عليها الرسالة.', en: 'How many relays the message crossed.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'xid', name: { ar: 'xid', en: 'xid' }, bit: 32, bits: 32, meaning: { ar: 'نفس المعرّف طول عمر الإيجار.', en: 'The same identifier for the life of the lease.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'ciaddr', name: { ar: 'ciaddr', en: 'ciaddr' }, bit: 96, bits: 32, meaning: { ar: 'عنوان العميل الحالي — مليان في التجديد المباشر.', en: 'The client’s current address — filled in for a unicast renewal.' }, rfc: 'RFC 2131 §4.4.5' },
        { key: 'giaddr', name: { ar: 'giaddr', en: 'giaddr' }, bit: 160, bits: 32, meaning: { ar: 'عنوان المُرحِّل — بيقول للسيرفر من أي شبكة جه الطلب.', en: 'The relay address, telling the server which subnet the request came from.' }, rfc: 'RFC 2131 §4.1' },
        { key: 'opts', name: { ar: 'الخيارات', en: 'Options' }, bit: 224 + 128 + 192 * 8, bits: (bytes.length - 236) * 8,
          meaning: { ar: st.relay ? '٥٣ النوع، ٥٤ السيرفر، ٨٢ معلومات المُرحِّل.' : '٥٣ النوع، ٥٤ السيرفر.', en: st.relay ? '53 type, 54 server, 82 relay information.' : '53 type, 54 server.' }, rfc: 'RFC 3046' }
      ], bitWords: 3, title: { ar: type === 'renew' ? 'DHCPREQUEST للتجديد (unicast)' : 'DHCPREQUEST للـ REBIND (بثّ)', en: type === 'renew' ? 'DHCPREQUEST renewal (unicast)' : 'DHCPREQUEST rebind (broadcast)' } });
    }

    function evaluate() {
      if (st.t >= st.lease) {
        if (state !== 'EXPIRED') { state = 'EXPIRED'; log.add('lease expired → address released, back to DISCOVER', 'warn'); showRenew('rebind'); }
      } else if (st.t >= t2()) {
        if (state !== 'REBINDING') { state = 'REBINDING'; log.add('T2 reached → broadcast DHCPREQUEST (REBIND) to any server', 'timer'); showRenew('rebind'); }
      } else if (st.t >= t1()) {
        if (state !== 'RENEWING') { state = 'RENEWING'; log.add('T1 reached → unicast DHCPREQUEST to the server that granted the lease', 'timer'); showRenew('renew'); }
      } else {
        state = 'BOUND';
      }
      paint();
    }

    function update() {
      st1.redraw();
      if (!wire.fields.length) showRenew('renew');
      paint();
    }
    function paint() {
      mState.set(state);
      mT1.set(String(t1())); mT2.set(String(t2()));
      mLeft.set(String(Math.max(0, st.lease - st.t)));
    }
    update();
    log.add('lease ' + st.lease + ' s: T1=' + t1() + ' s (renew), T2=' + t2() + ' s (rebind)', 'state');

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الإيجار مقايضة: العنوان مش ملكك، ومدة الإيجار بتخلي السيرفر يقدر يستعيد عناوين الأجهزة اللي مشيت. T1 وT2 مش أرقام اعتباطية — T1 بيحاول بهدوء مع السيرفر الأصلي، وT2 بيصرخ للكل، والفرق بينهم هو الوقت الكافي قبل ما العنوان يضيع.',
      '<b>Takeaway:</b> A lease is a trade: the address is not yours, and the lease length lets the server reclaim addresses from machines that left. T1 and T2 are not arbitrary — T1 tries quietly with the original server, T2 shouts to everyone, and the gap between them is the time you have before the address is lost.'));
  }
});
