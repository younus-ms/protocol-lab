// ==========================================================================
// المحطة ٣١ — ICMP: رسائل التحكّم والأخطاء (RFC 792)
// ICMP مش بروتوكول نقل: هو رسائل تحكّم جوّه IP نفسه، بيستخدمه جهاز التوجيه
// يقول "الوجهة مش موجودة"، وبيستخدمه ping يقيس زمن الرحلة. كل رسالة = ٤ بايت
// رأس (النوع، الكود، المجموع الاختباري) + باقي الحمولة حسب النوع.
// ==========================================================================
LAB.define({
  num: 31, id: 'icmp', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 8v4l3 2"/></svg>',
  title: { ar: 'ICMP: رسائل التحكّم والأخطاء', en: 'ICMP: control and error messages' },
  subtitle: { ar: 'ICMP · Echo وPing', en: 'ICMP · echo and ping' },
  card: {
    ar: 'مش بروتوكول نقل — ده بروتوكول تحكّم: بيقولك الوجهة وصلت ولا لأ، وليه مش وصلت.',
    en: 'Not a transport protocol — a control one: it tells you whether the destination was reachable, and why not.'
  },
  fact: {
    ar: 'ICMP (RFC 792) شغّال جوّه IPv4 برقم بروتوكول ١. كل رسالة بتبدأ بثلاثة حقول: النوع (٨ بت)، الكود (٨ بت) اللي بيقسّم النوع لفروع، والمجموع الاختباري (١٦ بت) على الرسالة كلها. رسالة Echo Request نوعها ٨ وEcho Reply نوعها ٠، وبعد الرأس بيجي معرّف (١٦ بت) ورقم تسلسل (١٦ بت) وبيانات اختيارية — نفس البياناﺕ بترجع في الرد، وده اللي بيخلي ping يقدر يحسب زمن الرحلة ويطابق الرد بالطلب. رسائل الأخطاء بتحمل كمان أول ٢٨ بايت من الحزمة الأصلية (هيدر IP + ٨ بايت) عشان المرسل يعرف أي حزمة اللي فشلت. رسالة Destination Unreachable نوعها ٣ وكودها بيحدد السبب: ٠ شبكة، ١ جهاز، ٣ بروتوكول، ٤ محتاج تجزئة وDF مفعّل. وTime Exceeded نوعها ١١ (كود ٠ انتهى TTL، كود ١ انتهى وقت تجميع الأجزاء) — ودي أساس traceroute: بيبعت TTL=1,2,3… وكل جهاز توجيه بيرجّع ١١. ICMP ما بيضمنش التوصيل، وممنوع يتبعت رد على رسالة خطأ ICMP (منعًا للعاصفة)، وممنوع يتبعت لبعض العناوين الخاصة.',
    en: 'ICMP (RFC 792) runs inside IPv4 as protocol number 1. Every message starts with three fields: type (8 bits), code (8 bits) that splits a type into variants, and a checksum (16 bits) over the whole message. Echo Request is type 8 and Echo Reply type 0; after the header come an identifier (16 bits), a sequence number (16 bits) and optional data — the same data comes back in the reply, which is how ping measures round-trip time and matches replies to requests. Error messages also carry the first 28 bytes of the original packet (IP header plus 8 bytes) so the sender can tell which packet failed. Destination Unreachable is type 3, with the code naming the reason: 0 network, 1 host, 3 protocol, 4 fragmentation needed and DF set. Time Exceeded is type 11 (code 0 TTL expired, code 1 fragment reassembly timed out) — the basis of traceroute: it sends TTL=1,2,3… and each router on the way returns 11. ICMP guarantees nothing, and an error message must never be sent in response to another ICMP error (to avoid storms), nor to certain special addresses.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار «Echo Request» واضغط «ابعت» وشوف الرد بياخد نفس المعرّف والتسلسل والبيانات. بعد كده اختار «Destination Unreachable» وشوف أول ٢٨ بايت من الحزمة الأصلية وهي مرفقة في الرسالة — ده اللي بيخلي المرسل يعرف حزمته اللي فشلت.',
    en: '<b>Try this:</b> pick “Echo Request” and press send: the reply carries the same identifier, sequence and data. Then pick “Destination Unreachable” and look at the first 28 bytes of the original packet attached to the message — that is what lets the sender identify the packet that failed.'
  },
  rfcLabel: 'RFC 792',
  sourceLabel: 'RFC 792 (ICMP), RFC 1122 §3.2.2 (rules), RFC 1812 §4.3.2 (error generation)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc792.html',

  init: function (api) {
    // الحالة: النوع، وحجم البيانات، ورقم التسلسل.
    var st = { type: 8, size: 56, seq: 1 };

    var wireBody = api.card('wire', { ar: 'الحزمة على السلك', en: 'The packet on the wire' }, 'RFC 792');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'رحلة الطلب والرد', en: 'Request and reply' }, 'RFC 792');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل 192.168.1.10', en: 'Client 192.168.1.10' } },
              { id: 's', label: { ar: 'الوجهة 93.184.216.34', en: 'Target 93.184.216.34' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'النوع/الكود', en: 'Type/code' } });
    var mSize = api.metric({ label: { ar: 'حجم الرسالة', en: 'Message size' }, unit: 'B' });
    var mSum = api.metric({ label: { ar: 'المجموع', en: 'Checksum' } });
    var mRtt = api.metric({ label: { ar: 'زمن الرحلة', en: 'RTT' }, unit: 'ms' });

    var NAMES = { 8: 'Echo Request', 0: 'Echo Reply', 3: 'Destination Unreachable', 11: 'Time Exceeded' };
    var CODES = { 3: ['net unreachable', 'host unreachable', 'protocol unreachable', 'port unreachable', 'fragmentation needed'], 11: ['TTL exceeded', 'reassembly time exceeded'] };

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الرسالة', en: 'Message type' }, value: '8',
      options: [{ value: '8', label: { ar: 'Echo ٨', en: 'Echo 8' } },
                { value: '3', label: { ar: 'Unreachable ٣', en: 'Unreachable 3' } },
                { value: '11', label: { ar: 'Time Exceeded ١١', en: 'Time Exceeded 11' } }],
      onchange: function (v) { st.type = Number(v); update(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم البيانات', en: 'Payload size' }, min: 8, max: 64, step: 8, value: 56,
      format: function (v) { return v + ' B'; },
      oninput: function (v) { st.size = v; update(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'رقم التسلسل', en: 'Sequence number' }, min: 1, max: 12, value: 1,
      oninput: function (v) { st.seq = v; update(); }
    });
    var sendBtn = api.ui.button(api.panel, {
      label: { ar: 'ابعت الرسالة', en: 'Send the message' }, kind: 'primary', wide: true,
      onclick: function () { send(); }
    });

    // المجموع الاختباري: مجموع الـ 16 بت بنظام الـ one's complement ثم مكمّله.
    function build() {
      var data = [];
      for (var i = 0; i < st.size; i++) data.push(0x61 + (i % 26)); // "abc…" نمط ثابت
      var head;
      if (st.type === 8 || st.type === 0) {
        // Echo: معرّف 0x1a2b ورقم التسلسل
        head = [st.type, 0, 0, 0, 0x1a, 0x2b, (st.seq >> 8) & 255, st.seq & 255];
      } else if (st.type === 3) {
        // Unreachable: كود ٤ (fragmentation needed) + محجوز + MTU التالي ١٥٠٠، ثم ٢٨ بايت من الأصلية
        head = [3, 4, 0, 0, 0, 0, 0x05, 0xdc];
      } else {
        // Time Exceeded: كود ٠ + محجوز
        head = [11, 0, 0, 0, 0, 0, 0, 0];
      }
      var orig = [0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
                  0xc0, 0xa8, 0x01, 0x0a, 0x5d, 0xb8, 0xd8, 0x22,
                  0xc0, 0x1f, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01];
      var icmp = head.concat((st.type === 8 || st.type === 0) ? data : orig);
      // المجموع يُحسب والمجال صفر
      var sum = LAB.checksum(icmp);
      icmp[2] = (sum >> 8) & 255; icmp[3] = sum & 255;
      // هيدر IPv4: ٢٠ بايت، البروتوكول ١، TTL 64
      var ip = [0x45, 0x00, 0x00, 0x00, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00,
                0xc0, 0xa8, 0x01, 0x0a, 0x5d, 0xb8, 0xd8, 0x22];
      var total = 20 + icmp.length;
      ip[2] = (total >> 8) & 255; ip[3] = total & 255;
      var ipSum = LAB.checksum(ip);
      ip[10] = (ipSum >> 8) & 255; ip[11] = ipSum & 255;
      return { bytes: ip.concat(icmp), icmp: icmp, sum: sum, total: total };
    }

    function update() {
      var b = build();
      var code = b.icmp[1];
      var fields = [
        { key: 'ip', name: { ar: 'هيدر IPv4', en: 'IPv4 header' }, bit: 0, bits: 160,
          meaning: { ar: '٢٠ بايت: البروتوكول ١ = ICMP، TTL ٦٤، والمجموع محسوب.', en: '20 bytes: protocol 1 = ICMP, TTL 64, checksum computed.' }, rfc: 'RFC 791 §3.1' },
        { key: 'type', name: { ar: 'النوع', en: 'Type' }, bit: 160, bits: 8,
          meaning: { ar: st.type + ' = ' + NAMES[st.type] + '.', en: st.type + ' = ' + NAMES[st.type] + '.' }, rfc: 'RFC 792' },
        { key: 'code', name: { ar: 'الكود', en: 'Code' }, bit: 168, bits: 8,
          meaning: { ar: (CODES[st.type] ? CODES[st.type][code] : '٠ دايمًا في Echo'), en: (CODES[st.type] ? CODES[st.type][code] : 'always 0 for echo') }, rfc: 'RFC 792' },
        { key: 'sum', name: { ar: 'المجموع الاختباري', en: 'Checksum' }, bit: 176, bits: 16,
          meaning: { ar: '0x' + LAB.hx(b.sum, 4) + ' — مجموع one\u2019s complement على الرسالة كلها.', en: '0x' + LAB.hx(b.sum, 4) + ' — one’s complement sum over the whole message.' }, rfc: 'RFC 1071' },
        { key: 'id', name: { ar: 'المعرّف', en: 'Identifier' }, bit: 192, bits: 16,
          meaning: { ar: (st.type === 8 || st.type === 0) ? '0x1a2b — بيميّز جلسة ping عن غيرها.' : 'صفر — مش مستخدم في رسائل الخطأ.', en: (st.type === 8 || st.type === 0) ? '0x1a2b — tells one ping session from another.' : 'Zero — unused in error messages.' }, rfc: 'RFC 792' },
        { key: 'seq', name: { ar: 'التسلسل', en: 'Sequence' }, bit: 208, bits: 16,
          meaning: { ar: (st.type === 8 || st.type === 0) ? String(st.seq) + ' — بيرجع زي ما هو في الرد.' : 'صفر في رسائل الخطأ.', en: (st.type === 8 || st.type === 0) ? String(st.seq) + ' — comes back unchanged in the reply.' : 'Zero in error messages.' }, rfc: 'RFC 792' },
        { key: 'body', name: { ar: (st.type === 8 || st.type === 0) ? 'البيانات' : 'الحزمة الأصلية (٢٨ بايت)', en: (st.type === 8 || st.type === 0) ? 'Data' : 'Original packet (28 bytes)' }, bit: 224, bits: (b.icmp.length - 8) * 8,
          meaning: { ar: (st.type === 8 || st.type === 0) ? 'نمط بايتات بيرجع زي ما هو، وبيتحسب منه زمن الرحلة.' : 'هيدر IP + أول ٨ بايت من الحزمة اللي فشلت، عشان المرسل يطابقها.', en: (st.type === 8 || st.type === 0) ? 'A byte pattern echoed back unchanged, used for the round-trip time.' : 'IP header plus the first 8 bytes of the failed packet, so the sender can match it.' }, rfc: 'RFC 792' }
      ];
      wire.set({ bytes: b.bytes, fields: fields, bitWords: 4,
        title: { ar: NAMES[st.type] + ' — ' + b.total + ' بايت (٢٠ IP + ' + b.icmp.length + ' ICMP)', en: NAMES[st.type] + ' — ' + b.total + ' bytes (20 IP + ' + b.icmp.length + ' ICMP)' } });
      mType.set(st.type + '/' + code);
      mSize.set(String(b.total));
      mSum.set('0x' + LAB.hx(b.sum, 4));
      mRtt.set(st.type === 8 ? '—' : '0.8');
      if (st.type !== 8) seq.set([]);
    }
    update();

    function send() {
      var b = build();
      var to = st.type === 8 ? 's' : 'c';
      seq.add({ from: 'c', to: 's', label: { ar: NAMES[st.type] + ' نوع ' + st.type + ' تسلسل ' + st.seq, en: NAMES[st.type] + ' type ' + st.type + ' seq ' + st.seq } });
      log.add(NAMES[st.type] + ' → 93.184.216.34 · ' + b.total + ' B', 'send');
      if (st.type === 8) {
        setTimeout(function () {
          seq.add({ from: 's', to: 'c', label: { ar: 'Echo Reply نوع ٠ — نفس المعرّف والتسلسل', en: 'Echo Reply type 0 — same identifier and sequence' } });
          log.add('Echo Reply ← 93.184.216.34 · RTT 0.8 ms', 'recv');
          mRtt.set('0.8');
        }, 420);
      } else {
        log.add('رسالة خطأ — ما ينفعش يتبعت عليها رد ICMP', 'warn');
      }
      sendBtn.disable(true);
      setTimeout(function () { sendBtn.disable(false); }, 600);
    }
    sendBtn.disable(false);

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ICMP مش بيدّي ضمان توصيل — بيدّي معلومة. ورسالة الخطأ شايلة أول ٢٨ بايت من الحزمة اللي فشلت عشان المرسل يعرف بالظبط أنهي حزمة اتكسرت، وده اللي بيخلي أدوات الشبكة (ping وtraceroute وPMTUD) تشتغل من غير أي بروتوكول نقل.',
      '<b>Takeaway:</b> ICMP guarantees nothing — it informs. An error message carries the first 28 bytes of the packet that failed so the sender can tell exactly which packet broke, and that is what makes network tools (ping, traceroute, PMTUD) work without any transport protocol.'));
  }
});
