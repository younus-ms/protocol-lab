// ==========================================================================
// المحطة ٢٩ — ARP: تحويل عنوان IP لعنوان عتاد (RFC 826)
// قبل ما تبعت أي رزمة IP على إيثرنت، لازم تعرف MAC الطرف التاني. ARP هو
// السؤال: «مين صاحب 192.168.1.1؟» — والجواب بثّ للكل.
// ==========================================================================
LAB.define({
  num: 29, id: 'arp', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h6l4 8h6"/><circle cx="6" cy="8" r="2"/><circle cx="18" cy="16" r="2"/></svg>',
  title: { ar: 'ARP: مين صاحب العنوان ده؟', en: 'ARP: who owns this address?' },
  subtitle: { ar: 'ARP · العناوين المحلية', en: 'ARP · local addresses' },
  card: {
    ar: 'سؤال بالبثّ، وجواب لصاحب السؤال. النتيجة تتخزن في كاش — ومفيش أي تحقق من هوية اللي بيرد.',
    en: 'A broadcast question, a unicast answer. The result goes into a cache, and nothing verifies who answered.'
  },
  fact: {
    ar: 'ARP (RFC 826) رسالة داخل إطار إيثرنت بنوع 0x0806، وحمولتها ٢٨ بايت: نوع العتاد htype (١ = إيثرنت)، نوع البروتوكول ptype (0x0800 = IPv4)، طول عنوان العتاد hlen (٦)، طول عنوان البروتوكول plen (٤)، العملية oper (١ = طلب، ٢ = رد)، عنوان العتاد للمُرسِل sha، عنوان IP للمُرسِل spa، عنوان العتاد للهدف tha (أصفار في الطلب)، عنوان IP للهدف tpa. الطلب بيتبعت لإطار إيثرنت بثّ (FF:FF:FF:FF:FF:FF) لأن المرسل مش عارف MAC التاني، والرد بيتبعت مباشرة للسائل. النتيجة بتتخزن في كاش ARP بمدة صلاحية (عادة دقايق). المشكلة الجوهرية: مفيش أي مصادقة — أي جهاز يقدر يبعت رد ARP يقول «أنا 192.168.1.1» وكل الأجهزة تصدّقه، وده أساس هجوم ARP spoofing والتنصّت على الشبكة المحلية. الحلول: ARP ثابت (static)، أو مراقبة DAI على السويتش، أو التشفير على الطبقة الأعلى (TLS) اللي بيمنع الاستفادة من التنصّت.',
    en: 'ARP (RFC 826) is a message inside an Ethernet frame with type 0x0806, and its payload is 28 bytes: hardware type htype (1 = Ethernet), protocol type ptype (0x0800 = IPv4), hardware address length hlen (6), protocol address length plen (4), operation oper (1 request, 2 reply), sender hardware address sha, sender protocol address spa, target hardware address tha (zeros in a request), and target protocol address tpa. The request goes to a broadcast Ethernet frame (FF:FF:FF:FF:FF:FF) because the sender does not know the other MAC, and the reply goes straight back to the asker. The result is cached with a lifetime of a few minutes. The fundamental problem: there is no authentication — any device can answer “I am 192.168.1.1” and every machine believes it, which is the basis of ARP spoofing and local-network interception. The answers are static ARP entries, switch-level DAI, or encryption above the link layer (TLS) that makes interception useless.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل من طلب لرد: عناوين الهدف بتتغيّر، والـ oper بيتغيّر من ١ لـ ٢. بعدها غيّر عنوان الهدف لعنوان مش موجود: مفيش رد، والكاش بيفضل فاضي — وده اللي بيسبب تأخير أول رزمة.',
    en: '<b>Try this:</b> switch from request to reply: the target fields change and oper goes from 1 to 2. Then set the target to an address nobody owns: no reply arrives, the cache stays empty, and that is what delays the first packet.'
  },
  rfcLabel: 'RFC 826',
  sourceLabel: 'RFC 826 (ARP); RFC 1042 (Ethernet framing)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc826.html',

  init: function (api) {
    var st = { op: 1, target: 1, warm: false };
    var HOSTS = { 1: { ip: [192, 168, 1, 1], mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] }, 2: { ip: [192, 168, 1, 20], mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff] } };
    var ME = { ip: [192, 168, 1, 100], mac: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e] };
    var cache = {};

    var body = api.card('wire', { ar: 'إطار إيثرنت + ARP', en: 'Ethernet frame plus ARP' }, 'RFC 826');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 3 });

    var tblBody = api.card('stage', { ar: 'كاش ARP', en: 'The ARP cache' }, '');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'عنوان IP', en: 'IP' }, { ar: 'عنوان MAC', en: 'MAC' }, { ar: 'المصدر', en: 'Source' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mOp = api.metric({ label: { ar: 'العملية', en: 'Operation' } });
    var mDst = api.metric({ label: { ar: 'إيثرنت الوجهة', en: 'Ethernet destination' } });
    var mCache = api.metric({ label: { ar: 'مدخلات الكاش', en: 'Cache entries' } });
    var mTime = api.metric({ label: { ar: 'زمن أول رزمة', en: 'First packet' }, unit: 'ms' });

    api.ui.segmented(api.panel, {
      label: { ar: 'العملية', en: 'Operation' }, value: '1',
      options: [{ value: '1', label: { ar: 'طلب (1)', en: 'request (1)' } }, { value: '2', label: { ar: 'رد (2)', en: 'reply (2)' } }],
      onchange: function (v) { st.op = Number(v); update(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الهدف', en: 'Target' }, value: '1',
      options: [{ value: '1', label: { ar: '192.168.1.1', en: '192.168.1.1' } }, { value: '2', label: { ar: '192.168.1.20', en: '192.168.1.20' } }, { value: '3', label: { ar: '192.168.1.77 (مش موجود)', en: '192.168.1.77 (nobody)' } }],
      onchange: function (v) { st.target = Number(v); update(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت ARP وشوف الرد', en: 'Send the ARP and see the reply' },
      onclick: function () { exchange(); }
    });
    api.ui.button(api.panel, { label: { ar: 'امسح الكاش', en: 'Clear the cache' }, kind: 'ghost', onclick: function () { cache = {}; log.add('ARP cache cleared', 'timer'); render(); } });

    function targetInfo() {
      if (st.target === 3) return { ip: [192, 168, 1, 77], mac: null };
      return HOSTS[st.target];
    }

    function update() {
      var t = targetInfo();
      var dstMac = st.op === 1 ? [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] : (t.mac || [0, 0, 0, 0, 0, 0]);
      var sha = st.op === 1 ? ME.mac : (t.mac || ME.mac);
      var spa = st.op === 1 ? ME.ip : t.ip;
      var tha = st.op === 1 ? [0, 0, 0, 0, 0, 0] : ME.mac;
      var arp = [0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, st.op].concat(sha, spa, tha, t.ip);
      var frame = dstMac.concat(ME.mac, [0x08, 0x06], arp);

      wire.set({ bytes: frame, fields: [
        { key: 'edst', name: { ar: 'MAC الوجهة', en: 'Destination MAC' }, bit: 0, bits: 48, meaning: { ar: st.op === 1 ? 'بثّ — السؤال لكل الأجهزة.' : 'عنوان السائل نفسه.', en: st.op === 1 ? 'Broadcast: the question goes to everyone.' : 'The asker’s own address.' }, rfc: 'RFC 826' },
        { key: 'esrc', name: { ar: 'MAC المصدر', en: 'Source MAC' }, bit: 48, bits: 48, meaning: { ar: 'عنوان عتاد المُرسِل.', en: 'The sender’s hardware address.' }, rfc: 'RFC 826' },
        { key: 'etype', name: { ar: 'EtherType', en: 'EtherType' }, bit: 96, bits: 16, meaning: { ar: '0x0806 = ARP.', en: '0x0806 = ARP.' }, rfc: 'RFC 894' },
        { key: 'htype', name: { ar: 'htype/ptype/hlen/plen', en: 'htype/ptype/hlen/plen' }, bit: 112, bits: 32, meaning: { ar: '١ إيثرنت، 0x0800 IPv4، ٦ بايت عتاد، ٤ بايت بروتوكول.', en: '1 Ethernet, 0x0800 IPv4, 6-byte hardware, 4-byte protocol.' }, rfc: 'RFC 826' },
        { key: 'oper', name: { ar: 'العملية', en: 'Operation' }, bit: 144, bits: 16, meaning: { ar: '١ = طلب، ٢ = رد.', en: '1 = request, 2 = reply.' }, rfc: 'RFC 826' },
        { key: 'sha', name: { ar: 'sha + spa', en: 'sha + spa' }, bit: 160, bits: 80, meaning: { ar: 'عنوان عتاد المُرسِل وعنوان IP بتاعه.', en: 'The sender’s hardware address and its IP.' }, rfc: 'RFC 826' },
        { key: 'tha', name: { ar: 'tha + tpa', en: 'tha + tpa' }, bit: 240, bits: 80, meaning: { ar: 'عنوان عتاد الهدف (أصفار في الطلب) وعنوان IP المطلوب.', en: 'The target hardware address (zeros in a request) and the IP being asked about.' }, rfc: 'RFC 826' }
      ], bitWords: 3, title: { ar: (st.op === 1 ? 'ARP request' : 'ARP reply') + ' — ' + frame.length + ' بايت', en: (st.op === 1 ? 'ARP request' : 'ARP reply') + ' — ' + frame.length + ' bytes' } });

      mOp.set(st.op === 1 ? api.t('طلب', 'request') : api.t('رد', 'reply'));
      mDst.set(st.op === 1 ? 'ff:ff:ff:ff:ff:ff' : (t.mac ? t.mac.map(function (x) { return LAB.hx(x); }).join(':') : '—'));
      render();
    }

    function exchange() {
      var t = targetInfo();
      log.add('→ ARP request: who has ' + t.ip.join('.') + '? tell ' + ME.ip.join('.'), 'send');
      if (!t.mac) {
        log.add('no host answers — the cache stays empty and the first packet is delayed or dropped', 'warn');
        mTime.set('timeout');
        return;
      }
      cache[t.ip.join('.')] = { mac: t.mac.map(function (x) { return LAB.hx(x); }).join(':'), src: 'ARP reply' };
      log.add('← ARP reply: ' + t.ip.join('.') + ' is at ' + cache[t.ip.join('.')].mac, 'recv');
      mTime.set('0.4');
      render();
    }

    function render() {
      var rows = Object.keys(cache).map(function (ip) { return [ip, cache[ip].mac, cache[ip].src]; });
      if (st.warm && !rows.length) { cache['192.168.1.1'] = { mac: '00:11:22:33:44:55', src: 'static' }; rows = [['192.168.1.1', '00:11:22:33:44:55', 'static']]; }
      tbl.set(rows.length ? rows : [['—', '—', 'empty']]);
      mCache.set(String(rows.length));
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ARP بسيط جدًا، وده بالظبط سبب مشكلته: مفيش أي تحقق. أي جهاز في الشبكة المحلية يقدر يدّعي أي عنوان IP، وكل الأجهزة تصدّقه. عشان كده الأمان الحقيقي لازم يبقى فوق الطبقة دي — التشفير — والشبكة المحلية نفسها تُعامَل كبيئة غير موثوقة.',
      '<b>Takeaway:</b> ARP is very simple, and that is exactly its problem: nothing is verified. Any device on the local network can claim any IP address and every machine believes it. That is why real security has to sit above this layer — encryption — and why the local network itself must be treated as untrusted.'));
  }
});
