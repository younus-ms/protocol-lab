// ==========================================================================
// المحطة ٢٦ — EDNS(0) والقطع والرجوع لـ TCP (RFC 6891، RFC 1035 §4.2.1)
// رسالة DNS أكبر من ٥١٢ بايت؟ إما الحجم المعلن في OPT يكفي، أو بتة TC
// بتشتغل والعميل بيعيد على TCP — ببادئة طولها ٢ بايت.
// ==========================================================================
LAB.define({
  num: 26, id: 'dns-edns-tcp', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h16M4 14h16M4 20h9"/><path d="M17 17l3 3-3 3"/></svg>',
  title: { ar: 'EDNS(0) والقطع والرجوع لـ TCP', en: 'EDNS(0), truncation and the fallback to TCP' },
  subtitle: { ar: 'DNS · أحجام الرسائل', en: 'DNS · message sizes' },
  card: {
    ar: 'UDP محدود بـ ٥١٢ بايت افتراضيًا. EDNS(0) بيقول «أنا أقدر أكبر»، ولو الرد أكبر من المعلن بتة TC بتحوّل الاستعلام لـ TCP.',
    en: 'UDP is capped at 512 bytes by default. EDNS(0) says “I can take more”, and if the answer still does not fit the TC bit sends the query to TCP.'
  },
  fact: {
    ar: 'الحد الأصلي لرسالة DNS على UDP هو ٥١٢ بايت (RFC 1035 §4.2.1)، وأي رد أكبر بيتقطع وبتتحدد بتة TC — والعميل ساعتها لازم يعيد الاستعلام على TCP، وبروتوكول TCP بيسبق كل رسالة ببادئة طولها ٢ بايت (§4.2.2). EDNS(0) (RFC 6891) حلّ المشكلة بسجل OPT في القسم الإضافي: الاسم جذر (بايت صفر)، النوع ٤١، وحقل CLASS بيحمل أقصى حجم UDP اللي الطرف مستعد يستقبله (payload size)، وحقل TTL مقسّم: extended RCODE (٨ بت) + version (٨ بت) + flags (١٦ بت، منها بتة DO لـ DNSSEC). الحد العملي الموصى به اليوم ١٢٣٢ بايت (RFC 9715 / ممارسات المتصفحات) — كفاية لتفادي التجزئة على IPv6 مع هامش أمان. لو الرد أكبر من المعلن، السيرفر بيقطع وبيحدد TC، والعميل بيعيد على TCP.',
    en: 'The original DNS over UDP limit is 512 bytes (RFC 1035 §4.2.1); a larger response is truncated and the TC bit is set, at which point the client must retry over TCP, where every message is prefixed with a two-byte length (§4.2.2). EDNS(0) (RFC 6891) fixed this with an OPT record in the additional section: the root name (a single zero byte), type 41, a CLASS field carrying the largest UDP payload the sender will accept, and a TTL field split into extended RCODE (8 bits), version (8 bits) and flags (16 bits, including the DO bit for DNSSEC). The recommended practical limit today is 1232 bytes, which avoids IPv6 fragmentation with a safety margin. If the answer is larger than advertised, the server truncates, sets TC, and the client retries over TCP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي حجم الرد ١٥٠٠ بايت والحجم المعلن ٥١٢: بتة TC بتشتغل، والاستعلام بيتحوّل لـ TCP ببادئة ٢ بايت. بعدها ارفع المعلن لـ ١٢٣٢: الرد بيوصل على UDP بدون قطع.',
    en: '<b>Try this:</b> set the answer to 1500 bytes with 512 advertised: the TC bit comes on and the query moves to TCP with a two-byte prefix. Then advertise 1232: the answer arrives over UDP without truncation.'
  },
  rfcLabel: 'RFC 6891 · RFC 1035 §4.2',
  sourceLabel: 'RFC 6891 §6.1 (OPT record), RFC 1035 §4.2.1–4.2.2 (UDP limit, TCP framing)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1',

  init: function (api) {
    var st = { udpSize: 512, answerSize: 1500, edns: true };

    var body = api.card('wire', { ar: 'سجل OPT في القسم الإضافي', en: 'The OPT record in the additional section' }, 'RFC 6891 §6.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 2 });

    var tcpBody = api.card('stage', { ar: 'على TCP: بادئة الطول', en: 'On TCP: the length prefix' }, 'RFC 1035 §4.2.2');
    var tcpWire = LAB.wire(tcpBody, { bytes: [], fields: [], bitWords: 1 });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم المعلن', en: 'Advertised' }, unit: 'B' });
    var mAns = api.metric({ label: { ar: 'حجم الرد', en: 'Answer size' }, unit: 'B' });
    var mTc = api.metric({ label: { ar: 'بتة TC', en: 'TC bit' } });
    var mPath = api.metric({ label: { ar: 'النقل', en: 'Transport' } });

    api.ui.toggle(api.panel, { label: { ar: 'إرسال EDNS(0)', en: 'Send EDNS(0)' }, value: true, onchange: function (v) { st.edns = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'أقصى حجم UDP معلن', en: 'Advertised UDP size' }, min: 512, max: 4096, step: 16, value: 512, format: function (v) { return LAB.fmt(v) + ' B'; }, oninput: function (v) { st.udpSize = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'حجم الرد المطلوب', en: 'Answer size' }, min: 100, max: 4096, step: 50, value: 1500, format: function (v) { return LAB.fmt(v) + ' B'; }, oninput: function (v) { st.answerSize = v; update(); } });

    function update() {
      // OPT: NAME=0، TYPE=41، CLASS=حجم UDP، TTL=(extRCODE<<24)|(version<<16)|flags، RDLENGTH=0
      var size = st.edns ? st.udpSize : 512;
      var opt = [0x00, 0x00, 0x29, (size >> 8) & 255, size & 255, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
      var fields = [
        { key: 'name', name: { ar: 'NAME = الجذر', en: 'NAME = root' }, bit: 0, bits: 8, meaning: { ar: 'بايت صفر — سجل OPT دايمًا على الجذر.', en: 'A single zero byte: the OPT record always sits at the root.' }, rfc: 'RFC 6891 §6.1.2' },
        { key: 'type', name: { ar: 'TYPE = 41', en: 'TYPE = 41' }, bit: 8, bits: 16, meaning: { ar: '٠x0029 = OPT.', en: '0x0029 = OPT.' }, rfc: 'RFC 6891 §6.1.2' },
        { key: 'class', name: { ar: 'CLASS = حجم UDP', en: 'CLASS = UDP payload size' }, bit: 24, bits: 16, meaning: { ar: 'أقصى رسالة UDP اللي المُرسِل مستعد يستقبلها — هنا ' + size + ' بايت.', en: 'The largest UDP message the sender will accept — here ' + size + ' bytes.' }, rfc: 'RFC 6891 §6.2.3' },
        { key: 'ttl', name: { ar: 'TTL = RCODE ممتد + إصدار + أعلام', en: 'TTL = extended RCODE + version + flags' }, bit: 40, bits: 32, meaning: { ar: '٨ بت RCODE ممتد، ٨ بت إصدار (٠ لـ EDNS0)، ١٦ بت أعلام (منها DO).', en: '8 bits extended RCODE, 8 bits version (0 for EDNS0), 16 bits flags (including DO).' }, rfc: 'RFC 6891 §6.1.3' },
        { key: 'rdlen', name: { ar: 'RDLENGTH', en: 'RDLENGTH' }, bit: 72, bits: 16, meaning: { ar: 'صفر لما مفيش خيارات.', en: 'Zero when there are no options.' }, rfc: 'RFC 6891 §6.1.2' }
      ];
      wire.set({ bytes: opt, fields: fields, bitWords: 2, title: { ar: 'OPT — ' + (st.edns ? 'EDNS(0) مفعّل، الحجم ' + size + ' بايت' : 'بدون EDNS (٥١٢ افتراضيًا)'), en: 'OPT — ' + (st.edns ? 'EDNS(0) on, size ' + size + ' bytes' : 'no EDNS (512 by default)') } });

      var tc = st.answerSize > size;
      var tcpBytes = [((st.answerSize >> 8) & 255), st.answerSize & 255, 0x1a, 0x2b, 0x81, 0x80];
      tcpWire.set({ bytes: tcpBytes, fields: [
        { key: 'len', name: { ar: 'بادئة الطول', en: 'Length prefix' }, bit: 0, bits: 16, meaning: { ar: 'طول رسالة DNS كاملة — إلزامية على TCP لأن TCP تدفّق مش رسائل.', en: 'The length of the whole DNS message — mandatory over TCP because TCP is a stream, not messages.' }, rfc: 'RFC 1035 §4.2.2' },
        { key: 'id', name: { ar: 'معرّف الرسالة', en: 'Message ID' }, bit: 16, bits: 16, meaning: { ar: 'نفس معرّف الاستعلام الأصلي.', en: 'The same ID as the original query.' }, rfc: 'RFC 1035 §4.1.1' },
        { key: 'flags', name: { ar: 'أعلام الرد', en: 'Response flags' }, bit: 32, bits: 16, meaning: { ar: 'QR=1 مع RCODE ٠.', en: 'QR=1 with RCODE 0.' }, rfc: 'RFC 1035 §4.1.1' }
      ], bitWords: 1, title: { ar: 'على TCP — البادئة ' + st.answerSize + ' بايت', en: 'On TCP — prefix says ' + st.answerSize + ' bytes' } });

      mSize.set(String(size)); mAns.set(String(st.answerSize));
      mTc.set(tc ? '1 (مقطوع)' : '0');
      mPath.set(tc ? 'TCP' : 'UDP');
      if (tc) {
        log.add('answer ' + st.answerSize + ' B > advertised ' + size + ' B → TC=1, client retries over TCP', 'warn');
        log.add('TCP: 2-byte length prefix ' + st.answerSize + ', then the full message', 'send');
      } else {
        log.add('answer ' + st.answerSize + ' B fits in ' + size + ' B → UDP, no truncation', 'recv');
      }
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> DNS اختار UDP للسرعة، فاحتاج آلية للحجم: EDNS(0) بيعلن سعة أكبر، وبتة TC بتقول «مش كفاية، جرّب TCP». الرقم ١٢٣٢ مش عشوائي — هو أكبر حجم آمن لتفادي تجزئة IPv6. أي نظام DNS بيتعامل مع الحجم غلط بيتحوّل لهدف سهل لهجمات التضخيم.',
      '<b>Takeaway:</b> DNS chose UDP for speed and therefore needed a size mechanism: EDNS(0) advertises more capacity and the TC bit says “not enough, try TCP”. The number 1232 is not arbitrary — it is the largest safe size that avoids IPv6 fragmentation. A DNS system that handles size badly becomes an easy target for amplification attacks.'));
  }
});
