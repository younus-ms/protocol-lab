// ==========================================================================
// المحطة ٨٧ — DNS over HTTPS (RFC 8484)
// DoH بيلفّ رسالة DNS جوه طلب HTTP — عشان تبقى مشفّرة ومختلطة مع باقي
// الترافيك. الفايدة خصوصية، والثمن إن كل استعلام بقى طلب HTTP كامل.
// ==========================================================================
LAB.define({
  num: 87, id: 'doh', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="16" rx="3"/><path d="M8 9h8M8 12h8M8 15h5"/></svg>',
  title: { ar: 'DoH: استعلام DNS جوّه HTTP', en: 'DoH: a DNS query inside HTTP' },
  subtitle: { ar: 'DNS over HTTPS · RFC 8484', en: 'DNS over HTTPS · RFC 8484' },
  card: {
    ar: 'نفس رسالة DNS بالبايت، بس ملفوفة في POST لـ application/dns-message — فبقت مشفّرة ومختلطة.',
    en: 'The same DNS message in bytes, wrapped in a POST of application/dns-message — now encrypted and mixed in.'
  },
  fact: {
    ar: 'DoH (RFC 8484) بيستخدم HTTPS عادي (بورت ٤٤٣) لنقل رسائل DNS. الطريقة المفضّلة: POST على مسار زي /dns-query مع content-type: application/dns-message، والجسم هو رسالة DNS بالبايت زي ما هي (من غير أي تغليف إضافي). الطريقة التانية: GET مع ?dns=<base64url للرسالة> — أسهل في الكاش لكن الطول محدود. الرد: application/dns-message، ونفس رأس الرسالة DNS. القواعد: الـ ID في رأس DNS بيبقى صفر في DoH (لأن HTTP عنده معرّف طلب خاص)، والـ TTL في الرد بيتحوّل لـ Cache-Control (max-age = TTL) عشان كاش HTTP يشتغل صح. الفايدة: الاستعلامات مشفّرة (TLS) ومختلطة مع باقي ترافيك الموقع، فمحدش يقدر يشوف إنت بتفتح إيه — ولا حتى يعرف إنه استعلام DNS. العيب: كل استعلام بقى طلب HTTPS كامل (رأس HTTP/2 أو 3 + TLS)، والـ DNS بقى مركزي عند مزوّد واحد بدل ما يكون موزّع، وكمان بيصعّب فلترة الشركات. والملاحظة المهمة: DoH بيحمي الاستعلام، مش الاستجابة من التزوير — وده شغل DNSSEC.',
    en: 'DoH (RFC 8484) uses ordinary HTTPS (port 443) to carry DNS messages. The preferred method: POST to a path such as /dns-query with content-type: application/dns-message, the body being the DNS message bytes exactly as they are (no extra wrapping). The other method: GET with ?dns=<base64url of the message> — easier to cache but length-limited. The reply is application/dns-message, the same DNS message header. The rules: the DNS message id is zero in DoH (HTTP has its own request identity), and the answer’s TTL becomes Cache-Control (max-age = TTL) so HTTP caches behave correctly. The gain: queries are encrypted by TLS and mixed with ordinary site traffic, so nobody can see what you open — or even that it is a DNS query. The cost: every lookup is now a full HTTPS request (an HTTP/2 or 3 header plus TLS), DNS is centralised at one provider instead of distributed, and corporate filtering gets harder. And the important note: DoH protects the query, not the answer from forgery — that is DNSSEC’s job.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين POST وGET وشوف الفرق: GET بيحط الرسالة base64url في العنوان (أسهل للكاش، وأطول)، وPOST بيحطها في الجسم. وبص على الـ ID: صفر في DoH — HTTP عنده معرّف طلبه الخاص.',
    en: '<b>Try this:</b> switch between POST and GET and see the difference: GET puts the message base64url in the URL (easier to cache, longer), POST puts it in the body. And look at the id: zero in DoH — HTTP has its own request identity.'
  },
  rfcLabel: 'RFC 8484 §4',
  sourceLabel: 'RFC 8484 §4 (the DoH API), §5 (caching), RFC 1035 §4.1 (DNS message), RFC 9114 (HTTP/3)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8484.html#section-4',

  init: function (api) {
    var st = { get: false };

    var wireBody = api.card('wire', { ar: 'الطلب على السلك', en: 'The request on the wire' }, 'RFC 8484 §4.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'المقارنة', en: 'The comparison' }, 'RFC 8484');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'البند', en: 'Item' }, { ar: 'DNS عادي', en: 'Plain DNS' }, { ar: 'DoH', en: 'DoH' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mOver = api.metric({ label: { ar: 'زيادة', en: 'Overhead' }, unit: 'B' });
    var mId = api.metric({ label: { ar: 'DNS ID', en: 'DNS id' } });
    var mCache = api.metric({ label: { ar: 'Cache', en: 'Cache' }, unit: 's' });

    api.ui.segmented(api.panel, {
      label: { ar: 'الطريقة', en: 'Method' }, value: 'post',
      options: [{ value: 'post', label: { ar: 'POST', en: 'POST' } },
                { value: 'get', label: { ar: 'GET', en: 'GET' } }],
      onchange: function (v) { st.get = v === 'get'; build(); }
    });

    // رسالة DNS استعلام A لـ example.com (ID = 0 في DoH)
    function dnsQuery() {
      var q = [0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
      var name = [7].concat('example'.split('').map(function (c) { return c.charCodeAt(0); }))
        .concat([3]).concat('com'.split('').map(function (c) { return c.charCodeAt(0); })).concat([0]);
      return q.concat(name, [0, 1, 0, 1]);
    }

    function b64url(bytes) {
      var s = '';
      for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
      return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function build() {
      var msg = dnsQuery();
      var text, bytes, fields;
      if (!st.get) {
        var head = 'POST /dns-query HTTP/2\r\ncontent-type: application/dns-message\r\naccept: application/dns-message\r\ncontent-length: ' + msg.length + '\r\n\r\n';
        bytes = [];
        for (var i = 0; i < head.length; i++) bytes.push(head.charCodeAt(i) & 127);
        var offBody = bytes.length;
        bytes = bytes.concat(msg);
        fields = [
          { key: 'req', name: { ar: 'رأس HTTP', en: 'HTTP header' }, bit: 0, bits: 40 * 8, meaning: { ar: 'POST /dns-query — الطلب شكله زي أي طلب API، فمحدش يعرف إنه DNS.', en: 'POST /dns-query — the request looks like any API call, so nobody knows it is DNS.' }, rfc: 'RFC 8484 §4.1' },
          { key: 'ct', name: { ar: 'content-type', en: 'content-type' }, bit: 40 * 8, bits: (offBody - 40) * 8, meaning: { ar: 'application/dns-message — النوع الوحيد المسموح.', en: 'application/dns-message — the only allowed type.' }, rfc: 'RFC 8484 §6' },
          { key: 'body', name: { ar: 'رسالة DNS', en: 'The DNS message' }, bit: offBody * 8, bits: msg.length * 8, meaning: { ar: 'نفس رسالة DNS بالبايت: رأس بـ ID = ٠، ثم السؤال A example.com.', en: 'The DNS message in bytes: a header with id 0, then the A question for example.com.' }, rfc: 'RFC 8484 §4.1' }
        ];
      } else {
        var b = b64url(msg);
        text = 'GET /dns-query?dns=' + b + ' HTTP/2\r\naccept: application/dns-message\r\n\r\n';
        bytes = [];
        for (var k = 0; k < text.length; k++) bytes.push(text.charCodeAt(k) & 127);
        fields = [
          { key: 'req', name: { ar: 'سطر الطلب', en: 'Request line' }, bit: 0, bits: (text.indexOf('?') + 5) * 8, meaning: { ar: 'GET — الرسالة في العنوان base64url.', en: 'GET — the message rides in the URL as base64url.' }, rfc: 'RFC 8484 §4.1' },
          { key: 'q', name: { ar: 'الاستعلام', en: 'The query' }, bit: (text.indexOf('?') + 5) * 8, bits: b.length * 8, meaning: { ar: b.length + ' حرف base64url — والعنوان بيتسجل في logs، فده أضعف خصوصية من POST.', en: b.length + ' base64url characters — and URLs get logged, so this is weaker for privacy than POST.' }, rfc: 'RFC 8484 §4.1' }
        ];
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: 'DoH ' + (st.get ? 'GET' : 'POST') + ' — ' + bytes.length + ' بايت', en: 'DoH ' + (st.get ? 'GET' : 'POST') + ' — ' + bytes.length + ' bytes' } });

      tbl.set([
        { cells: [api.t('البورت', 'Port'), '53 (UDP/TCP)', '443 (TCP)'], on: true },
        { cells: [api.t('مشفّر', 'Encrypted'), api.t('لأ (إلا DoT)', 'no (except DoT)'), api.t('نعم (TLS)', 'yes (TLS)')] },
        { cells: [api.t('DNS ID', 'DNS id'), api.t('عشوائي', 'random'), '0'] },
        { cells: [api.t('الكاش', 'Caching'), api.t('TTL', 'TTL'), api.t('Cache-Control', 'Cache-Control')] },
        { cells: [api.t('الزيادة', 'Overhead'), api.t('~٠', '~0'), api.t('~٥٠ بايت+', '~50 bytes+')] }
      ]);
      mSize.set(String(bytes.length));
      mOver.set(String(st.get ? 60 : 50));
      mId.set('0');
      mCache.set('300');
      log.clear();
      log.add(api.t('DoH ' + (st.get ? 'GET' : 'POST') + ' · ' + bytes.length + ' بايت (رسالة DNS ' + msg.length + ' بايت بس)', 'DoH ' + (st.get ? 'GET' : 'POST') + ' · ' + bytes.length + ' bytes (the DNS message itself is only ' + msg.length + ')'), 'send');
      log.add(api.t('الاستعلام مشفّر ومختلط: محدش يعرف إنت بتسأل عن إيه — ولا إنك بتسأل DNS أصلًا.', 'The query is encrypted and blended: nobody knows what you asked — or that you asked DNS at all.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> DoH مش بروتوكول DNS جديد — هو نفس الرسالة جوّه HTTPS. الفايدة خصوصية حقيقية والثمن زيادة حجم ومركزية. ومهم تفهم: DoH بيحمي «مين بيسأل إيه»، مش «هل الإجابة صح» — التزوير شغل DNSSEC.',
      '<b>Takeaway:</b> DoH is not a new DNS protocol — it is the same message inside HTTPS. The gain is real privacy and the cost is size and centralisation. And keep the distinction: DoH protects who asked what, not whether the answer is right — forgery is DNSSEC’s problem.'));
  }
});
