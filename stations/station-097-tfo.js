// ==========================================================================
// المحطة ٩٧ — TCP Fast Open (RFC 7413 §3–§4)
// الكوكي بيخلي البيانات تمشي مع SYN نفسه: صفر RTT بدل واحد.
// الخطر: إعادة إرسال SYN بنفس البيانات ممكن تتنفّذ مرتين.
// ==========================================================================
LAB.define({
  num: 97, id: 'tfo', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h13"/><path d="M12 7l5 5-5 5"/><path d="M20 5v14"/></svg>',
  title: { ar: 'TCP Fast Open: بيانات جوّه SYN', en: 'TCP Fast Open: data inside the SYN' },
  subtitle: { ar: 'TFO · الكوكي وصفر RTT', en: 'TFO · cookies and zero RTT' },
  card: {
    ar: 'بعد أول مرة، الكلاينت بياخد كوكي، وبيبعت البيانات مع SYN نفسه — توفير RTT كامل، بس بتكلفة تكرار محتمل.',
    en: 'After the first time the client holds a cookie and sends data with the SYN itself — a whole RTT saved, at the cost of possible duplication.'
  },
  fact: {
    ar: 'TCP Fast Open (RFC 7413) بيقلّل زمن بدء الاتصال باستخدام كوكي مشفّر. المرة الأولى عادية: الكلاينت بيبعت SYN ومعاه خيار TFO (النوع 34، طول 2) فاضي — طلب كوكي. السيرفر بيرد بكوكي في SYN-ACK (نفس الخيار بطول 6 لـ 10 بايت). المرات اللي بعدها: الكلاينت بيبعت SYN + خيار TFO + الكوكي + البيانات نفسها في نفس القطعة. السيرفر بيتحقق من الكوكي (HMAC على عنوان الكلاينت وبورت مخزّي في السيرفر)، ولو صح بيسلّم البيانات للتطبيق على طول قبل ما المصافحة تخلص — يعني التطبيق بيرد قبل ما الـ ACK النهائي يوصل، فتوفير RTT كامل. الفايدة الحقيقية مش في مصافحة TCP نفسها، لكن في إن HTTP مثلاً بيقدر يبعت الطلب بدل ما يستنى دورة كاملة. المخاطر والحلول: (١) التكرار — لو SYN ضاع واتعاد، السيرفر ممكن يستلم نفس البيانات مرتين. الحل: السيرفر لازم يمنع تكرار نفس (الكوكي + البيانات) في نافذة زمنية، والتطبيق لازم يكون idempotent أو يتحقق. (٢) الكوكي بيتربط بعنوان IP، فلو العنوان اتغيّر (موبايل) الكوكي يترفض ويرجع للمصافحة العادية. (٣) بعض الجدران النارية بترمي SYN اللي فيه بيانات — فالمحاولة بترجع عادية. (٤) مفيش تشفير في الكوكي نفسه — الحماية إنه HMAC بمفتاح سيرفر. تفعيله في لينكس: net.ipv4.tcp_fastopen = 3 (كلاينت + سيرفر)، وفي nginx: listen 443 ssl fastopen=256.',
    en: 'TCP Fast Open (RFC 7413) shortens connection setup with an encrypted cookie. The first time is ordinary: the client sends a SYN carrying the TFO option (kind 34, length 2) empty — a cookie request. The server answers with a cookie in its SYN-ACK (same option, length 6 to 10). Every time after, the client sends SYN + TFO option + cookie + the data itself in one segment. The server validates the cookie (an HMAC over the client address and port, keyed on the server), and if it checks out it hands the data to the application before the handshake finishes — the application can answer before the final ACK arrives, saving a whole RTT. The real gain is not in the handshake itself but in HTTP, where the request can ride along instead of waiting a full round. The risks and their answers: (1) Duplication — if the SYN is lost and retried, the server may see the same data twice. The answer: the server must reject a repeated (cookie + data) inside a time window, and the application must be idempotent or verify. (2) The cookie is bound to the client IP, so a changed address (mobile) makes it invalid and falls back to the ordinary handshake. (3) Some firewalls drop SYNs that carry data — the attempt falls back. (4) The cookie itself is not secret traffic — it is protected by being an HMAC under a server key. On Linux: net.ipv4.tcp_fastopen = 3 (client and server); in nginx: listen 443 ssl fastopen=256.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين «مصافحة عادية» و«TFO» وشوف عدد القطع والـ RTT. بعد كده فعّل «SYN ضاع» — وشوف ليه السيرفر لازم يرفض نفس البيانات مرتين.',
    en: '<b>Try this:</b> switch between an ordinary handshake and TFO and watch the segment count and RTT. Then turn on a lost SYN — and see why the server must refuse the same data twice.'
  },
  rfcLabel: 'RFC 7413 §4',
  sourceLabel: 'RFC 7413 §3 (the cookie), §4.1 (client), §4.2 (server), §4.3 (duplicate handling), RFC 9293 §3.5 (TFO in the TCP RFC)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7413.html#section-4',

  init: function (api) {
    var st = { tfo: true, lost: false, rtt: 30 };

    var wireBody = api.card('wire', { ar: 'الـ SYN ومعاه بيانات', en: 'The SYN with data' }, 'RFC 7413 §4.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'التبادل', en: 'The exchange' }, 'RFC 7413 §4');
    var seq = LAB.seq(seqBody, { peers: [{ id: 'c', label: { ar: 'الكلاينت', en: 'Client' } }, { id: 's', label: { ar: 'السيرفر', en: 'Server' } }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSeg = api.metric({ label: { ar: 'قطع', en: 'Segments' } });
    var mRtt = api.metric({ label: { ar: 'RTT قبل البيانات', en: 'RTT before data' } });
    var mMs = api.metric({ label: { ar: 'الوقت', en: 'Time' }, unit: 'ms' });
    var mSave = api.metric({ label: { ar: 'التوفير', en: 'Saved' }, unit: 'ms' });

    api.ui.toggle(api.panel, {
      label: { ar: 'TFO', en: 'TFO' }, value: true,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { st.tfo = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'SYN ضاع', en: 'SYN lost' }, value: false,
      onLabel: { ar: 'ضاع', en: 'lost' }, offLabel: { ar: 'وصل', en: 'delivered' },
      onchange: function (v) { st.lost = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'RTT', en: 'RTT' }, min: 5, max: 200, step: 5, value: 30,
      format: function (v) { return v + ' ms'; },
      oninput: function (v) { st.rtt = v; build(); }
    });

    var GET = 'GET / HTTP/1.1\r\nhost: example.com\r\n';

    function build() {
      var opt;
      if (st.tfo) opt = [0x22, 0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00];  // kind 34, len 10, cookie 8
      else opt = [];
      var tcpLen = 20 + opt.length;
      var data = [];
      if (st.tfo) for (var i = 0; i < GET.length; i++) data.push(GET.charCodeAt(i) & 127);
      var bytes = [0xD4, 0x31, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ((tcpLen / 4) << 4) & 255, 0x02, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00].concat(opt).concat(data);

      var fields = [
        { key: 'sport', name: { ar: 'Source port', en: 'Source port' }, bit: 0, bits: 16, value: '54321', meaning: { ar: 'البورت العشوائي بتاع الكلاينت.', en: 'The client ephemeral port.' }, rfc: 'RFC 9293 §3.1' },
        { key: 'seq', name: { ar: 'Sequence', en: 'Sequence' }, bit: 32, bits: 32, value: '1', meaning: { ar: 'في TFO الـ SYN بيستهلك رقم تسلسلي، والبيانات اللي معاه بتبدأ من الرقم اللي بعده.', en: 'Under TFO the SYN still consumes a sequence number, and the data with it starts from the next one.' }, rfc: 'RFC 7413 §4.1' },
        { key: 'off', name: { ar: 'Data Offset', en: 'Data offset' }, bit: 96, bits: 4, value: String(tcpLen / 4), meaning: { ar: (tcpLen / 4) + ' × ٤ = ' + tcpLen + ' بايت رأس — لأن فيه خيار TFO.', en: (tcpLen / 4) + ' × 4 = ' + tcpLen + '-byte header — because the TFO option is present.' }, rfc: 'RFC 9293 §3.1' },
        { key: 'flags', name: { ar: 'Flags', en: 'Flags' }, bit: 104, bits: 8, value: 'SYN', meaning: { ar: 'SYN بس — البيانات جوه SYN من غير ACK. ده جوهر TFO.', en: 'SYN alone — data inside a SYN with no ACK. That is the heart of TFO.' }, rfc: 'RFC 7413 §4.1' },
        { key: 'opt', name: { ar: 'خيار TFO', en: 'TFO option' }, bit: 160, bits: opt.length * 8, meaning: { ar: st.tfo ? 'النوع 34، الطول ١٠، ثم ٨ بايت كوكي — السيرفر بيتحقق منها قبل ما يسلّم البيانات.' : 'مفيش خيار — مصافحة عادية، والبيانات بتستنى ما الاتصال يخلص.', en: st.tfo ? 'Kind 34, length 10, then an 8-byte cookie — the server checks it before handing over the data.' : 'No option — an ordinary handshake, and the data waits until the connection is up.' }, rfc: 'RFC 7413 §3' },
        { key: 'data', name: { ar: 'البيانات', en: 'Data' }, bit: (160 + opt.length * 8), bits: data.length * 8, meaning: { ar: st.tfo ? data.length + ' بايت HTTP طلب حقيقي مع SYN — ده اللي بيوفر الـ RTT.' : 'مفيش بيانات — بتستنى ACK.', en: st.tfo ? data.length + ' bytes of a real HTTP request riding the SYN — that is the RTT saving.' : 'No data — it waits for the ACK.' }, rfc: 'RFC 7413 §4.1' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: (st.tfo ? 'SYN + بيانات' : 'SYN عادي') + ' — ' + bytes.length + ' بايت', en: (st.tfo ? 'SYN + data' : 'Plain SYN') + ' — ' + bytes.length + ' bytes' } });

      seq.clear();
      seq.add({ from: 'c', to: 's', label: 'SYN' + (st.tfo ? ' + cookie + GET /' : ''), note: st.tfo ? 'بيانات من أول قطعة' : '' });
      seq.add({ from: 's', to: 'c', label: 'SYN-ACK' + (st.tfo ? ' + cookie' : '') });
      seq.add({ from: 'c', to: 's', label: 'ACK' });
      if (st.tfo) seq.add({ from: 's', to: 'c', label: '200 OK', note: 'اتبعتها قبل ما الـ ACK يوصل', color: 'rgba(90,220,140,.9)' });
      if (st.lost) {
        seq.add({ from: 'c', to: 's', label: 'SYN + cookie + GET / (إعادة)', note: 'نفس البيانات تاني', dashed: true, color: 'rgba(247,178,63,.9)' });
      }

      var segs = st.tfo ? 3 : 4;
      var before = st.tfo ? 0 : st.rtt;
      var total = st.tfo ? st.rtt + st.rtt : st.rtt * 3;

      mSeg.set(String(segs));
      mRtt.set(st.tfo ? '0' : '1');
      mMs.set(String(total));
      mSave.set(String(st.rtt));

      log.clear();
      if (st.tfo) {
        log.add(api.t('TFO: البيانات في أول SYN — التطبيق بيستلمها قبل نهاية المصافحة، فتوفير RTT = ' + st.rtt + ' مللي.', 'TFO: data in the first SYN — the application gets it before the handshake ends, saving an RTT of ' + st.rtt + ' ms.'), 'ok');
      } else {
        log.add(api.t('مصافحة عادية: البيانات بتستنى ما المصافحة تخلص — RTT زيادة في كل اتصال جديد.', 'Ordinary handshake: data waits for the handshake to finish — one extra RTT on every new connection.'), 'send');
      }
      if (st.lost && st.tfo) {
        log.add(api.t('SYN ضاع: الكلاينت بيعيد نفس البيانات، والسيرفر بيشوفها تاني. لازم يرفض تكرار (كوكي + بيانات) في نافذة زمنية، والتطبيق لازم يكون idempotent.', 'The SYN was lost: the client resends the same data and the server sees it twice. It must refuse a repeated (cookie + data) inside a window, and the application must be idempotent.'), 'err');
        log.add(api.t('عشان كده TFO بيتفعّل بحرص على طلبات GET بس، ومش على POST بيغيّر حاجة.', 'That is why TFO gets turned on carefully for GET requests and not for POSTs that change something.'), 'warn');
      }
      log.add(api.t('الكوكي مربوط بعنوان IP — لو العنوان اتغيّر (شبكة موبايل) الكوكي يترفض ويرجع المصافحة العادية من غير أي خطأ.', 'The cookie is bound to the client IP — a changed address (mobile) makes it invalid and the connection falls back to a normal handshake with no error.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TFO بيوفر RTT كامل بأمان نسبي: كوكي مربوط بالعنوان، وبيانات idempotent. الفايدة الأكبر في الاتصالات القصيرة المتكررة — ومخاطره محصورة في التكرار.',
      '<b>Takeaway:</b> TFO saves a full RTT at modest risk: an address-bound cookie and idempotent data. The gain is largest on short repeated connections, and the risk is confined to duplication.'));
  }
});
