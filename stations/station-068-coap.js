// ==========================================================================
// المحطة ٦٨ — CoAP: HTTP لأجهزة صغيرة (RFC 7252)
// CoAP بيشتغل على UDP، ورأسه ٤ بايت بس، وبيعيد استخدام أفكار HTTP
// (GET/POST وأكواد) بشكل مضغوط — عشان جهاز بطارية على شبكة سيئة.
// ==========================================================================
LAB.define({
  num: 68, id: 'coap', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="7" width="7" height="10" rx="1"/><rect x="14" y="7" width="7" height="10" rx="1"/><path d="M10 12h4"/></svg>',
  title: { ar: 'CoAP: طلب HTTP في ٤ بايت', en: 'CoAP: an HTTP request in four bytes' },
  subtitle: { ar: 'CoAP · رسائل على UDP', en: 'CoAP · messages over UDP' },
  card: {
    ar: 'رأس ٤ بايت: نسخة ونوع وكود ومعرّف رسالة، والخيارات بترميز فروق — عشان الطلب كله يمشي في حزمة واحدة.',
    en: 'A four-byte header: version, type, code and message id, with options delta-encoded — so a whole request fits in one datagram.'
  },
  fact: {
    ar: 'CoAP (RFC 7252) على UDP بورت ٥٦٨٣. الرأس ٤ بايت: Ver (٢ بت = ١)، Type (٢ بت: ٠ CON، ١ NON، ٢ ACK، ٣ RST)، TKL (٤ بت = طول الـ token، ٠–٨)، Code (٨ بت: من ٠.٠١ لـ ٧.٣١ — الطريقة في أول ٣ بت والتفصيل في آخر ٥، فـ GET = 0.01 = 0x01، POST = 0.02 = 0x02، PUT = 0.03، DELETE = 0.04، والردود 2.05 = 0x45 (Content)، 4.04 = 0x84، 5.00 = 0xA0)، Message ID (١٦ بت — للكشف عن التكرار)، ثم Token (٠–٨ بايت — بيربط الطلب بالرد لما يكون فيه أكتر من طلب)، ثم الخيارات، ثم 0xFF (علامة الحمولة) والحمولة. الخيارات بترميز ذكي: كل خيار بيبدأ ببايت فيه delta (٤ بت — الفرق بين رقمه والخيار اللي قبله) وlength (٤ بت)، فـ Uri-Path (رقم ١١) لو جاي بعد Uri-Host (٣) بيتكتب delta = ٨. الأرقام الكبيرة (زي Uri-Path ١١) لما تيجي الأولى بتتكتب ٠xB1 + امتداد. والفرق المهم عن HTTP: CoAP بيراعي إن UDP مش موثوق — فـ CON بيتبعتله ACK، وإعادة الإرسال بعد timeout عشوائي، وكشف التكرار بالـ Message ID. وبيعتمد على DTLS (وليس TLS) للتأمين.',
    en: 'CoAP (RFC 7252) runs on UDP port 5683. The header is 4 bytes: Ver (2 bits = 1), Type (2 bits: 0 CON, 1 NON, 2 ACK, 3 RST), TKL (4 bits = token length, 0–8), Code (8 bits: 0.01 to 7.31 — the method in the top 3 bits and the detail in the bottom 5, so GET = 0.01 = 0x01, POST = 0.02 = 0x02, PUT = 0.03, DELETE = 0.04, and responses 2.05 = 0x45 (Content), 4.04 = 0x84, 5.00 = 0xA0), Message ID (16 bits — duplicate detection), then the token (0–8 bytes — ties a request to its reply when several are in flight), then options, then 0xFF (the payload marker) and the payload. Options are encoded cleverly: each starts with a byte holding a delta (4 bits — the difference from the previous option’s number) and a length (4 bits), so Uri-Path (number 11) after Uri-Host (3) is written with delta 8. Large numbers first in the list use a 0xB1 prefix plus an extension byte. The real difference from HTTP: CoAP accounts for UDP being unreliable — CON gets an ACK, retransmission uses a randomised timeout, and duplicates are caught by message id. And it secures with DTLS, not TLS.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين GET وPOST وشوف حقل الكود بيتغيّر (٠x٠١ مقابل ٠x٠٢)، والحمولة بتظهر مع POST بس. بعد كده بدّل النوع من CON لـ NON وشوف إن مفيش ACK — يعني مفيش ضمان وصول.',
    en: '<b>Try this:</b> switch between GET and POST and watch the code field change (0x01 vs 0x02), with a payload appearing only for POST. Then switch the type from CON to NON and see that no ACK follows — no delivery guarantee.'
  },
  rfcLabel: 'RFC 7252 §3',
  sourceLabel: 'RFC 7252 §3 (message format), §5.4 (options), §5.9 (codes), §4 (message transmission)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7252.html#section-3',

  init: function (api) {
    var st = { code: 1, con: true };

    var wireBody = api.card('wire', { ar: 'رسالة CoAP', en: 'The CoAP message' }, 'RFC 7252 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'الطلب والرد', en: 'Request and response' }, 'RFC 7252 §4');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCode = api.metric({ label: { ar: 'الكود', en: 'Code' } });
    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mOpts = api.metric({ label: { ar: 'خيارات', en: 'Options' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الطريقة', en: 'Method' }, value: '1',
      options: [{ value: '1', label: { ar: 'GET', en: 'GET' } },
                { value: '2', label: { ar: 'POST', en: 'POST' } },
                { value: '3', label: { ar: 'PUT', en: 'PUT' } },
                { value: '4', label: { ar: 'DELETE', en: 'DELETE' } }],
      onchange: function (v) { st.code = Number(v); build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'رسالة مؤكدة (CON)', en: 'Confirmable (CON)' }, value: true,
      onLabel: { ar: 'CON', en: 'CON' }, offLabel: { ar: 'NON', en: 'NON' },
      onchange: function (v) { st.con = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت', en: 'Send' }, kind: 'primary', wide: true,
      onclick: function () { send(); }
    });

    function build() {
      var type = st.con ? 0 : 1;
      var b0 = (1 << 6) | (type << 4) | 4; // Ver=1، Type، TKL=4
      var mid = [0x7d, 0x34];
      var token = [0x9a, 0x2b, 0x3c, 0x4d];
      // خيارات: Uri-Path (11) = "sensors"، Uri-Path (11) = "temp"، Content-Format (12) = 0 (text/plain)
      var opts = [];
      var optList = [{ n: 11, v: 'sensors' }, { n: 11, v: 'temp' }];
      if (st.code === 2) optList.push({ n: 12, v: null });
      var prev = 0;
      optList.forEach(function (o) {
        var delta = o.n - prev;
        var val = o.v ? (function () { var b = []; for (var i = 0; i < o.v.length; i++) b.push(o.v.charCodeAt(i)); return b; })() : [0];
        opts.push(((delta & 0x0f) << 4) | (val.length & 0x0f));
        opts = opts.concat(val);
        prev = o.n;
      });
      var payload = st.code === 2 ? [0xff].concat((function () { var b = []; '{"t":21.5}'.split('').forEach(function (ch) { b.push(ch.charCodeAt(0)); }); return b; })()) : [];
      var bytes = [b0, st.code, mid[0], mid[1]].concat(token, opts, payload);
      var offToken = 4, offOpts = 8;

      wire.set({ bytes: bytes, fields: [
        { key: 'hdr', name: { ar: 'Ver · Type · TKL', en: 'Ver · Type · TKL' }, bit: 0, bits: 8,
          meaning: { ar: 'Ver=1، Type=' + type + ' (' + (st.con ? 'CON: مؤكدة' : 'NON: غير مؤكدة') + ')، TKL=4 (طول الـ token).', en: 'Ver=1, type=' + type + ' (' + (st.con ? 'CON: confirmable' : 'NON: non-confirmable') + '), TKL=4 (token length).' }, rfc: 'RFC 7252 §3' },
        { key: 'code', name: { ar: 'Code', en: 'Code' }, bit: 8, bits: 8,
          meaning: { ar: '0x' + LAB.hx(st.code) + ' = ' + (st.code === 1 ? '0.01 GET' : st.code === 2 ? '0.02 POST' : st.code === 3 ? '0.03 PUT' : '0.04 DELETE') + ' — الطريقة في أول ٣ بت.', en: '0x' + LAB.hx(st.code) + ' = ' + (st.code === 1 ? '0.01 GET' : st.code === 2 ? '0.02 POST' : st.code === 3 ? '0.03 PUT' : '0.04 DELETE') + ' — the method lives in the top 3 bits.' }, rfc: 'RFC 7252 §5.9' },
        { key: 'mid', name: { ar: 'Message ID', en: 'Message id' }, bit: 16, bits: 16,
          meaning: { ar: '0x7d34 — بيكشف التكرار: نفس الـ ID في وقت قصير = تكرار بيتشال.', en: '0x7d34 — duplicate detection: the same id within a short window is a duplicate and dropped.' }, rfc: 'RFC 7252 §4.5' },
        { key: 'token', name: { ar: 'Token', en: 'Token' }, bit: offToken * 8, bits: 32,
          meaning: { ar: '٤ بايت: بيربط الرد بالطلب لما يكون فيه أكتر من طلب في نفس الوقت.', en: 'Four bytes: ties the reply to the request when several are in flight.' }, rfc: 'RFC 7252 §5.3' },
        { key: 'opts', name: { ar: 'الخيارات', en: 'Options' }, bit: offOpts * 8, bits: opts.length * 8,
          meaning: { ar: 'Uri-Path = sensors ثم temp (delta ٠ لأن الرقم نفسه)، والترميز بالفروق عشان الأرقام الكبيرة تبقى بايت واحد.', en: 'Uri-Path = sensors then temp (delta 0 since it is the same number), delta-encoded so large numbers stay one byte.' }, rfc: 'RFC 7252 §3.1' },
        { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: (offOpts + opts.length) * 8, bits: payload.length * 8,
          meaning: { ar: payload.length ? '0xFF (علامة) ثم JSON قصير.' : 'مفيش حمولة في GET.', en: payload.length ? '0xFF (the marker) then a short JSON body.' : 'No payload in a GET.' }, rfc: 'RFC 7252 §3' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'CoAP — ' + bytes.length + ' بايت', en: 'CoAP — ' + bytes.length + ' bytes' } });

      mCode.set('0.' + ('0' + st.code).slice(-2));
      mType.set(st.con ? 'CON' : 'NON');
      mSize.set(String(bytes.length));
      mOpts.set(String(optList.length));
      log.clear();
      log.add(api.t('CoAP ' + (st.code === 1 ? 'GET' : st.code === 2 ? 'POST' : st.code === 3 ? 'PUT' : 'DELETE') + ' /sensors/temp · ' + bytes.length + ' بايت · ' + (st.con ? 'CON' : 'NON'), 'CoAP ' + (st.code === 1 ? 'GET' : st.code === 2 ? 'POST' : st.code === 3 ? 'PUT' : 'DELETE') + ' /sensors/temp · ' + bytes.length + ' bytes · ' + (st.con ? 'CON' : 'NON')), 'send');
    }
    build();

    function send() {
      seq.clear();
      seq.add({ from: 'c', to: 's', label: { ar: 'CoAP ' + (st.con ? 'CON' : 'NON') + ' ' + (st.code === 1 ? 'GET' : 'POST') + ' /sensors/temp', en: 'CoAP ' + (st.con ? 'CON' : 'NON') + ' ' + (st.code === 1 ? 'GET' : 'POST') + ' /sensors/temp' } });
      if (st.con) {
        seq.add({ from: 's', to: 'c', label: { ar: 'ACK 2.05 Content + 21.5', en: 'ACK 2.05 Content + 21.5' }, dashed: true });
        log.add(api.t('CON → ACK: لو الـ ACK ما وصلش، العميل بيعيد بعد timeout عشوائي.', 'CON → ACK: if the ACK does not arrive, the client retransmits after a random timeout.'), 'ok');
      } else {
        log.add(api.t('NON: مفيش ACK — لو الحزمة ضاعت، خلاص. مناسب لقراءة متكررة.', 'NON: no ACK — a lost datagram is simply gone. Fine for repeated readings.'), 'warn');
      }
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> CoAP بياخد أفكار HTTP (طريقة وكود وخيارات) ويضغطها في ٤ بايت + ترميز فروق، ويضيف اللي UDP محتاجه: تأكيد اختياري وكشف تكرار. والنتيجة طلب كامل في حزمة واحدة — بدل رأس HTTP اللي لوحده أكبر من كده.',
      '<b>Takeaway:</b> CoAP takes HTTP’s ideas (method, code, options) and squeezes them into four bytes plus delta encoding, then adds what UDP needs: optional acknowledgement and duplicate detection. The result is a whole request in one datagram — smaller than an HTTP header on its own.'));
  }
});
