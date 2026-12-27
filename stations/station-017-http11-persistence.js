// ==========================================================================
// المحطة ١٧ — الاتصال المستمر والترميز المجزّأ (RFC 9112 §6–7)
// قبل keep-alive كان كل طلب بيفتح اتصال TCP جديد: مصافحة كاملة لكل صورة.
// والترميز المجزّأ هو الحل لما الطول مش معروف قبل الإرسال.
// ==========================================================================
LAB.define({
  num: 17, id: 'http11-persistence', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h10"/><circle cx="18" cy="17" r="2"/></svg>',
  title: { ar: 'الاتصال المستمر والترميز المجزّأ', en: 'Persistent connections and chunked encoding' },
  subtitle: { ar: 'HTTP/1.1 · الاتصال', en: 'HTTP/1.1 · connections' },
  card: {
    ar: 'اتصال واحد لثلاث طلبات بدل تلات مصافحات. والجسم المجزّأ بيتبعت على قطع، وكل قطعة بطولها، وينتهي بقطعة صفر.',
    en: 'One connection for three requests instead of three handshakes. A chunked body arrives in pieces, each with its own length, ending with a zero chunk.'
  },
  fact: {
    ar: 'HTTP/1.1 بيفترض الاتصال المستمر افتراضيًا: الاتصال بيفضل مفتوح بعد الاستجابة، والعميل بيبعت طلبات متتابعة عليه (RFC 9112 §9.3). الإغلاق بيتم بترويسة Connection: close. الـ pipelining (إرسال طلبات متعددة قبل استلام الردود) مسموح في المواصفة لكنه مش مفعّل في المتصفحات عمليًا لأن الرد لازم يرجع بنفس الترتيب، فأي رد بطيء بيوقف اللي بعده (head-of-line blocking). الترميز المجزّأ (RFC 9112 §7.1) بيحل مشكلة الطول المجهول: الجسم بيتبعت كقطع، كل قطعة «حجم سداسي عشر + CRLF + بيانات + CRLF»، وتنتهي بقطعة بحجم ٠ متبوعة بسطر فاضي. الحجم بالبايت وليس بالحروف، وممنوع أن الجسم المجزّأ يبقى مع Content-Length في نفس الرسالة — الوجود معًا يعني رسالة غير صالحة أو محاولة تهريب.',
    en: 'HTTP/1.1 is persistent by default: the connection stays open after a response and the client sends further requests on it (RFC 9112 §9.3). Connection: close ends it. Pipelining (sending several requests before reading the responses) is allowed by the specification but effectively unused in browsers because responses must come back in order, so one slow response stalls everything behind it (head-of-line blocking). Chunked encoding (RFC 9112 §7.1) solves the unknown-length problem: the body is sent as chunks, each “hex size + CRLF + data + CRLF”, terminated by a zero-size chunk followed by an empty line. Sizes are in bytes, not characters, and a chunked body must never also carry Content-Length — having both means an invalid message or a smuggling attempt.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل «اتصال مستمر»: عدد المصافحات بيرجع ٣ وعدد الرحلات بيزيد. بعدها فعّل «ترميز مجزّأ» وشوف الجسم بيتقسم لقطع وكل قطعة بطولها، وآخرها ٠.',
    en: '<b>Try this:</b> turn keep-alive off: the handshake count returns to three and the round trips grow. Then switch chunked encoding on and watch the body split into chunks, each with its own length, ending in a zero chunk.'
  },
  rfcLabel: 'RFC 9112 §7 · §9',
  sourceLabel: 'RFC 9112 §7.1 (chunked), §9.3 (persistent connections)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1',

  init: function (api) {
    var st = { keepAlive: true, chunked: false, pipelining: false };
    var rtt = 40;

    var seqBody = api.card('stage', { ar: 'ثلاث طلبات على السلك', en: 'Three requests on the wire' }, 'RFC 9112 §9.3');
    var seq = LAB.seq(seqBody, { peers: [{ id: 'c', label: { ar: 'العميل', en: 'client' } }, { id: 's', label: { ar: 'السيرفر', en: 'server' } }] });

    var body = api.card('wire', { ar: 'جسم على السلك', en: 'A body on the wire' }, 'RFC 9112 §7.1');
    var msg = LAB.textmsg(body, {});

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mConn = api.metric({ label: { ar: 'اتصالات TCP', en: 'TCP connections' } });
    var mTrip = api.metric({ label: { ar: 'رحلات قبل آخر بايت', en: 'Round trips' } });
    var mTime = api.metric({ label: { ar: 'الزمن الكلي', en: 'Total time' }, unit: 'ms' });
    var mBytes = api.metric({ label: { ar: 'بايتات الجسم', en: 'Body bytes' }, unit: 'B' });

    api.ui.toggle(api.panel, { label: { ar: 'اتصال مستمر (keep-alive)', en: 'Persistent connection' }, value: true, onchange: function (v) { st.keepAlive = v; run(); } });
    api.ui.toggle(api.panel, { label: { ar: 'ترميز مجزّأ', en: 'Chunked encoding' }, value: false, onchange: function (v) { st.chunked = v; render(); } });
    api.ui.toggle(api.panel, { label: { ar: 'إرسال متتابع (pipelining)', en: 'Pipelining' }, value: false, onchange: function (v) { st.pipelining = v; run(); } });
    api.ui.button(api.panel, { label: { ar: 'شغّل الثلاث طلبات', en: 'Run the three requests' }, onclick: function () { run(); } });
    api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { seq.clear(); log.clear(); run(); } });

    var chunks = [180, 160, 160];
    var bodyBytes = chunks.reduce(function (a, b) { return a + b; }, 0);

    function chunkedLines() {
      var lines = [{ text: 'HTTP/1.1 200 OK', note: { ar: 'بدون Content-Length', en: 'no Content-Length' } },
        { text: 'Transfer-Encoding: chunked' },
        { text: 'Content-Type: text/html; charset=utf-8' },
        { text: '', dim: true, kv: false }];
      chunks.forEach(function (n, i) {
        lines.push({ text: n.toString(16).toUpperCase() + '  ← حجم القطعة ' + (i + 1) + ' بالسداسي عشر (' + n + ' بايت)', kv: false, note: { ar: 'حجم القطعة بالبايت بست عشري', en: 'chunk size in hex bytes' } });
        lines.push({ text: '… ' + n + ' بايت من الجسم …', kv: false, dim: true });
        lines.push({ text: '', dim: true, kv: false });
      });
      lines.push({ text: '0', note: { ar: 'قطعة صفر = نهاية الجسم', en: 'a zero chunk ends the body' } });
      lines.push({ text: '', dim: true, kv: false });
      return lines;
    }
    function fixedLines() {
      return [{ text: 'HTTP/1.1 200 OK', note: { ar: 'الطول معروف مقدمًا', en: 'the length is known in advance' } },
        { text: 'Content-Length: ' + bodyBytes },
        { text: 'Content-Type: text/html; charset=utf-8' },
        { text: '', dim: true, kv: false },
        { text: '… ' + bodyBytes + ' بايت من الجسم …', kv: false, dim: true }];
    }

    function run() {
      seq.clear();
      var connections = st.keepAlive ? 1 : 3;
      var trips = 0;
      if (!st.keepAlive) {
        for (var i = 1; i <= 3; i++) {
          seq.add({ from: 'c', to: 's', label: 'SYN → SYN-ACK → ACK', note: { ar: 'مصافحة TCP جديدة', en: 'a new TCP handshake' } });
          trips += 1;
          seq.add({ from: 'c', to: 's', label: 'GET /img' + i, note: { ar: 'طلب ' + i, en: 'request ' + i } });
          seq.add({ from: 's', to: 'c', label: '200 OK + body' });
          trips += 1;
          seq.add({ from: 'c', to: 's', label: 'FIN → ACK', dashed: true });
        }
        log.add('keep-alive off: 3 connections, 3 handshakes, 6 round trips', 'warn');
      } else if (st.pipelining) {
        seq.add({ from: 'c', to: 's', label: 'GET /a · GET /b · GET /c', note: { ar: 'الثلاثة مرة واحدة', en: 'all three at once' } });
        trips += 1;
        seq.add({ from: 's', to: 'c', label: '200 · 200 · 200', note: { ar: 'بالترتيب الإلزامي', en: 'in mandatory order' } });
        trips += 1;
        log.add('pipelining: 1 connection, 2 round trips, but responses must stay in order', 'send');
      } else {
        seq.add({ from: 'c', to: 's', label: 'SYN → SYN-ACK → ACK', note: { ar: 'مرة واحدة فقط', en: 'once only' } });
        trips += 1;
        for (var j = 1; j <= 3; j++) {
          seq.add({ from: 'c', to: 's', label: 'GET /img' + j + '  (reused connection)' });
          seq.add({ from: 's', to: 'c', label: '200 OK + body' });
          trips += 1;
        }
        log.add('keep-alive: 1 connection, 1 handshake, 4 round trips', 'send');
      }
      mConn.set(String(connections));
      mTrip.set(String(trips));
      mTime.set(String(trips * rtt));
      mBytes.set(String(bodyBytes));
      log.add('time to last byte = ' + trips + ' × RTT = ' + (trips * rtt) + ' ms at RTT ' + rtt + ' ms', 'timer');
      render();
    }

    function render() {
      msg.set({
        lines: st.chunked ? chunkedLines() : fixedLines(),
        title: { ar: st.chunked ? 'جسم مجزّأ — ' + bodyBytes + ' بايت في ' + chunks.length + ' قطع' : 'جسم بطول معروف — ' + bodyBytes + ' بايت',
          en: st.chunked ? 'Chunked body — ' + bodyBytes + ' bytes in ' + chunks.length + ' chunks' : 'Fixed-length body — ' + bodyBytes + ' bytes' },
        note: { ar: st.chunked ? 'كل قطعة بطولها' : 'Content-Length', en: st.chunked ? 'each chunk carries its size' : 'Content-Length' }
      });
    }

    run();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الاتصال المستمر بيوفّر مصافحة كاملة لكل طلب — على RTT ٤٠ مللي ثانية الفرق بين ٣ اتصالات واتصال واحد هو ٨٠ مللي ثانية قبل آخر بايت. والترميز المجزّأ بيحل مشكلة الطول المجهول من غير ما يقفل الاتصال. لكن الترتيب الإلزامي للردود فضل مشكلة، وده بالظبط اللي HTTP/2 حلّه بالتدفقات — وHTTP/3 حلّ الباقي.',
      '<b>Takeaway:</b> A persistent connection saves a full handshake per request — at 40 ms RTT the difference between three connections and one is 80 ms before the last byte. Chunked encoding solves the unknown-length problem without closing the connection. But mandatory response ordering remained a problem, which is exactly what HTTP/2 fixed with streams, and HTTP/3 finished the job.'));
  }
});
