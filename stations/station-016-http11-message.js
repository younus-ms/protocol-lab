// ==========================================================================
// المحطة ١٦ — رسالة HTTP/1.1 نصية (RFC 9112 §2–3)
// أول بروتوكول في المختبر نصّي بالكامل: سطر طلب، سطور ترويسة، سطر فاضي،
// وبعدين الجسم. كل سطر بينتهي بـ CRLF — والمسافات جزء من القواعد.
// ==========================================================================
LAB.define({
  num: 16, id: 'http11-message', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 12h10M4 18h7"/></svg>',
  title: { ar: 'رسالة HTTP/1.1: نص، لكن بقواعد صارمة', en: 'The HTTP/1.1 message: text, but with strict rules' },
  subtitle: { ar: 'HTTP/1.1 · الرسالة', en: 'HTTP/1.1 · the message' },
  card: {
    ar: 'سطر طلب، ترويسات، سطر فاضي، جسم. الفاصلة CRLF مش تفصيلة — هي اللي بتحدد كل حقل.',
    en: 'Request line, headers, a blank line, body. The CRLF is not a detail — it is what delimits every field.'
  },
  fact: {
    ar: 'رسالة الطلب في HTTP/1.1 (RFC 9112 §3): سطر الطلب = method + SP + request-target + SP + HTTP-version + CRLF، وبعده حقول الترويسة كل واحد في سطر «name: value» وينتهي بـ CRLF، وبعدين سطر فاضي (CRLF لوحده) بيفصل الهيدر عن الجسم. الترويسة Host إلزامية في HTTP/1.1 (§3.2)، ولو الطلب فيه جسم لازم Content-Length أو Transfer-Encoding: chunked. أسماء الحقول غير حساسة لحالة الحروف، والقيم لا. الاستجابة بنفس الشكل: status-line = HTTP-version + SP + status-code + SP + reason-phrase (والسبب نص وصفي مالهوش أثر على المعالجة). الطول بيُحدد بـ Content-Length أو chunked أو بحدود الاتصال — ومفيش طريقة تانية، وأي التباس هنا هو أصل هجمات تهريب الطلبات (request smuggling).',
    en: 'An HTTP/1.1 request (RFC 9112 §3) is: a request line of method + SP + request-target + SP + HTTP-version + CRLF, then header fields each on a “name: value” line ending in CRLF, then an empty line (CRLF alone) separating headers from body. Host is mandatory in HTTP/1.1 (§3.2), and a request with a body needs Content-Length or Transfer-Encoding: chunked. Field names are case-insensitive; values are not. The response has the same shape: a status line of version + SP + status code + SP + reason phrase, where the phrase is descriptive only. Body length comes from Content-Length, chunked encoding, or connection close — there is no fourth way, and any ambiguity here is the root of request-smuggling attacks.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل الطلب من GET لـ POST: بيظهر Content-Length وبيبقى فيه جسم. بعدها شيل Host: في HTTP/1.1 الطلب ده غير صالح — السيرفر بيرد 400.',
    en: '<b>Try this:</b> switch GET to POST: Content-Length appears and a body follows. Then remove Host: in HTTP/1.1 that request is invalid and a server answers 400.'
  },
  rfcLabel: 'RFC 9112 §2–3',
  sourceLabel: 'RFC 9112 §2–3 (message format, request line, field syntax)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9112.html#section-3',

  init: function (api) {
    var st = { method: 'GET', host: true, ua: true, body: true, path: '/index.html' };

    var body = api.card('wire', { ar: 'الطلب على السلك', en: 'The request on the wire' }, 'CRLF = 0x0D 0x0A');
    var msg = LAB.textmsg(body, {});

    var respBody = api.card('extra', { ar: 'الاستجابة', en: 'The response' }, 'RFC 9112 §4');
    var resp = LAB.textmsg(respBody, {});

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mHdr = api.metric({ label: { ar: 'بايتات الهيدر', en: 'Header bytes' }, unit: 'B' });
    var mBody = api.metric({ label: { ar: 'الجسم', en: 'Body' }, unit: 'B' });
    var mTotal = api.metric({ label: { ar: 'الرسالة', en: 'Message' }, unit: 'B' });
    var mLines = api.metric({ label: { ar: 'سطور الترويسة', en: 'Header lines' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الطريقة', en: 'Method' }, value: 'GET',
      options: [{ value: 'GET', label: { ar: 'GET', en: 'GET' } }, { value: 'POST', label: { ar: 'POST', en: 'POST' } }, { value: 'HEAD', label: { ar: 'HEAD', en: 'HEAD' } }],
      onchange: function (v) { st.method = v; update(); }
    });
    api.ui.toggle(api.panel, { label: { ar: 'ترويسة Host (إلزامية)', en: 'Host header (mandatory)' }, value: true, onchange: function (v) { st.host = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'User-Agent', en: 'User-Agent' }, value: true, onchange: function (v) { st.ua = v; update(); } });
    api.ui.toggle(api.panel, { label: { ar: 'جسم للطلب', en: 'Request body' }, value: true, onchange: function (v) { st.body = v; update(); } });

    function build() {
      var lines = [];
      var payload = '{"q":"tcp"}';
      lines.push({ text: st.method + ' ' + st.path + ' HTTP/1.1', note: { ar: 'سطر الطلب: method + SP + target + SP + version', en: 'Request line: method, SP, target, SP, version' } });
      if (st.host) lines.push({ text: 'Host: example.com', note: { ar: 'إلزامية في HTTP/1.1 (RFC 9112 §3.2)', en: 'Mandatory in HTTP/1.1 (RFC 9112 §3.2)' } });
      lines.push({ text: 'Accept: text/html,application/json' });
      if (st.ua) lines.push({ text: 'User-Agent: protocol-lab/1.0' });
      lines.push({ text: 'Connection: keep-alive' });
      var hasBody = st.method === 'POST' && st.body;
      if (hasBody) {
        lines.push({ text: 'Content-Type: application/json' });
        lines.push({ text: 'Content-Length: ' + payload.length });
      }
      lines.push({ text: '', dim: true, kv: false, note: { ar: 'سطر فاضي: نهاية الهيدر وبداية الجسم', en: 'Empty line: end of headers, start of body' } });
      if (hasBody) lines.push({ text: payload, kv: false });
      var bytes = lines.reduce(function (n, l) { return n + l.text.length + 2; }, 0);
      var hdrBytes = bytes - (hasBody ? payload.length + 2 : 0);
      return { lines: lines, bytes: bytes, hdr: hdrBytes, body: hasBody ? payload.length : 0, hasBody: hasBody };
    }

    function update() {
      var b = build();
      msg.set({ lines: b.lines, title: { ar: 'طلب HTTP/1.1 — ' + b.bytes + ' بايت', en: 'HTTP/1.1 request — ' + b.bytes + ' bytes' }, note: { ar: 'كل سطر بينتهي CRLF', en: 'every line ends CRLF' } });
      var status = st.method === 'HEAD' ? '200 OK' : (b.hasBody ? '201 Created' : '200 OK');
      var rl = [
        { text: 'HTTP/1.1 ' + status, note: { ar: 'سطر الحالة: version + SP + code + SP + reason', en: 'Status line: version, SP, code, SP, reason' } },
        { text: 'Date: Sat, 26 Dec 2026 00:15:00 GMT' },
        { text: 'Server: nginx' },
        { text: 'Content-Type: text/html; charset=utf-8' },
        { text: 'Content-Length: 512' },
        { text: 'Connection: keep-alive' },
        { text: '', dim: true, kv: false },
        { text: '<!doctype html>…', kv: false }
      ];
      if (!st.host) {
        rl.unshift({ text: 'HTTP/1.1 400 Bad Request', note: { ar: 'بدون Host السيرفر بيرفض', en: 'without Host the server refuses' } });
        rl.splice(1, 0, { text: 'Connection: close', kv: true });
      }
      resp.set({ lines: rl, title: { ar: 'استجابة ' + (st.host ? status : '400'), en: 'Response ' + (st.host ? status : '400') } });
      mHdr.set(String(b.hdr)); mBody.set(String(b.body)); mTotal.set(String(b.bytes)); mLines.set(String(b.lines.length - 2));
      log.add(st.method + ' ' + st.path + ' → ' + (st.host ? status : '400') + ' · ' + b.bytes + ' B in, headers ' + b.hdr + ' B', st.host ? 'send' : 'warn');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> HTTP/1.1 نصّي، لكن قواعده دقيقة: CRLF بيحدد كل سطر، Host إلزامية، والجسم لازم يبقى طوله معروف. أي التباس في تحديد الطول — Content-Length متعارض أو Transfer-Encoding غامض — هو المدخل لهجمات تهريب الطلبات، وده السبب إن البروتوكول الجديد (HTTP/2 و3) بيستخدم أطر ثنائية بطول صريح.',
      '<b>Takeaway:</b> HTTP/1.1 is textual, but its rules are exact: CRLF delimits every line, Host is mandatory, and a body must have a known length. Any ambiguity about that length — a conflicting Content-Length or an unclear Transfer-Encoding — is the entry point for request smuggling, which is why the newer protocols use binary frames with explicit lengths.'));
  }
});
