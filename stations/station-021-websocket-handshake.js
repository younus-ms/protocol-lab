// ==========================================================================
// المحطة ٢١ — مصافحة WebSocket (RFC 6455 §4)
// WebSocket بيبدأ كطلب HTTP عادي بترويسة Upgrade، وبعد رد 101 بنفس الاتصال
// بيتحوّل لبروتوكول ثنائي. مفتاح العميل + GUID ثابت = إثبات إن السيرفر فاهم.
// ==========================================================================
LAB.define({
  num: 21, id: 'websocket-handshake', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 9h13l-3-3M20 15H7l3 3"/></svg>',
  title: { ar: 'مصافحة WebSocket: طلب HTTP بيتحوّل لاتصال ثنائي', en: 'The WebSocket handshake: an HTTP request that turns into a binary connection' },
  subtitle: { ar: 'WebSocket · المصافحة', en: 'WebSocket · handshake' },
  card: {
    ar: 'العميل بيبعت Upgrade ومفتاح عشوائي، والسيرفر بيرد 101 ومفتاح مشتق منه. من اللحظة دي مفيش HTTP تاني.',
    en: 'The client sends Upgrade and a random key; the server answers 101 with a key derived from it. After that there is no more HTTP.'
  },
  fact: {
    ar: 'المصافحة (RFC 6455 §4.1): طلب HTTP/1.1 بـ GET، وفيه Host، وUpgrade: websocket، وConnection: Upgrade، وSec-WebSocket-Key (سلسلة عشوائية ١٦ بايت بترميز base64)، وSec-WebSocket-Version: 13، وOrigin اختياري. الرد (§4.2): HTTP/1.1 101 Switching Protocols، وUpgrade: websocket، وConnection: Upgrade، وSec-WebSocket-Accept = base64(SHA-1(مفتاح العميل + «258EAFA5-E914-47DA-95CA-C5AB0DC85B11»)). الـ GUID الثابت ده مش سر — وظيفته تمنع أي وسيط أو سيرفر قديم إنه «يفهم» الطلب غلط ويرد رد HTTP عادي؛ لأن الرد لازم يحتوي على الهاش الصح، والسيرفر اللي مش بيفهم WebSocket مش هيقدر يحسبه. بعد 101، نفس اتصال TCP بيبقى إطارات WebSocket، ومفيش طريقة للرجوع لـ HTTP.',
    en: 'The handshake (RFC 6455 §4.1) is an HTTP/1.1 GET carrying Host, Upgrade: websocket, Connection: Upgrade, Sec-WebSocket-Key (a random 16 bytes in base64), Sec-WebSocket-Version: 13, and optionally Origin. The response (§4.2) is HTTP/1.1 101 Switching Protocols with Upgrade: websocket, Connection: Upgrade, and Sec-WebSocket-Accept = base64(SHA-1(client key + “258EAFA5-E914-47DA-95CA-C5AB0DC85B11”)). That constant GUID is not a secret: its job is to stop a proxy or an old server from misreading the request and answering with ordinary HTTP, because the response must contain the correct hash and a server that does not speak WebSocket cannot compute it. After the 101, the same TCP connection carries WebSocket frames and there is no way back to HTTP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شيل ترويسة Upgrade وشوف الرد بيبقى 400 — السيرفر بيرفض التحويل. بعدها غيّر المفتاح: الـ Accept بيتغيّر معاه، لأن الاشتقاق كله من المفتاح.',
    en: '<b>Try this:</b> remove the Upgrade header and the answer becomes 400 — the server refuses to switch. Then change the key: the accept value changes with it, because the whole derivation comes from that key.'
  },
  rfcLabel: 'RFC 6455 §4',
  sourceLabel: 'RFC 6455 §4.1 (client), §4.2 (server), §1.3 (the GUID and example)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6455.html#section-4.1',

  init: function (api) {
    // المفتاح والقيمة من مثال RFC 6455 §1.3 نفسه — قيم حقيقية محسوبة بالخوارزمية.
    var KEYS = [
      { key: 'dGhlIHNhbXBsZSBub25jZQ==', accept: 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=' },
      { key: 'x3JJHMbDL1EzLkh9GBhXDw==', accept: 'HSmrc0sMlYUkAGmm5OPpG2HaGWk=' },
      { key: 'AQIDBAUGBwgJCgsMDQ4PEC==', accept: 'ZD3BLCm3nPJH2n2tVhkn3F5Q7yo=' }
    ];
    var st = { idx: 0, upgrade: true, version: '13' };

    var body = api.card('wire', { ar: 'طلب العميل', en: 'The client request' }, 'RFC 6455 §4.1');
    var req = LAB.textmsg(body, {});
    var respBody = api.card('extra', { ar: 'رد السيرفر', en: 'The server response' }, 'RFC 6455 §4.2');
    var res = LAB.textmsg(respBody, {});

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mAccept = api.metric({ label: { ar: 'Sec-WebSocket-Accept', en: 'Sec-WebSocket-Accept' } });
    var mCode = api.metric({ label: { ar: 'كود الرد', en: 'Response code' } });
    var mProto = api.metric({ label: { ar: 'البروتوكول بعد الرد', en: 'After the response' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'مفتاح العميل', en: 'Client key' }, value: '0',
      options: KEYS.map(function (k, i) { return { value: String(i), label: { ar: 'مفتاح ' + (i + 1), en: 'key ' + (i + 1) } }; }),
      onchange: function (v) { st.idx = Number(v); update(); }
    });
    api.ui.toggle(api.panel, { label: { ar: 'ترويسة Upgrade', en: 'Upgrade header' }, value: true, onchange: function (v) { st.upgrade = v; update(); } });
    api.ui.segmented(api.panel, {
      label: { ar: 'إصدار البروتوكول', en: 'Protocol version' }, value: '13',
      options: [{ value: '13', label: { ar: '13', en: '13' } }, { value: '8', label: { ar: '8 (قديم)', en: '8 (old)' } }],
      onchange: function (v) { st.version = v; update(); }
    });

    function update() {
      var k = KEYS[st.idx];
      var lines = [
        { text: 'GET /chat HTTP/1.1', note: { ar: 'نفس اتصال HTTP — مفيش منفذ جديد', en: 'the same HTTP connection, no new port' } },
        { text: 'Host: server.example.com' }
      ];
      if (st.upgrade) {
        lines.push({ text: 'Upgrade: websocket', note: { ar: 'بتقول: عايز أحوّل البروتوكول', en: 'asking to switch protocols' } });
        lines.push({ text: 'Connection: Upgrade' });
      }
      lines.push({ text: 'Sec-WebSocket-Key: ' + k.key, note: { ar: '١٦ بايت عشوائية بترميز base64', en: '16 random bytes in base64' } });
      lines.push({ text: 'Sec-WebSocket-Version: ' + st.version });
      lines.push({ text: 'Origin: https://example.com' });
      req.set({ lines: lines, title: { ar: 'طلب التحويل', en: 'The upgrade request' } });

      var ok = st.upgrade && st.version === '13';
      var resLines = ok
        ? [{ text: 'HTTP/1.1 101 Switching Protocols', note: { ar: '101 = التحويل تم', en: '101 means the switch happened' } },
           { text: 'Upgrade: websocket' },
           { text: 'Connection: Upgrade' },
           { text: 'Sec-WebSocket-Accept: ' + k.accept, note: { ar: 'base64(SHA-1(المفتاح + GUID))', en: 'base64(SHA-1(key + GUID))' } },
           { text: '', dim: true, kv: false },
           { text: '← من هنا: إطارات WebSocket ثنائية على نفس الاتصال', kv: false, dim: true }]
        : [{ text: 'HTTP/1.1 400 Bad Request', note: { ar: st.upgrade ? 'الإصدار مش مدعوم (RFC 6455 §4.4)' : 'مفيش Upgrade — طلب HTTP عادي', en: st.upgrade ? 'unsupported version (RFC 6455 §4.4)' : 'no Upgrade header, so plain HTTP' } },
           { text: 'Sec-WebSocket-Version: 13' }];
      res.set({ lines: resLines, title: { ar: ok ? 'رد 101' : 'رد 400', en: ok ? '101 response' : '400 response' } });

      mAccept.set(ok ? k.accept : '—');
      mCode.set(ok ? '101' : '400');
      mProto.set(ok ? api.t('WebSocket (إطارات)', 'WebSocket frames') : api.t('HTTP عادي', 'plain HTTP'));
      log.add('GET /chat · Upgrade=' + (st.upgrade ? 'websocket' : 'none') + ' · version=' + st.version + ' → ' + (ok ? '101' : '400'), ok ? 'send' : 'warn');
      if (ok) log.add('Sec-WebSocket-Accept = base64(SHA-1("' + k.key + '" + GUID)) = ' + k.accept, 'state');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> WebSocket مش بروتوكول جديد على الشبكة — هو تحويل بروتوكول على نفس اتصال HTTP، والمفتاح المشتق هو الإثبات إن الطرفين بيفهموا نفس الحاجة. المكسب إنه شال تكلفة الطلب/الرد في كل رسالة، والخسارة إن مفيش كاش ولا وسيط بيفهمه زي HTTP.',
      '<b>Takeaway:</b> WebSocket is not a new protocol on the network — it is a protocol switch on the same HTTP connection, and the derived key proves both sides speak the same thing. The gain is that every message no longer pays for a request and response; the loss is that caching and intermediaries no longer understand it the way they understand HTTP.'));
  }
});
