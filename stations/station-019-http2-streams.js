// ==========================================================================
// المحطة ١٩ — تدفقات HTTP/2 وحالاتها والتحكم في التدفّق (RFC 9113 §5–6)
// التدفق في HTTP/2 حالة على اتصال واحد: بيفتح برأس، وبيقفل من ناحية أو من
// الاتنين، ونافذته ٦٥٥٣٥ بايت افتراضيًا بتتزوّد بـ WINDOW_UPDATE.
// ==========================================================================
LAB.define({
  num: 19, id: 'http2-streams', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h6M4 10h10M4 14h6M4 18h12"/><circle cx="19" cy="6" r="2"/></svg>',
  title: { ar: 'تدفقات HTTP/2: حالة، ونافذة، وإغلاق من ناحية', en: 'HTTP/2 streams: a state, a window, and half-closes' },
  subtitle: { ar: 'HTTP/2 · التدفقات', en: 'HTTP/2 · streams' },
  card: {
    ar: 'كل تدفق بيفتح بـ HEADERS وبيقفل بـ END_STREAM من أي ناحية. ونافذته المستقلة هي اللي بتمنع تدفق واحد يبلع الاتصال.',
    en: 'Each stream opens with HEADERS and closes with END_STREAM from either side, and its own window keeps one stream from swallowing the connection.'
  },
  fact: {
    ar: 'حالات التدفق في HTTP/2 (RFC 9113 §5.1): idle (قبل أي إطار)، open (بعد HEADERS)، half-closed (local) لما إحنا نبعت END_STREAM، half-closed (remote) لما الطرف التاني يبعت END_STREAM، closed بعد الاتنين أو بعد RST_STREAM. التحكم في التدفّق (§6.9) على مستويين: نافذة الاتصال (٦٥٥٣٥ بايت افتراضيًا) ونافذة كل تدفق (٦٥٥٣٥ كذلك)، وكل إطار DATA بيخصم من الاتنين، وWINDOW_UPDATE بيزوّدهم. الفرق عن HTTP/1.1 إن التزامن بقى على اتصال واحد: عشرين تدفق في نفس الوقت بدون عشرين مصافحة TCP — بس كلهم على نفس اتصال TCP، فأي ضياع رزمة بيوقف كل التدفقات لحد ما تُعاد (head-of-line blocking على مستوى TCP)، وده بالظبط اللي HTTP/3 حلّه.',
    en: 'HTTP/2 stream states (RFC 9113 §5.1): idle before any frame, open after HEADERS, half-closed (local) once we send END_STREAM, half-closed (remote) once the peer does, closed after both or after RST_STREAM. Flow control (§6.9) has two levels: a connection window (65535 by default) and a per-stream window (also 65535); every DATA frame decrements both and WINDOW_UPDATE raises them. The change from HTTP/1.1 is that concurrency now lives on one connection: twenty streams at once without twenty TCP handshakes — but all of them on the same TCP connection, so one lost packet stalls every stream until it is retransmitted (TCP-level head-of-line blocking), which is exactly what HTTP/3 removed.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ابعت DATA لحد ما النافذة توصل صفر: التدفق بيتوقف لحد WINDOW_UPDATE. بعدها ابعت END_STREAM وشوف الحالة بتبقى half-closed (local) — والاتصال نفسه فاضل مفتوح لباقي التدفقات.',
    en: '<b>Try this:</b> send DATA until the window hits zero: the stream stalls until WINDOW_UPDATE. Then send END_STREAM and watch the state become half-closed (local) — the connection itself stays open for the other streams.'
  },
  rfcLabel: 'RFC 9113 §5 · §6.9',
  sourceLabel: 'RFC 9113 §5.1 (stream states), §6.9 (WINDOW_UPDATE), §6.5 (SETTINGS)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9113.html#section-5.1',

  init: function (api) {
    var states = [
      { id: 'idle', x: 0.12, y: 0.20, label: { ar: 'idle', en: 'idle' }, note: { ar: 'مفيش أي إطار اتبعت على التدفق ده.', en: 'No frame has been sent on this stream.' } },
      { id: 'open', x: 0.50, y: 0.20, label: { ar: 'open', en: 'open' }, note: { ar: 'الاتنين بيبعتوا. النافذة بتتحكم في الكمية.', en: 'Both sides may send; the window limits how much.' } },
      { id: 'hcl', x: 0.22, y: 0.62, label: { ar: 'half-closed (local)', en: 'half-closed (local)' }, note: { ar: 'إحنا بعتنا END_STREAM — بنستقبل بس.', en: 'We sent END_STREAM — receive only.' } },
      { id: 'hcr', x: 0.78, y: 0.62, label: { ar: 'half-closed (remote)', en: 'half-closed (remote)' }, note: { ar: 'الطرف التاني بعت END_STREAM — بنبعت بس.', en: 'The peer sent END_STREAM — send only.' } },
      { id: 'closed', x: 0.50, y: 0.92, label: { ar: 'closed', en: 'closed' }, note: { ar: 'التدفق خلص. معرّفه مايتعادش استخدامه.', en: 'The stream is done; its ID is never reused.' } }
    ];
    var edges = [
      { from: 'idle', to: 'open', label: { ar: 'HEADERS', en: 'HEADERS' } },
      { from: 'open', to: 'hcl', label: { ar: 'END_STREAM (إرسال)', en: 'send END_STREAM' } },
      { from: 'open', to: 'hcr', label: { ar: 'END_STREAM (استلام)', en: 'receive END_STREAM' } },
      { from: 'hcl', to: 'closed', label: { ar: 'استلام END_STREAM', en: 'receive END_STREAM' } },
      { from: 'hcr', to: 'closed', label: { ar: 'إرسال END_STREAM', en: 'send END_STREAM' } },
      { from: 'open', to: 'closed', label: { ar: 'RST_STREAM', en: 'RST_STREAM' }, dashed: true },
      { from: 'hcl', to: 'closed', label: { ar: 'RST_STREAM', en: 'RST_STREAM' }, dashed: true },
      { from: 'hcr', to: 'closed', label: { ar: 'RST_STREAM', en: 'RST_STREAM' }, dashed: true }
    ];

    var fsmBody = api.card('stage', { ar: 'حالات التدفق', en: 'Stream states' }, 'RFC 9113 §5.1');
    var fsm = LAB.fsm(fsmBody, { states: states, edges: edges, current: 'idle', height: 320 });

    var body = api.card('wire', { ar: 'إطار DATA', en: 'A DATA frame' }, 'RFC 9113 §6.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 2 });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });
    var mWin = api.metric({ label: { ar: 'نافذة التدفق', en: 'Stream window' }, unit: 'B' });
    var mConn = api.metric({ label: { ar: 'نافذة الاتصال', en: 'Connection window' }, unit: 'B' });
    var mSent = api.metric({ label: { ar: 'مرسل', en: 'Sent' }, unit: 'B' });

    var state = 'idle', win = 65535, conn = 65535, sent = 0, stream = 1;

    var bHead = api.ui.button(api.panel, { label: { ar: 'ابعت HEADERS (افتح التدفق)', en: 'Send HEADERS (open)' }, onclick: function () { head(); } });
    var bData = api.ui.button(api.panel, { label: { ar: 'ابعت ١٦ كيلو DATA', en: 'Send 16 KB of DATA' }, onclick: function () { data(16384); } });
    var bEnd = api.ui.button(api.panel, { label: { ar: 'END_STREAM', en: 'END_STREAM' }, kind: 'alt', onclick: function () { endStream(); } });
    var bUpd = api.ui.button(api.panel, { label: { ar: 'WINDOW_UPDATE +٣٢ كيلو', en: 'WINDOW_UPDATE +32 KB' }, kind: 'alt', onclick: function () { update32(); } });
    var bRst = api.ui.button(api.panel, { label: { ar: 'RST_STREAM', en: 'RST_STREAM' }, kind: 'ghost', onclick: function () { rst(); } });
    var bRes = api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { state = 'idle'; win = 65535; conn = 65535; sent = 0; log.clear(); fsm.set('idle'); paint(); } });

    function head() {
      if (state !== 'idle') return;
      state = 'open'; fsm.set('open', 'idle');
      log.add('HEADERS on stream ' + stream + ' → stream open', 'send');
      paint();
    }
    function data(n) {
      if (state !== 'open' && state !== 'hcr') { log.add('DATA is not allowed in state ' + state, 'warn'); return; }
      var can = Math.min(n, win, conn);
      if (can <= 0) { log.add('flow-control window is 0 → DATA blocked until WINDOW_UPDATE', 'warn'); return; }
      win -= can; conn -= can; sent += can;
      showData(can);
      log.add('DATA len=' + LAB.fmt(can) + ' → stream window ' + LAB.fmt(win) + ', connection window ' + LAB.fmt(conn), 'send');
      paint();
    }
    function endStream() {
      if (state === 'open') { state = 'hcl'; fsm.set('hcl', 'open'); log.add('we sent END_STREAM → half-closed (local)', 'state'); }
      else if (state === 'hcr') { state = 'closed'; fsm.set('closed', 'hcr'); log.add('we sent END_STREAM on a half-closed (remote) stream → closed', 'state'); }
      else log.add('END_STREAM has no effect in state ' + state, 'timer');
      paint();
    }
    function update32() {
      win += 32768; conn += 32768;
      log.add('WINDOW_UPDATE +32768 → stream window ' + LAB.fmt(win), 'recv');
      paint();
    }
    function rst() {
      if (state === 'closed' || state === 'idle') { log.add('RST_STREAM on an ' + state + ' stream is an error', 'warn'); return; }
      state = 'closed'; fsm.set('closed');
      log.add('RST_STREAM: stream aborted, connection stays open', 'warn');
      paint();
    }

    function showData(n) {
      var payload = [];
      for (var i = 0; i < Math.min(n, 16); i++) payload.push(0x41 + (i % 26));
      var len = payload.length;
      var bytes = [(len >> 16) & 255, (len >> 8) & 255, len & 255, 0x00, 0x00, 0x00, 0x00, 0x00, stream].concat(payload);
      wire.set({ bytes: bytes, fields: [
        { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 0, bits: 24, meaning: { ar: 'طول الحمولة — بيخصم من نافذتي التدفق والاتصال.', en: 'Payload length — it is charged against both the stream and connection windows.' }, rfc: 'RFC 9113 §6.1' },
        { key: 'type', name: { ar: 'النوع', en: 'Type' }, bit: 24, bits: 8, meaning: { ar: '0x0 = DATA.', en: '0x0 = DATA.' }, rfc: 'RFC 9113 §6' },
        { key: 'flags', name: { ar: 'الأعلام', en: 'Flags' }, bit: 32, bits: 8, meaning: { ar: 'END_STREAM=0x1، PADDED=0x8.', en: 'END_STREAM=0x1, PADDED=0x8.' }, rfc: 'RFC 9113 §6.1' },
        { key: 'sid', name: { ar: 'معرّف التدفق', en: 'Stream ID' }, bit: 40, bits: 32, meaning: { ar: 'التدفق اللي البيانات بتنتمي له.', en: 'The stream the data belongs to.' }, rfc: 'RFC 9113 §5.1.1' },
        { key: 'data', name: { ar: 'البيانات', en: 'Data' }, bit: 72, bits: len * 8, meaning: { ar: 'بيانات التطبيق (أول ١٦ بايت للعرض).', en: 'Application data (first 16 bytes shown).' }, rfc: 'RFC 9113 §6.1' }
      ], bitWords: 2, title: { ar: 'DATA على التدفق ' + stream + ' — ' + len + ' بايت', en: 'DATA on stream ' + stream + ' — ' + len + ' bytes' } });
    }

    function paint() {
      mState.set(state);
      mWin.set(LAB.fmt(win)); mConn.set(LAB.fmt(conn)); mSent.set(LAB.fmt(sent));
      bHead.disable(state !== 'idle');
      bData.disable(state !== 'open' && state !== 'hcr');
      bEnd.disable(state !== 'open' && state !== 'hcr');
    }
    showData(0);
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التدفق في HTTP/2 كائن ليه حالة ونافذة، والاتصال الواحد بيشيل عشرات التدفقات. ده حلّ مشكلة المصافحات المتعددة، لكنه ما حلّش مشكلة إن كل التدفقات على نفس اتصال TCP — فضلت رزمة ضايعة واحدة كفاية توقف الكل. HTTP/3 حلّها بنقل التدفقات لـ QUIC.',
      '<b>Takeaway:</b> An HTTP/2 stream is an object with a state and a window, and one connection carries dozens of them. That solved the many-handshakes problem, but not the fact that every stream shares one TCP connection — a single lost packet still stalls them all. HTTP/3 solved that by moving the streams onto QUIC.'));
  }
});
