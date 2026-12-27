// ==========================================================================
// المحطة ١ — مصافحة TCP الثلاثية (RFC 9293 §3.5)
// الفكرة: قبل أي بايت بيانات، الطرفان بيتفقوا على أرقام التسلسل والخيارات
// في ثلاث رسائل. المحطة بتخلي المستخدم يبعت الرسالة بنفسه ويشوف كل حقل
// في هيدر TCP، ويعيش حالة الفقدان وإعادة الإرسال بالمهلة الحقيقية.
// ==========================================================================
LAB.define({
  num: 1,
  id: 'tcp-handshake',
  category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h11l-3-3M20 17H9l3 3"/></svg>',
  title: { ar: 'مصافحة TCP الثلاثية: SYN، SYN-ACK، ACK', en: 'The TCP three-way handshake: SYN, SYN-ACK, ACK' },
  subtitle: { ar: 'TCP · بداية الاتصال', en: 'TCP · connection setup' },
  card: {
    ar: 'تلات رسائل قبل أي بيانات: كل طرف بيقول رقم تسلسله الابتدائي، ويأكد رقم التاني. لو رسالة ضاعت، المهلة بترجع تبعتها.',
    en: 'Three messages before any data: each side announces its initial sequence number and acknowledges the other. A lost message comes back after a timeout.'
  },
  fact: {
    ar: 'المصافحة الثلاثية وجدت لتتفق على أربع حاجات مرة واحدة: رقم التسلسل الابتدائي لكل طرف (ISN)، وتأكيد إن الطرف التاني سامع، وخيارات الاتصال (MSS، تكبير النافذة، SACK، الطوابع الزمنية)، وإن الاتجاهين شغالين. SYN بياخد رقم تسلسل واحد (ISN)، وأول بايت بيانات بعد كده بياخد ISN+1. SYN-ACK بيحمل رقم تسلسل السيرفر وإقرار لرقم العميل+١. ACK الأخير بيرجّع إقرار لرقم السيرفر+١ — وبكده الاتجاهين اتأكدوا. لو SYN-ACK ضاع، العميل مش هيبعت ACK، والسيرفر هيبعت SYN-ACK تاني بعد مهلة، والعميل كذلك بيعيد SYN بعد مهلة إعادة الإرسال (RTO).',
    en: 'The three-way handshake settles four things at once: each side\'s initial sequence number (ISN), proof that the other side is listening, the connection options (MSS, window scaling, SACK, timestamps), and that both directions work. SYN consumes one sequence number (the ISN); the first data byte after it takes ISN+1. The SYN-ACK carries the server ISN and an acknowledgment of client ISN+1. The final ACK acknowledges server ISN+1, so both directions are confirmed. If the SYN-ACK is lost the client never sends the ACK, the server retransmits after a timeout, and the client retransmits its SYN after its retransmission timeout (RTO).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل «أضِع SYN-ACK» وابعت SYN-ACK — هتشوف المهلة بتشتغل والعميل بيعيد SYN برقم تسلسل جديد. بص على رقم الإقرار في كل رسالة: دايمًا رقم الطرف التاني + ١.',
    en: '<b>Try this:</b> turn on “drop the SYN-ACK” and send it: the timer fires and the client resends its SYN. Watch the acknowledgment number in every message: always the other side\'s sequence number plus one.'
  },
  rfcLabel: 'RFC 9293 §3.5',
  sourceLabel: 'RFC 9293 §3.4–3.5 (TCP, 2022)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5',

  init: function (api) {
    // عناوين وأرقام ثابتة عشان الأرقام على الشاشة تفضل متسقة بين الخطوات.
    var CIP = 0xC0A8010A, SIP = 0x5DB8D822;   // 192.168.1.10 ← 93.184.216.34
    var ISN_C = 0x2C4A1F3B, ISN_S = 0x8B7E2D90;
    var WIN = 64240, MSS = 1460;

    var phase = 0;             // 0 = قبل SYN، 1 = بعد SYN، 2 = بعد SYN-ACK، 3 = متصل
    var clientState = 'CLOSED', serverState = 'LISTEN';
    var dropSynAck = false;
    var rto = 1.0;             // ثانية — RFC 6298 §2.1 الحد الأدنى ثانية واحدة
    var clock = 0;             // ساعة المحطة بالثواني
    var lastRetrans = false;

    // الخيارات: MSS + SACK-permitted + NOP + Window Scale + Timestamps = ٢٠ بايت
    var opts = [].concat(
      LAB.tcpOpts.mss(MSS), LAB.tcpOpts.sackPermitted(), [1],
      LAB.tcpOpts.windowScale(7), LAB.tcpOpts.timestamp(0x11223344, 0)
    );

    var body = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'TCP header');
    var wire = LAB.wire(body, { title: { ar: 'لسه مفيش رسالة — ابعت SYN', en: 'No message yet — send the SYN' }, bytes: [], fields: [], bitWords: 5 });

    var seqBody = api.card('stage', { ar: 'المصافحة على السلك', en: 'The handshake on the wire' }, 'RFC 9293 §3.5');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل 192.168.1.10', en: 'Client 192.168.1.10' } },
              { id: 's', label: { ar: 'السيرفر 93.184.216.34', en: 'Server 93.184.216.34' } }]
    });

    var logBody = api.card('log', { ar: 'سجل الأحداث', en: 'Event log' }, '');
    var log = LAB.log(logBody);

    var mC = api.metric({ label: { ar: 'حالة العميل', en: 'Client state' } });
    var mS = api.metric({ label: { ar: 'حالة السيرفر', en: 'Server state' } });
    var mSeq = api.metric({ label: { ar: 'seq / ack', en: 'seq / ack' } });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Elapsed' }, unit: 's' });
    mC.set(clientState); mS.set(serverState); mSeq.set('—'); mTime.set('0.000');

    // ---- الأزرار ----
    var bSyn, bSynAck, bAck, bReset;
    bSyn = api.ui.button(api.panel, {
      label: { ar: '١. ابعت SYN', en: '1. Send SYN' },
      onclick: function () { sendSyn(); }
    });
    bSynAck = api.ui.button(api.panel, {
      label: { ar: '٢. ابعت SYN-ACK', en: '2. Send SYN-ACK' },
      kind: 'alt',
      onclick: function () { sendSynAck(); }
    });
    bAck = api.ui.button(api.panel, {
      label: { ar: '٣. ابعت ACK', en: '3. Send ACK' },
      onclick: function () { sendAck(); }
    });
    bReset = api.ui.button(api.panel, {
      label: { ar: 'إعادة من الأول', en: 'Reset' },
      kind: 'ghost',
      onclick: function () { reset(); }
    });

    api.ui.toggle(api.panel, {
      label: { ar: 'أضِع SYN-ACK', en: 'Drop the SYN-ACK' },
      onLabel: { ar: 'بيضيع', en: 'dropping' },
      offLabel: { ar: 'بيوصل', en: 'delivered' },
      onchange: function (v) { dropSynAck = v; }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم النافذة المعلن', en: 'Advertised window' },
      min: 1024, max: 65535, step: 1, value: WIN,
      format: function (v) { return LAB.fmt(v) + ' B'; },
      oninput: function (v) { WIN = v; }
    });

    // ---- بناء الرسائل ----
    function synBytes(seqNo) {
      return LAB.buildTcp({
        sport: 49152, dport: 443, seq: seqNo, ack: 0, win: WIN,
        flags: { syn: true }, options: opts, srcIP: CIP, dstIP: SIP
      });
    }
    function synAckBytes() {
      return LAB.buildTcp({
        sport: 443, dport: 49152, seq: ISN_S, ack: (ISN_C + 1) >>> 0, win: 65535,
        flags: { syn: true, ack: true }, options: opts, srcIP: SIP, dstIP: CIP
      });
    }
    function ackBytes() {
      return LAB.buildTcp({
        sport: 49152, dport: 443, seq: (ISN_C + 1) >>> 0, ack: (ISN_S + 1) >>> 0, win: WIN,
        flags: { ack: true }, options: [], srcIP: CIP, dstIP: SIP
      });
    }

    function show(bytes, label, extraFields) {
      var fields = LAB.f.tcp({ options: bytes.length > 20 });
      if (extraFields) fields = fields.concat(extraFields);
      wire.set({ bytes: bytes, fields: fields, bitWords: 5, title: label });
    }

    // ---- الخطوات ----
    function sendSyn() {
      if (phase !== 0) return;
      clock += 0.021;
      clientState = 'SYN_SENT';
      show(synBytes(ISN_C), { ar: 'SYN من العميل (seq = ISN)', en: 'SYN from the client (seq = ISN)' });
      seq.add({ from: 'c', to: 's', label: 'SYN  seq=' + LAB.hx(ISN_C, 8) + '  win=' + WIN, note: { ar: 'خيارات: MSS 1460 · SACK · WS 7 · TS', en: 'options: MSS 1460 · SACK · WS 7 · TS' } });
      log.add('→ SYN  seq=' + LAB.hx(ISN_C, 8) + ' ack=0  flags=SYN  ' + (20 + opts.length) + ' B header', 'send', clock);
      log.add('client: CLOSED → SYN_SENT (RFC 9293 §3.3.2)', 'state', clock);
      phase = 1;
      paint();
    }

    function sendSynAck() {
      if (phase !== 1) return;
      clock += 0.019;
      if (dropSynAck) {
        // الفقدان: السيرفر بعت، الحزمة ضاعت، والعميل مش عارف حاجة.
        serverState = 'SYN_RCVD';
        seq.add({ from: 's', to: 'c', label: 'SYN-ACK  seq=' + LAB.hx(ISN_S, 8), note: { ar: 'ضاعت في الطريق', en: 'lost on the way' }, dashed: true, color: 'rgba(239,100,114,.8)' });
        log.add('→ SYN-ACK sent but LOST in transit', 'warn', clock);
        log.add('server: LISTEN → SYN_RCVD', 'state', clock);
        clock += rto;
        log.add('client RTO ' + rto.toFixed(3) + ' s expired → retransmit SYN', 'timer', clock);
        seq.add({ from: 'c', to: 's', label: 'SYN (retransmit)  seq=' + LAB.hx(ISN_C, 8), note: { ar: 'نفس الـ ISN', en: 'same ISN' } });
        log.add('→ SYN retransmitted, same ISN (RFC 6298)', 'send', clock);
        lastRetrans = true;
        dropSynAck = false;
        paint();
        return;
      }
      serverState = 'SYN_RCVD';
      show(synAckBytes(), { ar: 'SYN-ACK من السيرفر (seq = ISN، ack = ISN+1)', en: 'SYN-ACK from the server (seq = ISN, ack = ISN+1)' });
      seq.add({ from: 's', to: 'c', label: 'SYN-ACK  seq=' + LAB.hx(ISN_S, 8) + '  ack=' + LAB.hx(ISN_C + 1, 8), note: { ar: 'خيارات السيرفر', en: 'server options' } });
      log.add('← SYN-ACK  seq=' + LAB.hx(ISN_S, 8) + ' ack=' + LAB.hx(ISN_C + 1, 8) + ' flags=SYN,ACK', 'recv', clock);
      log.add('server: LISTEN → SYN_RCVD', 'state', clock);
      phase = 2;
      paint();
    }

    function sendAck() {
      if (phase !== 2) return;
      clock += 0.021;
      clientState = 'ESTABLISHED'; serverState = 'ESTABLISHED';
      show(ackBytes(), { ar: 'ACK من العميل (بدون خيارات، ٢٠ بايت)', en: 'ACK from the client (no options, 20 bytes)' });
      seq.add({ from: 'c', to: 's', label: 'ACK  seq=' + LAB.hx(ISN_C + 1, 8) + '  ack=' + LAB.hx(ISN_S + 1, 8) });
      log.add('→ ACK  seq=' + LAB.hx(ISN_C + 1, 8) + ' ack=' + LAB.hx(ISN_S + 1, 8) + ' flags=ACK', 'send', clock);
      log.add('client: SYN_SENT → ESTABLISHED · server: SYN_RCVD → ESTABLISHED', 'state', clock);
      log.add('connection open after ' + clock.toFixed(3) + ' s, 3 segments, ' + (20 + opts.length + 20 + opts.length + 20) + ' bytes on the wire', 'state', clock);
      phase = 3;
      paint();
    }

    function reset() {
      phase = 0; clientState = 'CLOSED'; serverState = 'LISTEN'; clock = 0; lastRetrans = false;
      seq.clear(); log.clear();
      wire.set({ bytes: [], fields: [], bitWords: 5, title: { ar: 'لسه مفيش رسالة — ابعت SYN', en: 'No message yet — send the SYN' } });
      paint();
    }

    function paint() {
      bSyn.disable(phase !== 0);
      bSynAck.disable(phase !== 1);
      bAck.disable(phase !== 2);
      mC.set(clientState); mS.set(serverState);
      if (phase === 0) mSeq.set('—');
      else if (phase === 1) mSeq.set(LAB.hx(ISN_C, 8) + ' / 0');
      else if (phase === 2) mSeq.set(LAB.hx(ISN_S, 8) + ' / ' + LAB.hx(ISN_C + 1, 8));
      else mSeq.set(LAB.hx(ISN_C + 1, 8) + ' / ' + LAB.hx(ISN_S + 1, 8));
      mTime.set(clock.toFixed(3));
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المصافحة مش مجرد «إثبات وجود»: هي اللي بتتفق على أرقام التسلسل والخيارات قبل أي بيانات. كل SYN وFIN بياخدوا رقم تسلسل واحد، وعشان كده الإقرار دايمًا رقم الطرف التاني + ١. وضياع رسالة واحدة من التلاتة بيحوّل الرحلة كلها لمهلة إعادة إرسال.',
      '<b>Takeaway:</b> The handshake is not just a liveness check: it settles sequence numbers and options before any data flows. SYN and FIN each consume one sequence number, which is why every acknowledgment is the peer\'s number plus one. Losing one of the three messages turns the whole exchange into a retransmission timeout.'));

    paint();
  }
});
