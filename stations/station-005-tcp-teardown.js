// ==========================================================================
// المحطة ٥ — إنهاء اتصال TCP وTIME_WAIT (RFC 9293 §3.5، §3.5.2)
// الإغلاق مش رسالة واحدة: FIN من هنا، ACK من هناك، FIN من هناك، ACK من هنا.
// والمحطة بتخلي المستخدم يشوف الوقت اللي بيقعد فيه الطرف في TIME_WAIT،
// وإيه اللي بيحصل لو آخر ACK ضاع.
// ==========================================================================
LAB.define({
  num: 5, id: 'tcp-teardown', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h9l-2.5-2.5M20 16h-9l2.5 2.5"/><path d="M15 5l3 3-3 3M9 19l-3-3 3-3"/></svg>',
  title: { ar: 'إغلاق الاتصال: FIN وACK وTIME_WAIT', en: 'Closing the connection: FIN, ACK and TIME_WAIT' },
  subtitle: { ar: 'TCP · الإغلاق', en: 'TCP · teardown' },
  card: {
    ar: 'كل طرف بيقفل اتجاهه لوحده بـ FIN. اللي بيقفل الأول بيقعد في TIME_WAIT دقيقتين — مش عبث، ده اللي بيمنع الرسايل القديمة تفسد اتصال جديد.',
    en: 'Each side closes its own direction with a FIN. The side that closes first sits in TIME_WAIT for two minutes, which is what keeps stale segments from poisoning a new connection.'
  },
  fact: {
    ar: 'FIN معناه «مفيش بيانات مني بعد كده» — مش «الاتصال قفل». عشان كده الإغلاق أربع رسائل: FIN، ACK، FIN، ACK، وكل اتجاه بيتقفل لوحده (half-close). اللي بيبعت FIN الأول بيدخل FIN_WAIT_1، ولما يستلم ACK بيدخل FIN_WAIT_2، ولما يستلم FIN التاني بيرد ACK ويدخل TIME_WAIT. TIME_WAIT بتقعد ٢×MSL (RFC 9293 §3.5.2 بيفترض MSL = دقيقتين، ولينكس بيستخدم ٦٠ ثانية إجمالًا) لسببين: تسمح لآخر ACK يوصل ويعيد إرساله لو ضاع، وتمنع أي قطعة قديمة من نفس زوج المنافذ إنها تدخل اتصال جديد. لو الاتنين بعتوا FIN في نفس الوقت، الطرفين بيدخلوا CLOSING بدل FIN_WAIT_2.',
    en: 'FIN means “I have no more data”, not “the connection is closed”. That is why teardown takes four messages — FIN, ACK, FIN, ACK — and each direction closes on its own (half-close). The side that sends FIN first enters FIN_WAIT_1, then FIN_WAIT_2 on the ACK, then answers the peer FIN with an ACK and enters TIME_WAIT. TIME_WAIT lasts 2×MSL (RFC 9293 §3.5.2 assumes MSL = 2 minutes; Linux uses 60 s total) for two reasons: it lets the final ACK be retransmitted if lost, and it keeps stale segments for the same port pair from entering a new connection. If both sides send FIN at once, both enter CLOSING instead of FIN_WAIT_2.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل «آخر ACK بيضيع» — هتشوف الطرف التاني بيعيد FIN، وإن إحنا اللي في TIME_WAIT بنرد عليه تاني. ده بالظبط سبب وجود TIME_WAIT.',
    en: '<b>Try this:</b> turn on “the final ACK is lost”: the peer retransmits its FIN and the side in TIME_WAIT answers again. That is exactly why TIME_WAIT exists.'
  },
  rfcLabel: 'RFC 9293 §3.5.2',
  sourceLabel: 'RFC 9293 §3.5, §3.5.2 (TIME_WAIT, 2×MSL)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5.2',

  init: function (api) {
    var CIP = 0xC0A8010A, SIP = 0x5DB8D822;
    var state = 'ESTABLISHED', clock = 0, twLeft = 0, step = 0, loseAck = false, simultaneous = false;
    var ISN_C = 0x2C4A1F3B, ISN_S = 0x8B7E2D90;

    var body = api.card('wire', { ar: 'الرسالة الحالية', en: 'The current message' }, 'FIN consumes one sequence number');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var seqBody = api.card('stage', { ar: 'الإغلاق على السلك', en: 'The teardown on the wire' }, 'RFC 9293 §3.5');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل (بيغلق)', en: 'client (closing)' } },
              { id: 's', label: { ar: 'السيرفر', en: 'server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل الأحداث', en: 'Event log' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'حالة العميل', en: 'Client state' } });
    var mTw = api.metric({ label: { ar: 'TIME_WAIT باقي', en: 'TIME_WAIT left' }, unit: 's' });
    var mSeg = api.metric({ label: { ar: 'رسائل على السلك', en: 'Segments' } });

    function seg(flags, seqNo, ackNo, fromClient) {
      return LAB.buildTcp({
        sport: fromClient ? 49152 : 443, dport: fromClient ? 443 : 49152,
        seq: seqNo, ack: ackNo, win: 64240, flags: flags, options: [],
        srcIP: fromClient ? CIP : SIP, dstIP: fromClient ? SIP : CIP
      });
    }
    function show(bytes, label) {
      wire.set({ bytes: bytes, fields: LAB.f.tcp({ options: false }), bitWords: 5, title: label });
    }

    var b1 = api.ui.button(api.panel, { label: { ar: '١. العميل يبعت FIN', en: '1. client sends FIN' }, onclick: function () { fin1(); } });
    var b2 = api.ui.button(api.panel, { label: { ar: '٢. السيرفر يرد ACK', en: '2. server ACKs' }, kind: 'alt', onclick: function () { ack1(); } });
    var b3 = api.ui.button(api.panel, { label: { ar: '٣. السيرفر يبعت FIN', en: '3. server sends FIN' }, kind: 'alt', onclick: function () { fin2(); } });
    var b4 = api.ui.button(api.panel, { label: { ar: '٤. العميل يرد ACK', en: '4. client ACKs' }, onclick: function () { ack2(); } });
    var bR = api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { reset(); } });

    api.ui.toggle(api.panel, { label: { ar: 'آخر ACK بيضيع', en: 'final ACK is lost' }, onchange: function (v) { loseAck = v; } });
    api.ui.toggle(api.panel, { label: { ar: 'إغلاق متزامن', en: 'simultaneous close' }, onchange: function (v) { simultaneous = v; } });

    function fin1() {
      if (state !== 'ESTABLISHED') return;
      clock += 0.02; step++;
      state = 'FIN_WAIT_1';
      show(seg({ fin: true, ack: true }, ISN_C + 1001, ISN_S + 1, true), { ar: 'FIN+ACK — العميل بيقفل اتجاهه', en: 'FIN+ACK — the client closes its direction' });
      seq.add({ from: 'c', to: 's', label: 'FIN+ACK  seq=' + LAB.hx(ISN_C + 1001, 8), note: { ar: 'FIN بياخد رقم تسلسل', en: 'FIN consumes a sequence number' } });
      log.add('→ FIN+ACK  seq=' + LAB.hx(ISN_C + 1001, 8), 'send', clock);
      log.add('client: ESTABLISHED → FIN_WAIT_1', 'state', clock);
      if (simultaneous) {
        seq.add({ from: 's', to: 'c', label: 'FIN+ACK (في نفس الوقت)', note: { ar: 'السيرفر قفل كمان', en: 'the server closes too' } });
        state = 'CLOSING';
        log.add('← FIN+ACK crossed on the wire → client: FIN_WAIT_1 → CLOSING', 'state', clock);
      }
      paint();
    }
    function ack1() {
      if (state !== 'FIN_WAIT_1' || simultaneous) return;
      clock += 0.02;
      state = 'FIN_WAIT_2';
      show(seg({ ack: true }, ISN_S + 1, ISN_C + 1002, false), { ar: 'ACK على FIN — السيرفر أكّد', en: 'ACK of the FIN — the server confirms' });
      seq.add({ from: 's', to: 'c', label: 'ACK  ack=' + LAB.hx(ISN_C + 1002, 8) });
      log.add('← ACK  ack=' + LAB.hx(ISN_C + 1002, 8), 'recv', clock);
      log.add('client: FIN_WAIT_1 → FIN_WAIT_2 (half-closed: server can still send)', 'state', clock);
      paint();
    }
    function fin2() {
      if (state !== 'FIN_WAIT_2' && state !== 'CLOSING') return;
      clock += 0.02;
      show(seg({ fin: true, ack: true }, ISN_S + 5001, ISN_C + 1002, false), { ar: 'FIN+ACK — السيرفر بيقفل اتجاهه', en: 'FIN+ACK — the server closes its direction' });
      seq.add({ from: 's', to: 'c', label: 'FIN+ACK  seq=' + LAB.hx(ISN_S + 5001, 8) });
      log.add('← FIN+ACK  seq=' + LAB.hx(ISN_S + 5001, 8), 'recv', clock);
      if (state === 'FIN_WAIT_2') { state = 'TIME_WAIT'; twLeft = 60; log.add('client: FIN_WAIT_2 → TIME_WAIT (2×MSL = 60 s on Linux)', 'state', clock); }
      paint();
    }
    function ack2() {
      if (state !== 'TIME_WAIT' && state !== 'CLOSING') return;
      clock += 0.02;
      if (loseAck) {
        log.add('→ final ACK sent but LOST', 'warn', clock);
        clock += 0.5;
        log.add('← peer retransmits FIN after its RTO', 'timer', clock);
        seq.add({ from: 's', to: 'c', label: 'FIN (retransmit)', dashed: true, color: 'rgba(247,178,63,.8)' });
        log.add('→ ACK re-sent from TIME_WAIT — this is why the state exists', 'send', clock);
        loseAck = false;
      } else {
        log.add('→ ACK  ack=' + LAB.hx(ISN_S + 5002, 8) + ' — teardown complete', 'send', clock);
        seq.add({ from: 'c', to: 's', label: 'ACK  ack=' + LAB.hx(ISN_S + 5002, 8) });
      }
      if (state === 'CLOSING') { state = 'TIME_WAIT'; twLeft = 60; log.add('client: CLOSING → TIME_WAIT', 'state', clock); }
      paint();
    }
    function reset() {
      state = 'ESTABLISHED'; clock = 0; twLeft = 0; step = 0;
      seq.clear(); log.clear();
      wire.set({ bytes: [], fields: [], bitWords: 5, title: { ar: 'ابعت FIN الأول', en: 'Send the first FIN' } });
      paint();
    }

    // عدّاد TIME_WAIT: بيتنقص ثانية كل ثانية لحد ما يوصل صفر ويرجع CLOSED.
    var acc = 0;
    api.anim(function (dt) {
      if (state === 'TIME_WAIT' && twLeft > 0) {
        acc += dt;
        if (acc >= 1) { acc = 0; twLeft -= 1; mTw.set(String(twLeft)); }
        if (twLeft === 0) { state = 'CLOSED'; log.add('2×MSL expired → client: TIME_WAIT → CLOSED', 'state', clock); paint(); }
      }
    });

    function paint() {
      b1.disable(state !== 'ESTABLISHED');
      b2.disable(state !== 'FIN_WAIT_1' || simultaneous);
      b3.disable(state !== 'FIN_WAIT_2' && state !== 'CLOSING');
      b4.disable(state !== 'TIME_WAIT' && state !== 'CLOSING');
      mState.set(state);
      mTw.set(state === 'TIME_WAIT' ? String(twLeft) : '0');
      mSeg.set(String(step));
    }
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الإغلاق أربع رسائل لأن كل اتجاه بيتقفل لوحده، وTIME_WAIT مش بطء — هي التأمين: بتمنع آخر ACK إنه يضيع وتخلي القطع القديمة تموت قبل إعادة استخدام نفس المنفذين. اللي بيشوف TIME_WAIT كتير على سيرفر ويقول «المشكلة منه» بيشيل التأمين مش السبب.',
      '<b>Takeaway:</b> Teardown takes four messages because each direction closes on its own, and TIME_WAIT is not slowness — it is insurance: it keeps the last ACK retransmittable and lets stale segments die before the port pair is reused. A pile of TIME_WAIT on a server is the insurance, not the fault.'));
  }
});
