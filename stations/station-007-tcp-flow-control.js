// ==========================================================================
// المحطة ٧ — التحكم في التدفّق: نافذة المستقبِل (RFC 9293 §3.4، §3.8.6)
// المستقبِل هو اللي بيحدد سرعة المُرسِل عن طريق رقم واحد في كل ACK:
// عدد البايتات اللي لسه مستعد يستقبلها. لما يوصل صفر، المُرسِل بيقف.
// ==========================================================================
LAB.define({
  num: 7, id: 'tcp-flow-control', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 5v14M17 5v14M7 12h10"/></svg>',
  title: { ar: 'التحكم في التدفّق: النافذة اللي بيعلنها المستقبِل', en: 'Flow control: the window the receiver advertises' },
  subtitle: { ar: 'TCP · التدفّق', en: 'TCP · flow control' },
  card: {
    ar: 'المستقبِل بيقول في كل ACK: «مستعد أستقبل كذا بايت». المخزن امتلأ؟ النافذة تبقى صفر والمُرسِل يقف.',
    en: 'Every ACK says how many more bytes the receiver will take. Buffer full? The window is zero and the sender stops.'
  },
  fact: {
    ar: 'حقل النافذة ١٦ بت في هيدر TCP معناه: «من رقم الإقرار ده، مستعد أستقبل كذا بايت كمان». النافذة الفعلية = حجم المخزن − اللي متخزّن ومش متقرأ. لما توصل صفر، المُرسِل بيمتنع عن الإرسال وبيبدأ يبعت «مجسّ نافذة» (window probe) بايت واحد كل فترة عشان يعرف إمتى النافذة تفتح تاني — لأن تحديث النافذة نفسه ممكن يضيع. مع تكبير النافذة (RFC 7323) أقصى قيمة بتبقى 65535 × 2^shift، وده اللي بيسمح بمنتج نطاق-تأخير كبير. ملاحظة مهمة: التحكم في التدفّق بيحمي المستقبِل، والتحكم في الازدحام (المحطة ٨) بيحمي الشبكة — الاتنين مختلفين وبيشتغلوا مع بعض.',
    en: 'The 16-bit window field means: from this acknowledgment number, I will accept this many more bytes. The effective window is the buffer size minus what is stored and unread. At zero the sender stops and starts sending one-byte window probes, because the window update itself can be lost. With window scaling (RFC 7323) the ceiling becomes 65535 × 2^shift, which allows a large bandwidth-delay product. Flow control protects the receiver; congestion control (station 8) protects the network. They are different and they work together.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ابعت بيانات لحد ما النافذة توصل صفر — المُرسِل هيقف. بعدها اضغط «التطبيق قرأ ٤ كيلو» وشوف تحديث النافذة بيرجع الإرسال. جرّب كمان تقرأ بايت واحد بس: النافذة بتفتح شويّة صغيرة (Silly Window Syndrome).',
    en: '<b>Try this:</b> keep sending until the window hits zero and the sender stops. Then click “the application read 4 KB” and watch the window update restart it. Try reading a single byte: the window opens a tiny crack (silly window syndrome).'
  },
  rfcLabel: 'RFC 9293 §3.4',
  sourceLabel: 'RFC 9293 §3.4, §3.8.6 (flow control, zero window)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9293.html#section-3.8.6',

  init: function (api) {
    var BUF = 65535, used = 0, win = BUF, sent = 0, probes = 0, clock = 0;
    var MSS = 1460;
    var CIP = 0xC0A8010A, SIP = 0x5DB8D822;
    var hist = [BUF];

    var body = api.card('wire', { ar: 'ACK اللي بيحمل النافذة', en: 'The ACK that carries the window' }, 'RFC 9293 §3.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var chartBody = api.card('stage', { ar: 'النافذة مع الوقت', en: 'The window over time' }, 'bytes');
    var chart = LAB.chart(chartBody, { yMin: 0, yMax: BUF, xLabel: { ar: 'الحدث', en: 'event' }, series: [{ data: hist, color: '#37d6c2' }] });

    var logBody = api.card('log', { ar: 'سجل الأحداث', en: 'Event log' }, '');
    var log = LAB.log(logBody);

    var mWin = api.metric({ label: { ar: 'النافذة المعلنة', en: 'Advertised window' }, unit: 'B' });
    var mUsed = api.metric({ label: { ar: 'في المخزن', en: 'Buffered' }, unit: 'B' });
    var mState = api.metric({ label: { ar: 'حالة المُرسِل', en: 'Sender' } });
    var mProbe = api.metric({ label: { ar: 'مجسّات', en: 'Probes' } });

    function drawAck() {
      var bytes = LAB.buildTcp({
        sport: 443, dport: 49152, seq: 0x8B7E2D90, ack: 0x2C4A1F3B + sent, win: win,
        flags: { ack: true }, options: [], srcIP: SIP, dstIP: CIP
      });
      wire.set({ bytes: bytes, fields: LAB.f.tcp({ options: false }), bitWords: 5,
        title: { ar: 'ACK: ack=' + LAB.fmt(sent) + ' win=' + LAB.fmt(win), en: 'ACK: ack=' + LAB.fmt(sent) + ' win=' + LAB.fmt(win) },
        select: 'win' });
    }

    api.ui.button(api.panel, {
      label: { ar: 'المُرسِل يبعت ٨ كيلو', en: 'Sender pushes 8 KB' },
      onclick: function () {
        var can = Math.min(8192, win);
        if (can <= 0) {
          probes++; clock += 0.2;
          log.add('window is 0 → sender stops and sends a 1-byte probe', 'warn', clock);
          mProbe.set(String(probes));
          return;
        }
        used += can; sent += can; win = BUF - used;
        clock += 0.01;
        log.add('→ ' + LAB.fmt(can) + ' B sent · receiver buffer ' + LAB.fmt(used) + '/' + LAB.fmt(BUF) + ' → window ' + LAB.fmt(win), 'send', clock);
        if (win === 0) log.add('window = 0: sender must stop (RFC 9293 §3.8.6)', 'warn', clock);
        hist.push(win);
        paint();
      }
    });
    api.ui.button(api.panel, {
      label: { ar: 'التطبيق قرأ ٤ كيلو', en: 'Application read 4 KB' }, kind: 'alt',
      onclick: function () { readBytes(4096); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'التطبيق قرأ بايت واحد', en: 'Application read 1 byte' }, kind: 'alt',
      onclick: function () { readBytes(1); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost',
      onclick: function () { used = 0; win = BUF; sent = 0; probes = 0; clock = 0; hist = [BUF]; log.clear(); paint(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم مخزن المستقبِل', en: 'Receiver buffer' }, min: 8192, max: 262144, step: 1024, value: BUF,
      format: function (v) { return LAB.fmt(v) + ' B'; },
      oninput: function (v) { BUF = v; win = Math.max(0, BUF - used); paint(); }
    });

    function readBytes(n) {
      if (used === 0) { log.add('nothing to read', 'timer', clock); return; }
      var k = Math.min(n, used);
      used -= k; win = BUF - used; clock += 0.005;
      log.add('app read ' + LAB.fmt(k) + ' B → window update ' + LAB.fmt(win), 'recv', clock);
      drawAck();
      hist.push(win);
      paint();
    }

    function paint() {
      drawAck();
      mWin.set(LAB.fmt(win)); mUsed.set(LAB.fmt(used));
      mState.set(win > 0 ? (win < MSS ? 'window limited' : 'sending') : 'blocked');
      mProbe.set(String(probes));
      chart.set({ series: [{ data: hist.slice(-40), color: '#37d6c2' }], yMax: BUF });
    }
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التحكم في التدفّق اتفاق على المساحة: المستقبِل بيعلن كل بايت فاضي عنده، والمُرسِل مش بيبعت أكتر من كده. لما النافذة تقفل، ما فيش إرسال — ومفيش فقدان، لأننا منعنا المُرسِل قبل ما يغرق المستقبِل. وده الفرق بينه وبين الازدحام: هنا المشكلة عند الطرف، وهناك في الشبكة.',
      '<b>Takeaway:</b> Flow control is an agreement about space: the receiver advertises every free byte and the sender never exceeds it. When the window closes there is no sending, and no loss either, because the sender was stopped before it could drown the receiver. That is the difference from congestion: here the problem is at the endpoint, there it is in the network.'));
  }
});
