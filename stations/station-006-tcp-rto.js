// ==========================================================================
// المحطة ٦ — مهلة إعادة الإرسال RTO (RFC 6298)
// المهلة مش رقم ثابت: بتتحسب من قياسات RTT (SRTT وRTTVAR)، وبتتضاعف
// مع كل محاولة فاشلة. المحطة بتخلي المستخدم يضيف قياسات ويشوف الرقم بيتحرك.
// ==========================================================================
LAB.define({
  num: 6, id: 'tcp-rto', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="13" r="8"/><path d="M12 9v4l3 2M9 2h6"/></svg>',
  title: { ar: 'مهلة إعادة الإرسال: RTO من قياس RTT', en: 'The retransmission timeout: RTO from measured RTT' },
  subtitle: { ar: 'TCP · الزمن', en: 'TCP · timing' },
  card: {
    ar: 'RTO = SRTT + 4×RTTVAR، بحد أدنى ثانية. ومع كل محاولة فاشلة بتتضاعف — عشان الشبكة اللي بتضيّع مش هتتحسّن لو زنقناها.',
    en: 'RTO = SRTT + 4×RTTVAR, with a one-second floor. Every failed attempt doubles it, because a lossy path does not improve under pressure.'
  },
  fact: {
    ar: 'RFC 6298 بيحسب المهلة على أربع خطوات: أول قياس RTT بيخلي SRTT = R والـ RTTVAR = R/2؛ وبعد كده RTTVAR = (1−β)×RTTVAR + β×|SRTT−R|، وSRTT = (1−α)×SRTT + α×R، وα = ١/٨ وβ = ١/٤؛ وأخيرًا RTO = SRTT + max(G, 4×RTTVAR). الحد الأدنى ثانية واحدة (RFC 6298 §2.4)، والحد الأقصى ٦٠ ثانية على الأقل لازم يتدعم. مع كل إعادة إرسال RTO بتتضاعف (exponential backoff) لحد حدها الأقصى. الخطأ الشائع: حساب RTO من غير الطوابع الزمنية بيقيس RTT مرة واحدة لكل نافذة، وده بيخلي المهلة بطيئة في التكيّف؛ خيار Timestamps (RFC 7323) بيحل ده.',
    en: 'RFC 6298 computes the timer in four steps: the first RTT sample sets SRTT = R and RTTVAR = R/2; then RTTVAR = (1−β)·RTTVAR + β·|SRTT−R|, and SRTT = (1−α)·SRTT + α·R, with α = 1/8 and β = 1/4; finally RTO = SRTT + max(G, 4·RTTVAR). The floor is one second (RFC 6298 §2.4) and at least 60 seconds must be supported as a ceiling. Every retransmission doubles the RTO (exponential backoff) up to that ceiling. The classic mistake: without timestamps you get one RTT sample per window, so the estimate adapts slowly; the Timestamps option (RFC 7323) fixes that.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «قياس RTT» كذا مرة بقيم متقاربة — RTO بينزل ويستقر. بعدها أضف قياس شاذ (٣ ثواني) وشوف RTTVAR بيكبر وRTO بيقفز. بعدها اضغط «إعادة إرسال» ثلاث مرات: كل مرة بتضاعف.',
    en: '<b>Try this:</b> add several close RTT samples: RTO settles. Then add one outlier (3 s) and watch RTTVAR grow and RTO jump. Then hit “retransmit” three times: it doubles each time.'
  },
  rfcLabel: 'RFC 6298',
  sourceLabel: 'RFC 6298 §2 (computing the RTO)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6298.html#section-2',

  init: function (api) {
    var srtt = null, rttvar = null, rto = 1, backoff = 0;
    var samples = [];
    var CIP = 0xC0A8010A, SIP = 0x5DB8D822;

    var body = api.card('wire', { ar: 'القطعة المعاد إرسالها', en: 'The retransmitted segment' }, 'same sequence number');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var chartBody = api.card('stage', { ar: 'RTO مع كل محاولة', en: 'RTO per attempt' }, 'RFC 6298 §2');
    var chart = LAB.chart(chartBody, { yMin: 0, yMax: 8, xLabel: { ar: 'المحاولة', en: 'attempt' }, series: [{ data: [], color: '#f7b23f' }] });

    var logBody = api.card('log', { ar: 'الحساب خطوة بخطوة', en: 'The arithmetic, step by step' }, '');
    var log = LAB.log(logBody);

    var mSrtt = api.metric({ label: { ar: 'SRTT', en: 'SRTT' }, unit: 's' });
    var mVar = api.metric({ label: { ar: 'RTTVAR', en: 'RTTVAR' }, unit: 's' });
    var mRto = api.metric({ label: { ar: 'RTO', en: 'RTO' }, unit: 's' });
    var mTry = api.metric({ label: { ar: 'المحاولة', en: 'Attempt' } });

    var rttSlider = api.ui.slider(api.panel, {
      label: { ar: 'قياس RTT الجديد', en: 'New RTT sample' }, min: 0.005, max: 3, step: 0.005, value: 0.040,
      format: function (v) { return (v * 1000).toFixed(0) + ' ms'; }
    });
    api.ui.button(api.panel, {
      label: { ar: 'أضف قياس RTT', en: 'Add an RTT sample' },
      onclick: function () { addSample(rttSlider.value); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة إرسال (تضاعف)', en: 'Retransmit (back off)' }, kind: 'alt',
      onclick: function () { retransmit(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة من الأول', en: 'Reset' }, kind: 'ghost',
      onclick: function () { srtt = null; rttvar = null; rto = 1; backoff = 0; samples = []; log.clear(); paint(); }
    });

    function addSample(r) {
      // أول قياس: SRTT = R و RTTVAR = R/2 (RFC 6298 §2.2)
      if (srtt == null) {
        srtt = r; rttvar = r / 2;
        log.add('first sample R=' + r.toFixed(3) + ' s → SRTT=R, RTTVAR=R/2', 'state');
      } else {
        var alpha = 0.125, beta = 0.25;
        var err = Math.abs(srtt - r);
        rttvar = (1 - beta) * rttvar + beta * err;
        srtt = (1 - alpha) * srtt + alpha * r;
        log.add('R=' + r.toFixed(3) + ' → RTTVAR=' + rttvar.toFixed(4) + ', SRTT=' + srtt.toFixed(4), 'state');
      }
      backoff = 0;
      rto = Math.min(60, Math.max(1, srtt + Math.max(0.001, 4 * rttvar)));
      log.add('RTO = SRTT + max(G,4×RTTVAR) = ' + rto.toFixed(3) + ' s (floor 1 s)', 'timer');
      samples.push(rto);
      paint();
    }
    function retransmit() {
      backoff++;
      rto = Math.min(60, rto * 2);
      samples.push(rto);
      var bytes = LAB.buildTcp({
        sport: 49152, dport: 443, seq: 0x2C4A1F3B + 1000, ack: 0x8B7E2D91, win: 64240,
        flags: { ack: true, psh: true }, options: [], srcIP: CIP, dstIP: SIP, data: [0x47, 0x45, 0x54, 0x20, 0x2f]
      });
      wire.set({ bytes: bytes, fields: LAB.f.tcp({ options: false }), bitWords: 5,
        title: { ar: 'نفس الـ seq بالظبط — المستقبِل يعرف إنها تكرار', en: 'Exactly the same seq — the receiver knows it is a duplicate' } });
      log.add('retransmission #' + backoff + ' → RTO doubled to ' + rto.toFixed(2) + ' s', 'warn');
      paint();
    }
    function paint() {
      mSrtt.set(srtt == null ? '—' : srtt.toFixed(3));
      mVar.set(rttvar == null ? '—' : rttvar.toFixed(3));
      mRto.set(rto.toFixed(2));
      mTry.set(String(backoff));
      chart.set({ series: [{ data: samples.slice(-24), color: '#f7b23f' }], yMax: Math.max(4, Math.ceil(rto) + 1) });
    }

    // الحالة الابتدائية: RTO = ثانية واحدة قبل أي قياس (RFC 6298 §2.1).
    log.add('initial RTO = 1 s (RFC 6298 §2.1)', 'timer');
    var first = LAB.buildTcp({ sport: 49152, dport: 443, seq: 0x2C4A1F3C, ack: 0x8B7E2D91, win: 64240,
      flags: { ack: true, psh: true }, options: [], srcIP: CIP, dstIP: SIP, data: [0x47, 0x45, 0x54] });
    wire.set({ bytes: first, fields: LAB.f.tcp({ options: false }), bitWords: 5, title: { ar: 'القطعة اللي بنقيس عليها', en: 'The segment we are timing' } });
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RTO تقدير متحرّك: بيبدأ ثانية، بيتعلّم من كل قياس RTT، وبيتضاعف لما الشبكة تضيّع. لو صغر أوي هيبعت تكرارات مالهاش لازمة، ولو كبر أوي هيستنى طويل قبل ما يصلّح. الرقم مش «إعداد» — هو نتيجة حساب مستمر.',
      '<b>Takeaway:</b> RTO is a moving estimate: it starts at one second, learns from every RTT sample, and doubles when the path loses packets. Too small and it sends needless retransmissions; too large and it waits far too long to recover. The number is not a setting, it is the output of a running calculation.'));
  }
});
