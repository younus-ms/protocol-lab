// ==========================================================================
// المحطة ٨ — التحكم في الازدحام: Slow Start وCongestion Avoidance (RFC 5681)
// المُرسِل مش بيعرف سعة الشبكة، فبيجرّب: بيضاعف كل دورة في البداية،
// وبعد ما يقرب من السعة بيمشي خطوة خطوة، وبيتنصّف عند الفقدان.
// ==========================================================================
LAB.define({
  num: 8, id: 'tcp-congestion', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 18c4 0 4-12 8-12s4 12 8 12"/><path d="M3 21h18"/></svg>',
  title: { ar: 'التحكم في الازدحام: النمو الأُسّي ثم الخطوة الخطوة', en: 'Congestion control: exponential growth, then one step at a time' },
  subtitle: { ar: 'TCP · الازدحام', en: 'TCP · congestion' },
  card: {
    ar: 'نافذة الازدحام بتبدأ صغيرة وبتتضاعف كل دورة، ولما يحصل فقدان بتتراجع وتكمّل ببطء. الشكل ده هو اللي بيحمي الشبكة.',
    en: 'The congestion window starts small and doubles every round; on loss it backs off and creeps forward. That shape is what keeps the network alive.'
  },
  fact: {
    ar: 'RFC 5681 بيعرّف أربع حالات: slow start، congestion avoidance، fast retransmit، fast recovery. في slow start نافذة الازدحام بتزيد بمقدار MSS مع كل ACK (يعني بتتضاعف كل RTT) لحد ما توصل ssthresh. بعد كده في congestion avoidance ببتزيد بـ MSS×MSS/cwnd لكل ACK (زيادة خطية، حوالي MSS كل RTT). عند فقدان بثلاث ACK مكرّرة: fast retransmit — إعادة إرسال القطعة المفقودة بدون انتظار المهلة، وssthresh = max(FlightSize/2, 2×MSS) وcwnd = ssthresh (fast recovery، RFC 5681 §3.2). عند انتهاء المهلة (RTO): cwnd بترجع لـ 1×MSS وssthresh بتتنصّف. القاعدة الأهم: المُرسِل ما بيبعتش أكتر من min(cwnd، النافذة المعلنة).',
    en: 'RFC 5681 defines four phases: slow start, congestion avoidance, fast retransmit, fast recovery. In slow start the congestion window grows by one MSS per ACK (doubling each RTT) until it reaches ssthresh. Then congestion avoidance adds MSS×MSS/cwnd per ACK — a linear increase of roughly one MSS per RTT. On three duplicate ACKs: fast retransmit resends the missing segment without waiting for a timer, ssthresh = max(FlightSize/2, 2×MSS), cwnd = ssthresh (fast recovery, RFC 5681 §3.2). On an RTO: cwnd drops to 1×MSS and ssthresh is halved. The governing rule: never send more than min(cwnd, advertised window).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> سيبها تنمو لحد ما توصل للحد — كل دورة بتضاعف. بعدها اختار «٣ ACK مكرّرة» واضغط دورة: cwnd بتتنصّف وترجع تنمو خطوة خطوة. بعدها اختار «مهلة»: cwnd بترجع لقطعة واحدة.',
    en: '<b>Try this:</b> let it grow: every round doubles it. Then pick “3 dup ACKs” and run a round: cwnd halves and then creeps. Then pick “RTO”: cwnd falls to a single segment.'
  },
  rfcLabel: 'RFC 5681',
  sourceLabel: 'RFC 5681 §3 (TCP congestion control)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5681.html#section-3',

  init: function (api) {
    var MSS = 1460;
    var cwnd = 1 * MSS, ssthresh = 64 * 1024, phase = 'slow start';
    var rounds = 0, losses = 0, timeouts = 0;
    var hist = [1];
    var lossMode = 'none';

    var body = api.card('wire', { ar: 'القطعة اللي بتتبعت', en: 'The segment being sent' }, '');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var chartBody = api.card('stage', { ar: 'نافذة الازدحام (بعدد القطع)', en: 'Congestion window (in segments)' }, 'RFC 5681 §3.1');
    var chart = LAB.chart(chartBody, { yMin: 0, yMax: 70, xLabel: { ar: 'دورة', en: 'round' }, series: [{ data: hist, color: '#9a8cf8' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCwnd = api.metric({ label: { ar: 'cwnd', en: 'cwnd' }, unit: 'seg' });
    var mSsth = api.metric({ label: { ar: 'ssthresh', en: 'ssthresh' }, unit: 'seg' });
    var mPhase = api.metric({ label: { ar: 'المرحلة', en: 'Phase' } });
    var mLoss = api.metric({ label: { ar: 'فقدان', en: 'Losses' } });

    function segs() { return Math.max(1, Math.floor(cwnd / MSS)); }

    function round() {
      rounds++;
      var before = segs();
      if (phase === 'slow start') cwnd = Math.min(cwnd * 2, ssthresh);
      else cwnd = cwnd + MSS;
      if (cwnd >= ssthresh && phase === 'slow start') {
        phase = 'congestion avoidance';
        log.add('round ' + rounds + ': cwnd reached ssthresh → congestion avoidance (linear)', 'state');
      }
      log.add('round ' + rounds + ': sent ' + before + ' segments, cwnd now ' + segs() + ' seg', 'send');

      if (lossMode === 'triple') {
        losses++;
        ssthresh = Math.max(Math.floor(cwnd / 2), 2 * MSS);
        cwnd = ssthresh;
        phase = 'congestion avoidance';
        log.add('3 duplicate ACKs → fast retransmit; ssthresh = max(flight/2, 2·MSS) = ' + Math.floor(ssthresh / MSS) + ' seg, cwnd = ssthresh', 'warn');
        lossMode = 'none';
      } else if (lossMode === 'timeout') {
        losses++; timeouts++;
        ssthresh = Math.max(Math.floor(cwnd / 2), 2 * MSS);
        cwnd = MSS;
        phase = 'slow start';
        log.add('RTO → cwnd = 1·MSS, ssthresh = ' + Math.floor(ssthresh / MSS) + ' seg, back to slow start', 'warn');
        lossMode = 'none';
      }
      hist.push(segs());
      paint();
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الفقدان القادم', en: 'Next loss type' }, value: 'none',
      options: [
        { value: 'none', label: { ar: 'بدون', en: 'none' } },
        { value: 'triple', label: { ar: '٣ ACK مكرّرة', en: '3 dup ACKs' } },
        { value: 'timeout', label: { ar: 'مهلة RTO', en: 'RTO' } }
      ],
      onchange: function (v) { lossMode = v; }
    });
    api.ui.button(api.panel, { label: { ar: 'دورة إرسال', en: 'One round' }, onclick: round });
    api.ui.button(api.panel, { label: { ar: '١٠ دورات', en: 'Ten rounds' }, kind: 'alt', onclick: function () { for (var i = 0; i < 10; i++) round(); } });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost',
      onclick: function () { cwnd = MSS; ssthresh = 64 * 1024; phase = 'slow start'; rounds = 0; losses = 0; hist = [1]; log.clear(); paint(); }
    });

    function paint() {
      mCwnd.set(String(segs()));
      mSsth.set(String(Math.floor(ssthresh / MSS)));
      mPhase.set(phase);
      mLoss.set(String(losses));
      chart.set({ series: [{ data: hist.slice(-40), color: '#9a8cf8' }], yMax: Math.max(16, Math.max.apply(null, hist) + 4) });
      var data = [];
      for (var i = 0; i < 24; i++) data.push(65 + (i % 26));
      var bytes = LAB.buildTcp({
        sport: 49152, dport: 443, seq: (0x2C4A1F3B + rounds * MSS) >>> 0, ack: 0x8B7E2D91,
        win: 64240, flags: { ack: true, psh: true }, options: [], srcIP: 0xC0A8010A, dstIP: 0x5DB8D822, data: data
      });
      wire.set({ bytes: bytes, fields: LAB.f.tcp({ options: false }), bitWords: 5,
        title: { ar: 'بيانات في الدورة ' + rounds + ' — cwnd = ' + segs() + ' قطعة', en: 'Data in round ' + rounds + ' — cwnd = ' + segs() + ' segments' } });
    }
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TCP بيكتشف سعة الشبكة بالتجربة: بيضاعف بسرعة في الأول (slow start) عشان يوصل للسعة بسرعة، وبعدين بيزيد خطوة خطوة عشان ما يزحمش، وبيتنصّف عند أول إشارة فقدان. الشكل المنشاري ده هو اللي بيمنع كل الاتصالات إنها تنهار في نفس اللحظة.',
      '<b>Takeaway:</b> TCP discovers capacity by experiment: it doubles fast at first (slow start) to reach capacity quickly, then climbs one step at a time so it does not overrun, and halves at the first sign of loss. That sawtooth is what keeps every connection from collapsing at the same instant.'));
  }
});
