// ==========================================================================
// المحطة ١٥ — كشف الفقدان ومهلة PTO في QUIC (RFC 9002 §6)
// QUIC مش بيستنى ثلاث ACK مكرّرة زي TCP: بيعدّ الرزم اللي بعدها، وبيمسك
// الفقدان كمان بمؤقّت. ولو مفيش أي رد، PTO بيبعت رزم تحفيز وبيتضاعف.
// ==========================================================================
LAB.define({
  num: 15, id: 'quic-loss-recovery', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h4M9 12h2M14 12h7"/><circle cx="7" cy="12" r="1.6"/><circle cx="12.5" cy="12" r="1.6"/></svg>',
  title: { ar: 'كشف الفقدان في QUIC: عدّاد ومؤقّت، مش انتظار', en: 'QUIC loss detection: a counter and a timer, not a wait' },
  subtitle: { ar: 'QUIC · استرجاع الفقدان', en: 'QUIC · loss recovery' },
  card: {
    ar: 'ثلاث رزم بعدها = مفقودة. أو الوقت عدّى الحد = مفقودة. ولو مفيش رد خالص، PTO بيبعت رزم تحفيز ويستنى ضعف المدة.',
    en: 'Three later packets acknowledged means lost. Or the time threshold passes. With no response at all, PTO sends probe packets and doubles the wait.'
  },
  fact: {
    ar: 'RFC 9002 §6.1 بيعرّف طريقتين لكشف الفقدان: حد الرزم (kPacketThreshold = ٣) — لو رزمة أحدث منها بثلاث أرقام اتأكدت، الأقدم تُعد مفقودة؛ وحد الوقت — لو الرزمة أقدم من ٩/٨ × max(SRTT، أحدث RTT) تُعد مفقودة. الرقم ٩/٨ مش اعتباطي: بيسمح باختلاف بسيط في زمن الوصول قبل الحكم بالفقدان. وPTO (Probe Timeout، §6.2) هو اللي بيشتغل لما مفيش أي ACK خالص: PTO = SRTT + max(4×RTTVAR، 1 ms) + max_ack_delay، وبيتبعت بعده رزم تحفيز (probe) — رزمتين — وبيتضاعف مع كل محاولة فاشلة. الـ ACK في QUIC بيحمل نطاقات (ranges): Largest Acknowledged + ACK Delay + عدد النطاقات + النطاق الأول + فجوات وطولات — عشان يقدر يقول «وصلني ١-٣ و٥-٩» في إطار واحد.',
    en: 'RFC 9002 §6.1 defines two loss tests: the packet threshold (kPacketThreshold = 3), where a packet is lost once three later-numbered packets are acknowledged, and the time threshold, where a packet older than 9/8 × max(SRTT, latest RTT) is declared lost. The 9/8 is not arbitrary: it tolerates small reordering before declaring loss. PTO (§6.2) is what runs when nothing at all comes back: PTO = SRTT + max(4×RTTVAR, 1 ms) + max_ack_delay, after which probe packets are sent (two of them) and the timer doubles on every failure. A QUIC ACK carries ranges: Largest Acknowledged, ACK Delay, range count, first range, then gaps and lengths, so it can say “I have 1-3 and 5-9” in one frame.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ابعت ٨ رزم وأكّد الكل ما عدا رقم ٣: الرزمة ٣ بتتعد مفقودة لما توصل ٣ رزم بعدها. بعدها اسيب كل حاجة من غير رد: PTO بيشتغل ويضاعف نفسه — ١× ثم ٢× ثم ٤×.',
    en: '<b>Try this:</b> send eight packets and acknowledge all but number 3: it is declared lost once three later packets are acknowledged. Then leave everything unanswered: PTO fires and doubles — 1×, 2×, 4×.'
  },
  rfcLabel: 'RFC 9002 §6',
  sourceLabel: 'RFC 9002 §6.1 (loss detection), §6.2 (PTO), §19.3 (ACK frame)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9002.html#section-6',

  init: function (api) {
    var N = 8;
    var sent = [], srtt = 0.040, rttvar = 0.008, latest = 0.040, ptoCount = 0, maxAckDelay = 0.025;
    var granularity = 0.001;
    for (var i = 1; i <= N; i++) sent.push({ pn: i, state: 'flight', time: i * 0.001 });

    var body = api.card('wire', { ar: 'إطار ACK بنطاقات', en: 'The ACK frame with ranges' }, 'RFC 9002 §19.3');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 1 });

    var stripBody = api.card('stage', { ar: 'الرزم في الطريق', en: 'Packets in flight' }, 'RFC 9002 §6.1');
    var strip = api.el('div');
    strip.style.cssText = 'display:flex;gap:6px;flex-wrap:wrap;direction:ltr;padding:6px 0';
    stripBody.appendChild(strip);
    var note = api.el('div', 'small muted');
    note.style.marginTop = '6px';
    note.textContent = api.t('رمادي = في الطريق، أخضر = اتأكد، أحمر = مفقود. اضغط أي رزمة تأكّدها.',
      'Grey = in flight, green = acknowledged, red = lost. Click a packet to acknowledge it.');
    stripBody.appendChild(note);

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSrtt = api.metric({ label: { ar: 'SRTT', en: 'SRTT' }, unit: 'ms' });
    var mVar = api.metric({ label: { ar: 'RTTVAR', en: 'RTTVAR' }, unit: 'ms' });
    var mPto = api.metric({ label: { ar: 'PTO', en: 'PTO' }, unit: 'ms' });
    var mLost = api.metric({ label: { ar: 'مفقود', en: 'Lost' } });

    function lossDelay() { return Math.max(srtt, latest) * 9 / 8; }
    function ptoValue() { return (srtt + Math.max(4 * rttvar, granularity) + maxAckDelay) * Math.pow(2, ptoCount); }

    api.ui.button(api.panel, {
      label: { ar: 'أكّد كل الرزم ما عدا ٣', en: 'Acknowledge all but #3' },
      onclick: function () { ackExcept(3); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'أكّد الرزمة اللي بعدها', en: 'Acknowledge the next packet' }, kind: 'alt',
      onclick: function () { ackNext(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'PTO بينتهي (بدون رد)', en: 'PTO expires (no response)' }, kind: 'alt',
      onclick: function () { pto(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost',
      onclick: function () { sent.forEach(function (s) { s.state = 'flight'; }); ptoCount = 0; log.clear(); render(); }
    });

    function ackExcept(skip) {
      var acked = 0;
      sent.forEach(function (s) { if (s.pn !== skip && s.state === 'flight') { s.state = 'acked'; acked++; } });
      log.add('ACK ranges: 1-' + (skip - 1) + ', ' + (skip + 1) + '-' + N + ' (largest=' + N + ')', 'recv');
      log.add('packet #' + skip + ' now has ' + (N - skip) + ' later packets acknowledged → declared lost (kPacketThreshold=3)', 'warn');
      var s = sent[skip - 1]; if (s) s.state = 'lost';
      // قياس RTT جديد من أكبر رقم متأكد
      latest = 0.045; rttvar = (1 - 0.25) * rttvar + 0.25 * Math.abs(srtt - latest); srtt = (1 - 0.125) * srtt + 0.125 * latest;
      log.add('RTT sample ' + (latest * 1000).toFixed(0) + ' ms → SRTT ' + (srtt * 1000).toFixed(1) + ' ms, RTTVAR ' + (rttvar * 1000).toFixed(1) + ' ms', 'timer');
      render();
    }
    function ackNext() {
      for (var i = 0; i < sent.length; i++) if (sent[i].state === 'flight') { sent[i].state = 'acked'; log.add('packet #' + sent[i].pn + ' acknowledged', 'recv'); break; }
      render();
    }
    function pto() {
      ptoCount++;
      log.add('no ACK received → PTO #' + ptoCount + ' fires at ' + (ptoValue() * 1000).toFixed(1) + ' ms; sending 2 probe packets', 'timer');
      log.add('PTO doubles for the next attempt', 'timer');
      render();
    }

    function ackFrameBytes() {
      var acked = sent.filter(function (s) { return s.state === 'acked'; }).map(function (s) { return s.pn; });
      var largest = acked.length ? Math.max.apply(null, acked) : 0;
      var b = [0x02, largest, 0x00, 0x01, 0x01];  // type 0x02, largest, delay, range count 1, first range 1
      return { bytes: b, largest: largest, count: acked.length };
    }

    function render() {
      strip.innerHTML = '';
      sent.forEach(function (s) {
        var d = api.el('div');
        var col = s.state === 'acked' ? 'rgba(91,217,122,.9)' : s.state === 'lost' ? 'rgba(239,100,114,.9)' : 'rgba(120,160,200,.7)';
        d.style.cssText = 'width:46px;height:38px;border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:11.5px;' +
          'font-weight:800;cursor:pointer;border:1px solid ' + col + ';color:' + col + ';background:rgba(255,255,255,.03)';
        d.textContent = '#' + s.pn;
        d.title = s.state;
        (function (packet) {
          d.addEventListener('click', function () {
            packet.state = packet.state === 'acked' ? 'flight' : 'acked';
            log.add('packet #' + packet.pn + ' → ' + packet.state, 'state');
            render();
          });
        })(s);
        strip.appendChild(d);
      });
      var ack = ackFrameBytes();
      wire.set({ bytes: ack.bytes, fields: [
        { key: 'type', name: { ar: 'نوع الإطار', en: 'Frame type' }, bit: 0, bits: 8, meaning: { ar: '0x02 = ACK بدون ECN.', en: '0x02 = ACK without ECN counts.' }, rfc: 'RFC 9000 §19.3' },
        { key: 'largest', name: { ar: 'أكبر رقم متأكد', en: 'Largest acknowledged' }, bit: 8, bits: 8, meaning: { ar: 'أعلى رقم رزمة اتأكدت. الأرقام تحته تُحسب من النطاقات.', en: 'The highest acknowledged packet number; the numbers below it come from the ranges.' }, rfc: 'RFC 9002 §19.3' },
        { key: 'delay', name: { ar: 'تأخير الإقرار', en: 'ACK delay' }, bit: 16, bits: 8, meaning: { ar: 'المدة اللي المستقبِل استنى قبل ما يبعت الإقرار (بوحدات ٢^الأس × ميكروثانية).', en: 'How long the receiver waited before acknowledging, scaled by a power of two microseconds.' }, rfc: 'RFC 9002 §19.3' },
        { key: 'rc', name: { ar: 'عدد النطاقات', en: 'Range count' }, bit: 24, bits: 8, meaning: { ar: 'عدد النطاقات بعد النطاق الأول.', en: 'How many ranges follow the first.' }, rfc: 'RFC 9000 §19.3.1' },
        { key: 'fr', name: { ar: 'النطاق الأول', en: 'First range' }, bit: 32, bits: 8, meaning: { ar: 'عدد الأرقام المتصلة تحت «أكبر رقم».', en: 'How many consecutive numbers below the largest are acknowledged.' }, rfc: 'RFC 9000 §19.3.1' }
      ], bitWords: 1, title: { ar: 'ACK: largest=' + ack.largest + '، ' + ack.count + ' رزمة مؤكدة', en: 'ACK: largest=' + ack.largest + ', ' + ack.count + ' acknowledged' } });

      mSrtt.set((srtt * 1000).toFixed(1));
      mVar.set((rttvar * 1000).toFixed(1));
      mPto.set((ptoValue() * 1000).toFixed(1));
      mLost.set(String(sent.filter(function (s) { return s.state === 'lost'; }).length));
    }
    render();
    log.add('kPacketThreshold=3 · time threshold = 9/8 × max(SRTT, latest RTT) = ' + (lossDelay() * 1000).toFixed(1) + ' ms', 'timer');

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> QUIC بيكشف الفقدان بعدّاد ومؤقّت معًا: العدّاد بيمسك الفقدان اللي وراه رزم وصلت، والمؤقّت بيمسك آخر الرزم اللي مفيش بعدها حاجة. وPTO مش إعادة إرسال أعمى — هو سؤال: «فيه حاجة وصلت؟» برزمتين، والمضاعفة بتمنع الازدحام لما الشبكة تكون تعبانة.',
      '<b>Takeaway:</b> QUIC detects loss with a counter and a timer together: the counter catches a gap with later packets acknowledged, the timer catches the tail where nothing follows. PTO is not blind retransmission — it asks “did anything arrive?” with two probes, and the doubling keeps a struggling path from being hammered.'));
  }
});
