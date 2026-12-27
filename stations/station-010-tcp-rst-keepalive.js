// ==========================================================================
// المحطة ١٠ — RST ومَتَى نقبله، والاتصال النصفي، والـ keepalive
// (RFC 9293 §3.5.2، §3.8.4؛ RFC 1122 §4.2.3.6)
// RST مش رسالة «اقفل الاتصال» بس: لازم رقم تسلسله يقع في النافذة،
// وإلا الطرف بيرميها — وده اللي بيمنع RST مزوّر من قتل الاتصال.
// ==========================================================================
LAB.define({
  num: 10, id: 'tcp-rst-keepalive', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  title: { ar: 'RST والاتصال النصفي والـ keepalive', en: 'RST, half-open connections and keepalive' },
  subtitle: { ar: 'TCP · القطع والكشف', en: 'TCP · abort and detect' },
  card: {
    ar: 'RST برقم تسلسل غلط بيترمى. والاتصال اللي ساكت ساعتين بيتبعتله ٩ مجسّات قبل ما النظام يحكم إنه ميت.',
    en: 'A RST with the wrong sequence number is thrown away. A silent connection gets nine probes over two hours before the system calls it dead.'
  },
  fact: {
    ar: 'قاعدة قبول RST في RFC 9293 §3.5.2: في حالة ESTABLISHED، الـ RST بيتقبل فقط لو رقم تسلسله يقع داخل نافذة الاستقبال؛ وإلا فهو قطعة قديمة أو مزوّرة وبتترمى. ده اللي بيمنع هجوم بسيط: أي حد يعرف المنفذين يبعت RST ويقتل الاتصال. الاتصال النصفي (half-open) بيحصل لما طرف يموت من غير ما يبعت FIN — السيرفر بيفضل شايل الحالة، والعميل بقى في حالة تانية. الـ keepalive (RFC 1122 §4.2.3.6) هو الكشف الافتراضي: بعد ساعتين سكوت (idle) بيتبعت مجسّ أول، وبعدين كل ٧٥ ثانية، وبعد ٩ مجسّات من غير رد الاتصال بيتقفل — يعني حوالي ساعتين و١١ دقيقة. keepalive مش جزء من TCP الأصلي، وهو اختياري وبيتبعت بـ seq = SND.NXT − 1 (بايت وهمي) عشان الطرف التاني يرد ACK من غير ما يعتبره بيانات.',
    en: 'The RST acceptance rule in RFC 9293 §3.5.2: in ESTABLISHED a RST is accepted only if its sequence number falls inside the receive window; otherwise it is stale or forged and is dropped. That single rule blocks the simplest attack: anyone who knows the port pair sending a RST to kill the connection. A half-open connection happens when one side dies without a FIN: the server keeps the state, the client has moved on. Keepalive (RFC 1122 §4.2.3.6) is the default detector: after two hours idle it sends a first probe, then one every 75 seconds, and after nine unanswered probes the connection is closed — about two hours eleven minutes. Keepalive is not part of original TCP, it is optional, and it sends seq = SND.NXT − 1 (a junk byte) so the peer answers with an ACK instead of treating it as data.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «رقم تسلسل RST» بره النافذة — القطعة بتترمى والاتصال بيفضل شغال. رجّعه جوّه النافذة — الاتصال بيتقفل فورًا. ده كل الفرق بين إدارة مشروعة وهجوم.',
    en: '<b>Try this:</b> slide the RST sequence number outside the window: the segment is dropped and the connection lives. Move it inside: the connection dies at once. That is the whole difference between legitimate management and an attack.'
  },
  rfcLabel: 'RFC 9293 §3.5.2',
  sourceLabel: 'RFC 9293 §3.5.2, §3.8.4; RFC 1122 §4.2.3.6',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5.2',

  init: function (api) {
    var RCV_NXT = 0x2C4A1F3B + 5000, RCV_WND = 64240;
    var rstSeq = RCV_NXT + 100;      // داخل النافذة في البداية
    var alive = true;
    var kaIdle = 0, kaProbes = 0;

    var body = api.card('wire', { ar: 'قطعة RST', en: 'The RST segment' }, 'RFC 9293 §3.5.2');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var stageBody = api.card('stage', { ar: 'نافذة الاستقبال وموضع رقم التسلسل', en: 'The receive window and where the sequence number falls' }, 'RFC 9293 §3.4.1');
    var stage = LAB.stage(stageBody, { height: 150, onDraw: drawWindow });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mAccept = api.metric({ label: { ar: 'القرار', en: 'Verdict' } });
    var mState = api.metric({ label: { ar: 'الاتصال', en: 'Connection' } });
    var mKa = api.metric({ label: { ar: 'مجسّات keepalive', en: 'Keepalive probes' } });
    var mClock = api.metric({ label: { ar: 'سكوت', en: 'Idle' }, unit: 'min' });

    function drawWindow(ctx, W, H) {
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = '#04070d'; ctx.fillRect(0, 0, W, H);
      var pad = 24, y = H * 0.45, barW = W - pad * 2;
      // النافذة من RCV_NXT إلى RCV_NXT+RCV_WND، ومعروضة على مقياس ٢٠ كيلو حولها.
      var lo = RCV_NXT - 10000, hi = RCV_NXT + RCV_WND + 10000;
      var x = function (v) { return pad + ((v - lo) / (hi - lo)) * barW; };
      ctx.fillStyle = 'rgba(55,214,194,.16)';
      ctx.fillRect(x(RCV_NXT), y - 18, x(RCV_NXT + RCV_WND) - x(RCV_NXT), 36);
      ctx.strokeStyle = 'rgba(55,214,194,.8)';
      ctx.strokeRect(x(RCV_NXT), y - 18, x(RCV_NXT + RCV_WND) - x(RCV_NXT), 36);
      ctx.fillStyle = '#93a6c0';
      ctx.font = '10px system-ui,sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('RCV.NXT', x(RCV_NXT), y - 24);
      ctx.fillText('RCV.NXT + RCV.WND', x(RCV_NXT + RCV_WND), y - 24);
      var inside = rstSeq >= RCV_NXT && rstSeq <= RCV_NXT + RCV_WND;
      ctx.fillStyle = inside ? '#ef6472' : '#546b86';
      ctx.beginPath(); ctx.arc(x(rstSeq), y, 7, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = inside ? '#ff9aa5' : '#8fa6c0';
      ctx.fillText('RST seq', x(rstSeq), y + 32);
      ctx.textAlign = 'left';
      ctx.fillStyle = '#6b7f99';
      ctx.fillText(api.t('النافذة المقبولة', 'acceptable window'), pad, H - 12);
    }

    var slider = api.ui.slider(api.panel, {
      label: { ar: 'رقم تسلسل RST بالنسبة لـ RCV.NXT', en: 'RST sequence relative to RCV.NXT' },
      min: -20000, max: 80000, step: 100, value: 100,
      format: function (v) { return (v >= 0 ? '+' : '') + LAB.fmt(v); },
      oninput: function (v) { rstSeq = (RCV_NXT + v) >>> 0; evaluate(); }
    });

    api.ui.button(api.panel, {
      label: { ar: 'ابعت RST', en: 'Send the RST' }, kind: 'alt',
      onclick: function () { evaluate(true); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابدأ keepalive (سكوت ساعتين)', en: 'Run keepalive (2 h idle)' },
      onclick: function () { keepalive(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost',
      onclick: function () { alive = true; kaIdle = 0; kaProbes = 0; rstSeq = RCV_NXT + 100; slider.set(100); log.clear(); evaluate(); }
    });

    function evaluate(send) {
      var inside = rstSeq >= RCV_NXT && rstSeq <= RCV_NXT + RCV_WND;
      var bytes = LAB.buildTcp({
        sport: 49152, dport: 443, seq: rstSeq, ack: 0, win: 0,
        flags: { rst: true }, options: [], srcIP: 0xC0A8010A, dstIP: 0x5DB8D822
      });
      wire.set({ bytes: bytes, fields: LAB.f.tcp({ options: false }), bitWords: 5,
        title: { ar: 'RST  seq=' + LAB.hx(rstSeq, 8), en: 'RST  seq=' + LAB.hx(rstSeq, 8) } });
      stage.redraw();
      mAccept.set(inside ? api.t('مقبول', 'accepted') : api.t('مترمي', 'dropped'));
      mAccept.tone(inside ? '#ef6472' : '#5bd97a');
      if (send) {
        if (inside && alive) {
          alive = false;
          log.add('RST seq=' + LAB.hx(rstSeq, 8) + ' inside the window → connection aborted', 'warn');
          log.add('ESTABLISHED → CLOSED (RFC 9293 §3.5.2)', 'state');
        } else if (!inside) {
          log.add('RST seq=' + LAB.hx(rstSeq, 8) + ' outside the window → silently dropped, connection survives', 'timer');
        } else {
          log.add('connection already closed — nothing to abort', 'timer');
        }
      }
      paint();
    }

    function keepalive() {
      // ساعتين سكوت، بعدها ٩ مجسّات كل ٧٥ ثانية = ١١.٢٥ دقيقة زيادة.
      log.add('idle 2 h reached → first keepalive probe (seq = SND.NXT−1)', 'timer');
      for (var i = 1; i <= 9; i++) {
        kaProbes = i;
        kaIdle = 120 + i * 1.25;
        log.add('probe ' + i + '/9 at +' + (i * 75) + ' s — no response', 'timer');
      }
      alive = false;
      log.add('9 probes unanswered → connection closed after 2 h 11 min 15 s (RFC 1122 §4.2.3.6)', 'warn');
      paint();
    }

    function paint() {
      mState.set(alive ? 'ESTABLISHED' : 'CLOSED');
      mState.tone(alive ? '#5bd97a' : '#ef6472');
      mKa.set(kaProbes + ' / 9');
      mClock.set(String(kaIdle.toFixed(0)));
    }
    evaluate();
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RST قطعة عادية ليها رقم تسلسل، والتحقق من الرقم هو خط الدفاع الوحيد ضد إغلاق مزوّر. والاتصال اللي ساكت مش ميت بالضرورة — keepalive بيدّي النظام طريقة يقرر، بس على حساب ساعتين وربع قبل ما يعرف.',
      '<b>Takeaway:</b> A RST is an ordinary segment with a sequence number, and validating that number is the only defence against a forged close. A silent connection is not necessarily dead; keepalive gives the system a way to decide, at the cost of two and a quarter hours before it knows.'));
  }
});
