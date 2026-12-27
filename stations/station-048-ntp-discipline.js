// ==========================================================================
// المحطة ٤٨ — انضباط الساعة في NTP (RFC 5905 §11, §12)
// سؤال واحد: لو عندك ثمانية قياسات مختلفة للفرق، تعمل إيه؟
// NTP بياخد أحسنها (أقل تأخير)، وبيصحّح الساعة بالتدوير (slew) مش بالقفز.
// ==========================================================================
LAB.define({
  num: 48, id: 'ntp-discipline', category: 'telemetry',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18l4-6 4 3 4-8 4 5"/><path d="M4 20h16"/></svg>',
  title: { ar: 'انضباط الساعة: تختار وتصحّح', en: 'Clock discipline: choose, then correct' },
  subtitle: { ar: 'NTP · فلتر وslew', en: 'NTP · the filter and slewing' },
  card: {
    ar: 'ثمانية قياسات، واحد بس بيتاخد (الأقل تأخير)، والتصحيح بيمشي بالتدوير — القفز بيكسر كل حاجة بتعد الوقت.',
    en: 'Eight samples, only one is used (the lowest delay), and the correction is slewed — stepping breaks everything that counts time.'
  },
  fact: {
    ar: 'NTP مابيثقش في قياس واحد: بياخد ٨ قياسات (clock filter) ويرتّبها بالتأخير، ويختار اللي تأخيره أقل — لأن أقل تأخير معناه أقل خطأ (الخطأ محدود بنص التأخير). بعد كده مرحلة الاختيار (selection) بين سيرفرات متعددة: الخوارزمية بتشيل "falsetickers" — السيرفرات اللي قيمتها برّه إجماع الأغلبية (Marzullo algorithm)، وبعدها clustering بيقلّل المجموعة. التصحيح: لو الفرق أكبر من ١٢٨ مللي ثانية (step threshold) بيعمل step — قفزة فورية، لأن التصحيح التدريجي هياخد ساعات. لو أقل، بيعمل slew: بيغيّر سرعة الساعة بنسبة صغيرة (أقصى ٥٠٠ جزء في المليون = 0.05%) لحد ما الفرق يخلص — يعني تصحيح ٥٠٠ مللي ثانية بياخد حوالي ١٠٠٠ ثانية. السبب: الوقت لازم يفضل متصل — أي حاجة بتعدّ الثواني (قواعد بيانات، شهادات، سجلات، أنظمة ملفات) بتتكسر لو الوقت رجع لورا أو قفز. الـ poll interval بيتكيّف: لو الساعة مستقرة، NTP بيقلّل السؤال (لحد ١٠٢٤ ثانية)، ولو مش مستقرة بيزيده. الـ dispersion بيزيد مع الوقت من غير تحديث، فالساعة بتفقد "ثقتها" لو السيرفر سكت.',
    en: 'NTP does not trust a single measurement: it keeps 8 samples (the clock filter), sorts them by delay and picks the one with the lowest delay — because a lower delay means a smaller error (the error is bounded by half the delay). Then the selection stage across multiple servers: the algorithm removes falsetickers, servers whose value falls outside the majority’s agreement (the Marzullo algorithm), and clustering then shrinks the set. Correction: if the offset exceeds 128 ms (the step threshold) it steps — an instant jump, because slewing would take hours. Below that it slews: it runs the clock slightly fast or slow (at most 500 parts per million = 0.05%) until the offset is gone — so a 500 ms correction takes about 1000 seconds. The reason: time must stay continuous — anything that counts seconds (databases, certificates, logs, filesystems) breaks if time jumps backwards or forwards. The poll interval adapts: a stable clock is asked less often (up to 1024 seconds), an unstable one more. Dispersion grows over time without an update, so a clock loses confidence when the server goes quiet.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «تشتّت القياسات» وشوف الفلتر بيختار إزاي، وحرّك «الفرق» لحد ما يعدّي ١٢٨ مللي وشوف التصحيح بيتحوّل من slew لـ step. ولاحظ زمن التصحيح: ٥٠٠ مللي ثانية بـ slew بتاخد أكتر من ١٦ دقيقة.',
    en: '<b>Try this:</b> move “sample spread” and watch how the filter chooses, then push “offset” past 128 ms and see the correction switch from slew to step. Note the time: 500 ms by slew takes over 16 minutes.'
  },
  rfcLabel: 'RFC 5905 §11.2',
  sourceLabel: 'RFC 5905 §11.2 (clock filter), §11.2.1 (selection), §11.3 (clock discipline), §7.3 (dispersion)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5905.html#section-11.2',

  init: function (api) {
    var st = { offset: 90, spread: 30 };

    var chartBody = api.card('stage', { ar: 'ثمانية قياسات', en: 'Eight samples' }, 'RFC 5905 §11.2');
    var samples = [];
    var chart = LAB.chart(chartBody, { yMin: -200, yMax: 200, xLabel: { ar: 'قياس', en: 'sample' }, series: [{ data: samples, color: '#f7b23f' }] });

    var stageBody = api.card('stage', { ar: 'التصحيح', en: 'The correction' }, 'RFC 5905 §11.3');
    var host = api.el('div');
    stageBody.appendChild(host);

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mChosen = api.metric({ label: { ar: 'القياس المختار', en: 'Chosen sample' }, unit: 'ms' });
    var mMode = api.metric({ label: { ar: 'طريقة التصحيح', en: 'Correction' } });
    var mTime = api.metric({ label: { ar: 'زمن التصحيح', en: 'Time to fix' }, unit: 's' });
    var mPoll = api.metric({ label: { ar: 'فترة السؤال', en: 'Poll interval' }, unit: 's' });

    api.ui.slider(api.panel, {
      label: { ar: 'الفرق الحقيقي', en: 'True offset' }, min: -600, max: 600, step: 10, value: 90,
      format: function (v) { return v + ' ms'; },
      oninput: function (v) { st.offset = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'تشتّت القياسات', en: 'Sample spread' }, min: 0, max: 120, step: 5, value: 30,
      format: function (v) { return v + ' ms'; },
      oninput: function (v) { st.spread = v; build(); }
    });

    var stage = LAB.stage(host, {
      height: 160,
      onDraw: function (ctx, W, H) {
        var step = Math.abs(st.offset) > 128;
        ctx.font = '12px system-ui, sans-serif';
        var x = 30, w = W - 60, y = H * 0.45;
        ctx.strokeStyle = 'rgba(120,140,170,.45)';
        ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(x + w, y); ctx.stroke();
        // الفرق
        var px = x + w / 2, target = x + w / 2 + (st.offset / 600) * (w / 2);
        ctx.strokeStyle = step ? 'rgba(239,100,114,.9)' : 'rgba(55,214,194,.9)';
        ctx.lineWidth = 3;
        ctx.beginPath(); ctx.moveTo(px, y); ctx.lineTo(target, y); ctx.stroke();
        ctx.fillStyle = step ? 'rgba(239,100,114,.9)' : 'rgba(55,214,194,.9)';
        ctx.beginPath(); ctx.arc(target, y, 5, 0, Math.PI * 2); ctx.fill();
        ctx.fillStyle = 'rgba(160,185,215,.85)';
        ctx.textAlign = 'center';
        ctx.fillText(api.t('الساعة الحالية', 'clock now'), px, y + 26);
        ctx.fillText(api.t('الوقت الصحيح', 'correct time'), target, y - 14);
        ctx.fillStyle = step ? 'rgba(239,100,114,.95)' : 'rgba(90,215,150,.9)';
        ctx.font = 'bold 13px system-ui, sans-serif';
        ctx.fillText(step ? api.t('step: قفزة فورية (الفرق > ١٢٨ مللي)', 'step: an instant jump (offset > 128 ms)') : api.t('slew: تدوير بنسبة ٠.٠٥٪ لحد ما الفرق يخلص', 'slew: run at 0.05% until the offset is gone'), W / 2, H - 12);
      }
    });

    function build() {
      // ثمانية قياسات: الفرق الحقيقي ± تشتّت، مع تأخيرات مختلفة
      var list = [], delays = [12, 18, 9, 44, 15, 61, 22, 31];
      for (var i = 0; i < 8; i++) {
        var noise = Math.sin(i * 2.1) * st.spread;
        list.push(Math.round(st.offset + noise));
      }
      samples = list;
      chart.set(list);
      var best = 0;
      for (var k = 1; k < list.length; k++) if (delays[k] < delays[best]) best = k;
      var chosen = list[best];
      var stepMode = Math.abs(chosen) > 128;
      mChosen.set(String(chosen));
      mMode.set(stepMode ? 'step' : 'slew');
      mTime.set(stepMode ? '0' : String(Math.round(Math.abs(chosen) / 0.05)));
      mPoll.set(stepMode ? '64' : '1024');
      log.clear();
      log.add(api.t('الفلتر: تأخير أقل = خطأ أقل. القياس المختار رقم ' + (best + 1) + ' بتأخير ' + delays[best] + ' ms.', 'Filter: lower delay means lower error. Chosen sample ' + (best + 1) + ' with a ' + delays[best] + ' ms delay.'), 'send');
      log.add(stepMode
        ? api.t('الفرق أكبر من ١٢٨ مللي: قفزة فورية — مقبولة لأن التصحيح التدريجي هياخد ساعات.', 'Offset above 128 ms: an instant step — accepted because slewing would take hours.')
        : api.t('الفرق صغير: تدوير ٠.٠٥٪ — الساعة تفضل متصلة، ومفيش ثانية بتتكرر ولا بتتخطى.', 'Offset small: slew at 0.05% — the clock stays continuous, with no second repeated or skipped.'), stepMode ? 'warn' : 'ok');
      log.add(api.t('فترة السؤال: ' + (stepMode ? '٦٤' : '١٠٢٤') + ' ثانية — بتتكيّف مع استقرار الساعة.', 'Poll interval: ' + (stepMode ? '64' : '1024') + ' seconds — it adapts to clock stability.'), 'recv');
      stage.redraw();
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الانضباط مش متوسط حسابي: NTP بياخد أحسن قياس (أقل تأخير)، وبصحّح بالتدوير مش بالقفز، والقفزة مسموحة بس لما الفرق كبير أوي. السبب إن الوقت لازم يفضل متصل — أي حاجة بتعدّ ثواني بتتكسر لو الوقت رجع لورا.',
      '<b>Takeaway:</b> Discipline is not an average: NTP takes the best sample (lowest delay) and corrects by slewing rather than stepping, with a step allowed only when the offset is large. The reason is that time must stay continuous — anything counting seconds breaks when time jumps backwards.'));
  }
});
