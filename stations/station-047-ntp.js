// ==========================================================================
// المحطة ٤٧ — حزمة NTP (RFC 5905 §7.3)
// NTP مش بيسأل "الساعة كام" وخلاص: بيبعت أربع نقاط زمنية ويحسب منها
// الفرق بين الساعتين والتأخير، من غير ما يفترض إن الرحلة متساوية الاتجاهين.
// ==========================================================================
LAB.define({
  num: 47, id: 'ntp', category: 'telemetry',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/></svg>',
  title: { ar: 'NTP: أربع نقاط زمنية', en: 'NTP: four timestamps' },
  subtitle: { ar: 'NTP · الحزمة والفرق', en: 'NTP · the packet and the offset' },
  card: {
    ar: 'الحزمة ٤٨ بايت وفيها ٤ نقاط زمنية: مرسلها استلم إمتى وبعت إمتى، والمستقبل كمان — ومنهم بيتحسب الفرق.',
    en: 'The packet is 48 bytes with four timestamps: when each side sent and received — and the offset falls out of them.'
  },
  fact: {
    ar: 'NTPv4 (RFC 5905) بيشتغل على UDP بورت ١٢٣، والحزمة ٤٨ بايت بالظبط. الرأس: LI (٢ بت — تحذير كبيسة)، VN (٣ بت — النسخة ٤)، Mode (٣ بت: ٣ عميل، ٤ سيرفر، ٥ بثّ)، ثم Stratum (٨ بت: ٠ غير محدد، ١ ساعة ذرّية، ٢+ مشتق)، Poll (٨ بت — لوغاريتم ٢ لفترة الاستطلاع، ٦ = ٦٤ ثانية)، Precision (٨ بت مكمّل لاثنين — عادة -٢٠ أي ~١ ميكروثانية)، Root Delay وRoot Dispersion (٣٢ بت كل واحد بصيغة 16.16)، Reference ID (٣٢ بت: كود الساعة المرجعية أو هاش عنوان السيرفر)، ثم أربع نقاط زمنية ٦٤ بت: Reference (آخر تحديث للساعة المحلية)، Origin (T1 — وقت العميل لما بعت)، Receive (T2 — وقت السيرفر لما استلم)، Transmit (T3 — وقت السيرفر لما بعت). والعميل بيسجّل T4 لما الحزمة توصل. الفرق: offset = ((T2−T1) + (T3−T4)) / 2، والتأخير round-trip = (T4−T1) − (T3−T2). الصيغة الزمنية NTP: ٣٢ بت ثواني من ١٩٠٠-٠١-٠١ و٣٢ بت كسر — يعني دقة ~٢٣٢ بيكوثانية، وبيتدوّر كل ١٣٦ سنة (آخر تدوير ٢٠٣٦). والنقطة المهمة: NTP مش بيفترض إن الرحلة متساوية — بياخد المتوسط، والخطأ الحقيقي محدود بنص التأخير.',
    en: 'NTPv4 (RFC 5905) runs on UDP port 123 and the packet is exactly 48 bytes. The header: LI (2 bits — leap warning), VN (3 bits — version 4), Mode (3 bits: 3 client, 4 server, 5 broadcast), then Stratum (8 bits: 0 unspecified, 1 atomic clock, 2+ derived), Poll (8 bits — log2 of the poll interval, 6 = 64 seconds), Precision (8 bits, two’s complement — usually -20, about a microsecond), Root Delay and Root Dispersion (32 bits each in 16.16 format), Reference ID (32 bits: the reference clock code or a hash of the server address), then four 64-bit timestamps: Reference (the last local clock update), Origin (T1 — the client’s send time), Receive (T2 — the server’s receive time), Transmit (T3 — the server’s send time). The client records T4 when the packet arrives. The arithmetic: offset = ((T2−T1) + (T3−T4)) / 2, and round-trip delay = (T4−T1) − (T3−T2). The NTP time format is 32 bits of seconds since 1900-01-01 plus 32 bits of fraction — about 232-picosecond resolution, wrapping every 136 years (the next wrap is in 2036). The key point: NTP does not assume the path is symmetric — it averages, and the real error is bounded by half the delay.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «تأخير الرحلة» وشوف الـ offset بيتغيّر، وحرّك «فرق الساعة» وشوفه هو اللي بيحدد الاتجاه. وبص على الـ Stratum: السيرفر اللي جنبه ١ هو ساعة ذرّية، وكل مستوى بعده بياخد التأخير معاه.',
    en: '<b>Try this:</b> move “path delay” and watch the offset change, then move “clock difference” and see that it alone sets the direction. And watch the Stratum: a server at 1 is an atomic clock, and every level after inherits the error above it.'
  },
  rfcLabel: 'RFC 5905 §7.3',
  sourceLabel: 'RFC 5905 §7.3 (packet header), §8 (on-wire protocol, offset and delay), §6 (timescale)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5905.html#section-7.3',

  init: function (api) {
    var st = { delay: 24, skew: 180 };

    var wireBody = api.card('wire', { ar: 'حزمة NTP (٤٨ بايت)', en: 'The NTP packet (48 bytes)' }, 'RFC 5905 §7.3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var stageBody = api.card('stage', { ar: 'الرحلة والنقاط الأربع', en: 'The exchange and the four points' }, 'RFC 5905 §8');
    var host = api.el('div');
    stageBody.appendChild(host);

    var logBody = api.card('log', { ar: 'الحساب', en: 'The arithmetic' }, '');
    var log = LAB.log(logBody);

    var mOff = api.metric({ label: { ar: 'الفرق (offset)', en: 'Offset' }, unit: 'ms' });
    var mDelay = api.metric({ label: { ar: 'التأخير', en: 'Delay' }, unit: 'ms' });
    var mStratum = api.metric({ label: { ar: 'Stratum', en: 'Stratum' } });
    var mErr = api.metric({ label: { ar: 'أقصى خطأ', en: 'Max error' }, unit: 'ms' });

    api.ui.slider(api.panel, {
      label: { ar: 'تأخير الرحلة (ذهاب وعودة)', en: 'Path delay (round trip)' }, min: 2, max: 200, step: 2, value: 24,
      format: function (v) { return v + ' ms'; },
      oninput: function (v) { st.delay = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'فرق ساعة السيرفر', en: 'Server clock difference' }, min: -500, max: 500, step: 10, value: 180,
      format: function (v) { return v + ' ms'; },
      oninput: function (v) { st.skew = v; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'Stratum', en: 'Stratum' }, value: '2',
      options: [{ value: '1', label: { ar: '١', en: '1' } }, { value: '2', label: { ar: '٢', en: '2' } }, { value: '3', label: { ar: '٣', en: '3' } }],
      onchange: function (v) { st.stratum = Number(v); build(); }
    });

    var stage = LAB.stage(host, {
      height: 210,
      onDraw: function (ctx, W, H) {
        var y1 = 44, y2 = H - 44;
        ctx.strokeStyle = 'rgba(120,140,170,.5)';
        ctx.beginPath(); ctx.moveTo(60, y1); ctx.lineTo(W - 60, y1); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(60, y2); ctx.lineTo(W - 60, y2); ctx.stroke();
        ctx.font = '12px system-ui, sans-serif';
        ctx.fillStyle = 'rgba(200,215,230,.9)';
        ctx.textAlign = 'left';
        ctx.fillText(api.t('العميل', 'Client'), 14, y1 - 22);
        ctx.fillText(api.t('السيرفر', 'Server'), 14, y2 - 22);
        // سهم الطلب والنقاط الأربع
        ctx.strokeStyle = 'rgba(55,214,194,.85)';
        ctx.beginPath(); ctx.moveTo(80, y1); ctx.lineTo(W - 90, y2); ctx.stroke();
        ctx.strokeStyle = 'rgba(74,168,224,.85)';
        ctx.beginPath(); ctx.moveTo(W - 90, y2); ctx.lineTo(80, y1); ctx.stroke();
        var pts = [
          { x: 80, y: y1, t: 'T1', c: 'rgba(55,214,194,.95)' },
          { x: W - 90, y: y2, t: 'T2', c: 'rgba(247,178,63,.95)' },
          { x: W - 90, y: y2, t: 'T3', c: 'rgba(247,178,63,.95)' },
          { x: 80, y: y1, t: 'T4', c: 'rgba(74,168,224,.95)' }
        ];
        pts.forEach(function (p, i) {
          ctx.fillStyle = p.c;
          ctx.beginPath(); ctx.arc(p.x, p.y + (i < 2 ? -8 : 8), 4, 0, Math.PI * 2); ctx.fill();
          ctx.textAlign = p.x < W / 2 ? 'left' : 'right';
          ctx.fillText(p.t, p.x + (p.x < W / 2 ? 8 : -8), p.y + (i < 2 ? -12 : 20));
        });
        ctx.fillStyle = 'rgba(160,185,215,.85)';
        ctx.textAlign = 'center';
        ctx.fillText(api.t('offset = ((T2−T1) + (T3−T4)) / 2', 'offset = ((T2−T1) + (T3−T4)) / 2'), W / 2, H - 6);
      }
    });

    // الحزمة: ٤٨ بايت، والحقول بالبايت
    function build() {
      var li = 0, vn = 4, mode = 4;
      var bytes = [(li << 6) | (vn << 3) | mode, (st.stratum || 2) & 255, 6, 0xec];
      // root delay / dispersion بصيغة 16.16
      bytes = bytes.concat([0x00, 0x00, 0x03, 0x84, 0x00, 0x00, 0x0f, 0xa0]);
      bytes = bytes.concat([0x5d, 0xb8, 0xd8, 0x22]); // ref id
      function ts(sec, frac) { return [(sec >>> 24) & 255, (sec >>> 16) & 255, (sec >>> 8) & 255, sec & 255, (frac >>> 24) & 255, (frac >>> 16) & 255, (frac >>> 8) & 255, frac & 255]; }
      var T1 = 3900000000, T2 = 3900000000 + Math.round(st.skew / 1000), T3 = T2, T4 = T1 + Math.round(st.delay / 1000);
      bytes = bytes.concat(ts(3899999000, 0), ts(T1, 0x80000000), ts(T2, 0x40000000), ts(T3, 0xc0000000));
      wire.set({ bytes: bytes, fields: [
        { key: 'li', name: { ar: 'LI · VN · Mode', en: 'LI · VN · Mode' }, bit: 0, bits: 8,
          meaning: { ar: 'LI=0 (مفيش تحذير كبيسة)، VN=4، Mode=4 = سيرفر بيرد.', en: 'LI=0 (no leap warning), VN=4, Mode=4 = a server replying.' }, rfc: 'RFC 5905 §7.3' },
        { key: 'stratum', name: { ar: 'Stratum', en: 'Stratum' }, bit: 8, bits: 8,
          meaning: { ar: String(st.stratum || 2) + ' — ١ ساعة ذرّية، ٢+ مشتق (كل مستوى بيورّث خطأ اللي فوقه).', en: String(st.stratum || 2) + ' — 1 is an atomic clock, 2+ is derived (each level inherits the error above).' }, rfc: 'RFC 5905 §7.3' },
        { key: 'poll', name: { ar: 'Poll · Precision', en: 'Poll · Precision' }, bit: 16, bits: 16,
          meaning: { ar: 'Poll=6 (٦٤ ثانية)، Precision=0xec = -20 (حوالي ميكروثانية).', en: 'Poll=6 (64 seconds), Precision=0xec = -20 (about a microsecond).' }, rfc: 'RFC 5905 §7.3' },
        { key: 'root', name: { ar: 'Root Delay · Dispersion', en: 'Root delay · dispersion' }, bit: 32, bits: 64,
          meaning: { ar: '٣.٥٢ مللي ثانية تأخير و٦٢.٥ مللي ثانية تشتّت — بصيغة 16.16 (ثواني وكسر).', en: '3.52 ms of delay and 62.5 ms of dispersion — in 16.16 (seconds and fraction).' }, rfc: 'RFC 5905 §7.3' },
        { key: 'refid', name: { ar: 'Reference ID', en: 'Reference ID' }, bit: 96, bits: 32,
          meaning: { ar: 'معرّف الساعة المرجعية (في stratum ١ كود مثل GPS، وفوق كده هاش عنوان السيرفر).', en: 'The reference clock id (a code such as GPS at stratum 1, a hash of the server address above that).' }, rfc: 'RFC 5905 §7.3' },
        { key: 't1', name: { ar: 'T1 Origin', en: 'T1 Origin' }, bit: 192, bits: 64,
          meaning: { ar: 'وقت العميل لما بعت — ٣٢ بت ثواني من ١٩٠٠ و٣٢ بت كسر.', en: 'The client’s send time — 32 bits of seconds since 1900 and 32 of fraction.' }, rfc: 'RFC 5905 §6' },
        { key: 't2', name: { ar: 'T2 Receive', en: 'T2 Receive' }, bit: 256, bits: 64,
          meaning: { ar: 'وقت السيرفر لما استلم.', en: 'When the server received it.' }, rfc: 'RFC 5905 §7.3' },
        { key: 't3', name: { ar: 'T3 Transmit', en: 'T3 Transmit' }, bit: 320, bits: 64,
          meaning: { ar: 'وقت السيرفر لما بعت الرد.', en: 'When the server sent the reply.' }, rfc: 'RFC 5905 §7.3' },
        { key: 'ref', name: { ar: 'Reference', en: 'Reference' }, bit: 128, bits: 64,
          meaning: { ar: 'آخر مرة الساعة المحلية اتظبطت — بيقول للسيرفر إن الساعة دي موثوقة.', en: 'The last time this clock was set — it tells the client the clock is trustworthy.' }, rfc: 'RFC 5905 §7.3' }
      ], bitWords: 4, title: { ar: 'NTPv4 — ٤٨ بايت', en: 'NTPv4 — 48 bytes' } });

      var off = ((0) + (st.skew)) / 2; // T2-T1 = skew, T3-T4 = skew - delay
      var delay = st.delay;
      mOff.set(String(off));
      mDelay.set(String(delay));
      mStratum.set(String(st.stratum || 2));
      mErr.set(String(Math.round(delay / 2)));
      log.clear();
      log.add(api.t('offset = ((T2−T1) + (T3−T4)) / 2 = ' + off + ' ms', 'offset = ((T2−T1) + (T3−T4)) / 2 = ' + off + ' ms'), 'send');
      log.add(api.t('delay = (T4−T1) − (T3−T2) = ' + delay + ' ms', 'delay = (T4−T1) − (T3−T2) = ' + delay + ' ms'), 'send');
      log.add(api.t('أقصى خطأ ممكن = نصف التأخير = ' + Math.round(delay / 2) + ' ms — عشان كده NTP محتاج مسار قصير.', 'Worst-case error = half the delay = ' + Math.round(delay / 2) + ' ms — which is why NTP wants a short path.'), 'ok');
      stage.redraw();
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> NTP مش بيسأل عن الوقت — بياخد أربع نقاط ويحسب. وميزته إنه ما بيفترضش إن الرحلة متساوية الاتجاهين، والخطأ محدود بنص التأخير. وعشان كده سيرفر NTP قريب أفضل من سيرفر بعيد أدق: التأخير نفسه هو مصدر الخطأ.',
      '<b>Takeaway:</b> NTP does not ask for the time — it takes four points and computes. Its strength is not assuming a symmetric path, and the error is bounded by half the delay. That is why a nearby NTP server beats a distant accurate one: the delay itself is the error.'));
  }
});
