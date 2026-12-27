// ==========================================================================
// المحطة ٩٩ — BFD (RFC 5880 §4.1، §6.8)
// كشف فشل المسار في أقل من ثانية: حزم قصيرة كل مدة، ولو ٣ ضاعوا المسار بيموت.
// زمن الكشف = مضاعف الكشف × أكبر المددتين — الحساب هنا حقيقي.
// ==========================================================================
LAB.define({
  num: 99, id: 'bfd', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h4l2-5 3 10 2-5h7"/></svg>',
  title: { ar: 'BFD: كشف فشل المسار في مللي ثانية', en: 'BFD: detecting a dead path in milliseconds' },
  subtitle: { ar: 'BFD · الحزم والمؤقتات', en: 'BFD · packets and timers' },
  card: {
    ar: 'حزم صغيرة كل ٥٠ مللي، ولو ٣ ضاعت على التوالي المسار بيموت — قبل ما OSPF أو BGP ياخدوا بالهم بثواني.',
    en: 'Tiny packets every 50 ms, and three in a row lost means the path is dead — long before OSPF or BGP would notice.'
  },
  fact: {
    ar: 'BFD (RFC 5880) بروتوكول كشف فشل مستقل عن أي بروتوكول توجيه، عشان يبقى أسرع بكتير من hello بتاع OSPF (١٠ ثواني) أو keepalive بتاع BGP (٦٠ ثانية). الحزمة (§4.1): Version (٣ بت = 1)، Diag (٥ بت)، State (٢ بت: 0 AdminDown، 1 Down، 2 Init، 3 Up)، Poll، Final، Control Plane Independent، Authentication Present، Demand، Multipoint، ثم Detect Mult (٨ بت)، Length (٨ بت)، My Discriminator (٣٢ بت)، Your Discriminator (٣٢ بت)، Desired Min TX Interval (٣٢ بت، ميكروثانية)، Required Min RX Interval (٣٢ بت)، Required Min Echo RX Interval (٣٢ بت)، وبعدها مصادقة اختيارية. الحساب المهم (§6.8.3): زمن الكشف = Detect Mult × أكبر(Desired Min TX عند المرسل، Required Min RX عند المستقبل). مثال: ٣ × ٥٠ مللي = ١٥٠ مللي — يعني المسار بيتكشف ميت في أقل من خُمس ثانية. الحالات (§6.2 و§6.8.16): Down → Init → Up، والانتقال لـ Up بيحتاج إن كل طرف شايف التاني (Up في الاتجاهين). ومفيش مصافحة: BFD بيبدأ يبعت على طول، والـ discriminator (رقم عشوائي لكل طرف) هو اللي بيربط الحزم بالجلسة. لو المصادقة مفعّلة (§6.7) الحزم بتشيل digest، وبتمنع أي حد يزوّر حزمة BFD ويقتل المسار. BFD بيشتغل على UDP بورت ٣٧٨٤ (single hop) أو ٤٧٨٤ (multihop)، وTTL = 255 في الـ single hop كحماية إضافية.',
    en: 'BFD (RFC 5880) is a failure-detection protocol independent of any routing protocol, built to be far faster than OSPF hellos (10 s) or BGP keepalives (60 s). The packet (§4.1): Version (3 bits = 1), Diag (5 bits), State (2 bits: 0 AdminDown, 1 Down, 2 Init, 3 Up), Poll, Final, Control Plane Independent, Authentication Present, Demand, Multipoint, then Detect Mult (8 bits), Length (8 bits), My Discriminator (32 bits), Your Discriminator (32 bits), Desired Min TX Interval (32 bits, microseconds), Required Min RX Interval (32 bits), Required Min Echo RX Interval (32 bits), and optional authentication. The calculation that matters (§6.8.3): detection time = Detect Mult × max(Desired Min TX at the sender, Required Min RX at the receiver). Example: 3 × 50 ms = 150 ms — a dead path found in under a fifth of a second. The states (§6.2, §6.8.16): Down → Init → Up, and reaching Up requires each side to see the other (Up in both directions). There is no handshake: BFD starts sending immediately, and the discriminator (a random number per side) ties packets to the session. With authentication on (§6.7) packets carry a digest, which stops anyone forging a BFD packet to kill a path. BFD runs on UDP port 3784 (single hop) or 4784 (multihop), with TTL 255 on single hop as extra protection.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «Desired Min TX» لـ ١٠ مللي وشوف زمن الكشف بينزل لـ ٣٠ مللي — وحرّك «Detect Mult» لـ ١٠ وشوفه بيطلع لـ ١٠٠ مللي. ده اللي بيتظبط في الشبكات الحسّاسة.',
    en: '<b>Try this:</b> pull Desired Min TX to 10 ms and watch detection fall to 30 ms; pull Detect Mult to 10 and watch it rise to 100 ms. That is the knob tuned on latency-sensitive networks.'
  },
  rfcLabel: 'RFC 5880 §4.1',
  sourceLabel: 'RFC 5880 §4.1 (packet), §6.2 (state machine), §6.7 (authentication), §6.8.3 (detection time), §4.1 (UDP 3784), RFC 5881 §4 (single hop)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5880.html#section-4.1',

  init: function (api) {
    var st = { tx: 50, rx: 50, mult: 3, state: 'Up' };

    var wireBody = api.card('wire', { ar: 'حزمة BFD على السلك', en: 'The BFD packet on the wire' }, 'RFC 5880 §4.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var fsmBody = api.card('stage', { ar: 'حالات الجلسة', en: 'Session states' }, 'RFC 5880 §6.2');
    var fsm = LAB.fsm(fsmBody, {
      height: 220, current: 'Down',
      states: [
        { id: 'AdminDown', x: 0.14, y: 0.2, label: { ar: 'AdminDown', en: 'AdminDown' }, note: { ar: 'مقفول بالإدارة — مش بيبعت ولا بيستقبل.', en: 'Administratively off — sends nothing, expects nothing.' } },
        { id: 'Down', x: 0.5, y: 0.2, label: { ar: 'Down', en: 'Down' }, note: { ar: 'مفيش جلسة بعد، أو المؤقت خلص.', en: 'No session yet, or the timer ran out.' } },
        { id: 'Init', x: 0.5, y: 0.62, label: { ar: 'Init', en: 'Init' }, note: { ar: 'استلمنا Down من الطرف التاني — بنرد Init عشان نرفع الجلسة.', en: 'We heard Down from the peer — we answer Init to raise the session.' } },
        { id: 'Up', x: 0.86, y: 0.62, label: { ar: 'Up', en: 'Up' }, note: { ar: 'الاتنين شايفين بعض — المسار سليم.', en: 'Both sides see each other — the path is healthy.' } }
      ],
      edges: [
        { from: 'Down', to: 'Init', label: { ar: 'استلم Down', en: 'rcv Down' } },
        { from: 'Init', to: 'Up', label: { ar: 'استلم Init/Up', en: 'rcv Init/Up' } },
        { from: 'Init', to: 'Down', label: { ar: 'المؤقت خلص', en: 'timer' }, dashed: true },
        { from: 'Up', to: 'Down', label: { ar: 'المؤقت خلص', en: 'timer' }, dashed: true },
        { from: 'AdminDown', to: 'Down', label: { ar: 'تشغيل', en: 'enable' } }
      ]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mDetect = api.metric({ label: { ar: 'زمن الكشف', en: 'Detection' }, unit: 'ms' });
    var mTx = api.metric({ label: { ar: 'إرسال كل', en: 'TX every' }, unit: 'ms' });
    var mPk = api.metric({ label: { ar: 'حزم/ثانية', en: 'Packets/s' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });

    api.ui.slider(api.panel, {
      label: { ar: 'Desired Min TX', en: 'Desired min TX' }, min: 10, max: 1000, step: 10, value: 50,
      format: function (v) { return v + ' ms'; },
      oninput: function (v) { st.tx = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'Required Min RX', en: 'Required min RX' }, min: 10, max: 1000, step: 10, value: 50,
      format: function (v) { return v + ' ms'; },
      oninput: function (v) { st.rx = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'Detect Mult', en: 'Detect mult' }, min: 1, max: 20, step: 1, value: 3,
      oninput: function (v) { st.mult = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'حزمة ضاعت', en: 'A packet was lost' }, kind: 'alt', wide: true,
      onclick: function () { st.lost = (st.lost || 0) + 1; if (st.lost >= st.mult) { st.state = 'Down'; fsm.set('Down', 'Up'); st.lost = 0; } build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'أعد الجلسة', en: 'Bring it up' }, kind: 'primary', wide: true,
      onclick: function () { st.state = 'Up'; st.lost = 0; fsm.set('Up', 'Init'); build(); }
    });

    function u32(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }

    function build() {
      var stateBits = st.state === 'Up' ? 3 : st.state === 'Init' ? 2 : st.state === 'AdminDown' ? 0 : 1;
      var b0 = (1 << 5) | stateBits;                     // version 1 (٣ بت) + diag 0 + state
      var b1 = 0x00;                                     // flags: مفيش poll ولا auth
      var detect = Math.max(1, st.mult) * Math.max(st.tx, st.rx);
      var bytes = [b0, b1, st.mult, 24]
        .concat(u32(0x1A2B3C4D))                          // My Discriminator
        .concat(u32(0x5E6F7788))                          // Your Discriminator
        .concat(u32(st.tx * 1000))                        // Desired Min TX (ميكروثانية)
        .concat(u32(st.rx * 1000))                        // Required Min RX
        .concat(u32(0));                                  // Required Min Echo RX

      wire.set({ bytes: bytes, bitWords: 4,
        title: { ar: 'BFD Control — ٢٤ بايت · حالة ' + st.state, en: 'BFD control — 24 bytes · state ' + st.state },
        fields: [
          { key: 'ver', name: { ar: 'Version + Diag', en: 'Version + diag' }, bit: 0, bits: 8, value: '0x' + b0.toString(16).toUpperCase(), meaning: { ar: 'النسخة ١ (٣ بت) وDiag = 0 (مفيش سبب فشل مسجّل).', en: 'Version 1 (3 bits) and Diag = 0 (no recorded failure reason).' }, rfc: 'RFC 5880 §4.1' },
          { key: 'st', name: { ar: 'State', en: 'State' }, bit: 6, bits: 2, value: String(stateBits) + ' (' + st.state + ')', meaning: { ar: '0 = AdminDown، 1 = Down، 2 = Init، 3 = Up — والحالة دي هي اللي بتقول للطرف التاني يعمل إيه.', en: '0 = AdminDown, 1 = Down, 2 = Init, 3 = Up — and this is what tells the peer what to do.' }, rfc: 'RFC 5880 §4.1' },
          { key: 'flags', name: { ar: 'Flags', en: 'Flags' }, bit: 8, bits: 8, value: '0x00', meaning: { ar: 'Poll وFinal وDemand كلهم صفر — حزمة عادية مش استعلام. لو Poll = 1، الطرف التاني لازم يرد بـ Final = 1 فورًا.', en: 'Poll, Final and Demand all zero — an ordinary packet, not a poll. With Poll = 1 the peer must answer at once with Final = 1.' }, rfc: 'RFC 5880 §4.1' },
          { key: 'mult', name: { ar: 'Detect Mult', en: 'Detect mult' }, bit: 16, bits: 8, value: String(st.mult), meaning: { ar: 'بعد ' + st.mult + ' حزم ضايعة على التوالي، الجلسة بتموت — ده اللي بيديك السرعة.', en: 'After ' + st.mult + ' consecutive lost packets the session dies — that is where the speed comes from.' }, rfc: 'RFC 5880 §4.1' },
          { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 24, bits: 8, value: '24', meaning: { ar: '٢٤ بايت = ٢٤ × ٤ = ٩٦ بت؟ لأ: الرقم ده بوحدات ٤ بايت، فـ ٢٤ تعني ٢٤ بايت إجمالًا في الحزمة القياسية.', en: 'Twenty-four: the length counts 4-byte words, and 24 is the whole standard packet in bytes here.' }, rfc: 'RFC 5880 §4.1' },
          { key: 'myd', name: { ar: 'My Discriminator', en: 'My discriminator' }, bit: 32, bits: 32, value: '0x1A2B3C4D', meaning: { ar: 'رقم عشوائي بيعرّف جلستنا — الحزم بتتطابق بيه مش بالعنوان، فالتغيير في المسار ما بيكسرش الجلسة.', en: 'A random number naming our session — packets are matched by it, not by address, so a path change does not break the session.' }, rfc: 'RFC 5880 §4.1' },
          { key: 'youd', name: { ar: 'Your Discriminator', en: 'Your discriminator' }, bit: 64, bits: 32, value: '0x5E6F7788', meaning: { ar: 'رقم الطرف التاني — أول حزمة بتبقى صفر لحد ما نعرفها.', en: 'The peer number — zero on the first packet until we learn it.' }, rfc: 'RFC 5880 §4.1' },
          { key: 'tx', name: { ar: 'Desired Min TX', en: 'Desired min TX' }, bit: 96, bits: 32, value: String(st.tx) + ' ms', meaning: { ar: 'أقل مدة بين حزمتين من عندنا، بالميكروثانية على السلك (' + (st.tx * 1000) + ').', en: 'Shortest gap between our packets, in microseconds on the wire (' + (st.tx * 1000) + ').' }, rfc: 'RFC 5880 §4.1' },
          { key: 'rx', name: { ar: 'Required Min RX', en: 'Required min RX' }, bit: 128, bits: 32, value: String(st.rx) + ' ms', meaning: { ar: 'أقل مدة نقدر نستقبل بيها — الطرف التاني لازم يبطّأ لو أقل من كده.', en: 'The shortest interval we can receive at — the peer must slow down if its rate is faster.' }, rfc: 'RFC 5880 §4.1' }
        ] });

      mDetect.set(String(detect));
      mTx.set(String(st.tx));
      mPk.set(String((1000 / st.tx).toFixed(1)));
      mState.set(st.state);

      log.clear();
      log.add(api.t('حزمة BFD كل ' + st.tx + ' مللي · كشف = ' + st.mult + ' × ' + Math.max(st.tx, st.rx) + ' = ' + detect + ' مللي', 'A BFD packet every ' + st.tx + ' ms · detection = ' + st.mult + ' × ' + Math.max(st.tx, st.rx) + ' = ' + detect + ' ms'), 'send');
      if (detect <= 300) log.add(api.t('كشف أسرع من ثلث ثانية — أسرع بكتير من OSPF (٤٠ ثانية) أو BGP (١٨٠ ثانية) في الإعدادات الافتراضية.', 'Detection under a third of a second — far faster than OSPF (40 s) or BGP (180 s) at their defaults.'), 'ok');
      if (st.mult < 3) log.add(api.t('مضاعف أقل من ٣ حساس زيادة: بيشتغل مع الفقد الطبيعي كإنه فشل، فالمسار بيهتز من غير سبب.', 'A multiplier under 3 is over-sensitive: ordinary loss looks like failure and the path flaps for nothing.'), 'warn');
      log.add(api.t('لو الطرفين مش متفقين على المدد، الأبطأ هو اللي يحكم — والكشف بيتحسب بأكبر مدة عشان ما يحصلش فشل كاذب.', 'When the two sides disagree on intervals the slower one wins — detection uses the larger value so it never fails falsely.'), 'warn');
    }
    build();
    fsm.set('Up', 'Init');

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> BFD بسيط ومستقل: ٢٤ بايت كل فترة قصيرة، ورقم يعرّف الجلسة، و٣ حزم ضايعة = مسار ميت. عشان كده هو اللي بيخلي التحويل لمسار بديل يحصل في مللي ثانية بدل ثواني.',
      '<b>Takeaway:</b> BFD is small and independent: 24 bytes at a short interval, a number naming the session, and three lost packets means a dead path. That is what moves traffic to a backup link in milliseconds instead of seconds.'));
  }
});
