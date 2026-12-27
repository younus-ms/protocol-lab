// ==========================================================================
// المحطة ٦٥ — RTCP: تقرير عن الجودة (RFC 3550 §6)
// RTP مش بيقول حاجة عن جودة الاتصال. RTCP هو اللي بيبلّغ: كم ضاع، وكم
// التذبذب، والطابع الزمني — كل طرف بيبعت تقرير للتاني كل فترة.
// ==========================================================================
LAB.define({
  num: 65, id: 'rtcp', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 16h4v-6H4zM10 16h4V6h-4zM16 16h4v-9h-4z"/></svg>',
  title: { ar: 'RTCP: الجودة بالتقارير', en: 'RTCP: quality by report' },
  subtitle: { ar: 'RTCP · SR وRR', en: 'RTCP · SR and RR' },
  card: {
    ar: 'كل طرف بيبعت تقرير: كم حزمة استلم، وكم ضاع، والتذبذب — ومنهم الطرف التاني بيعدّل معدل الإرسال.',
    en: 'Each side sends a report: packets received, packets lost, jitter — and the other side adjusts its sending rate from them.'
  },
  fact: {
    ar: 'RTCP (RFC 3550 §6) بيمشي على نفس مسار RTP لكن بورت مختلف (RTP على بورت زوجي، RTCP على اللي بعده). أنواع الحزم: ٢٠٠ SR (Sender Report) — بيبعته اللي بيبعت: الطابع الزمني NTP، الطابع الزمني RTP، عدد الحزم والبايتات المرسلة. ٢٠١ RR (Receiver Report) — بيبعته اللي بيستقبل: لكل مصدر بلوك فيه SSRC المصدر، وfraction lost (٨ بت — نسبة الفقد من آخر تقرير × ٢٥٦)، وcumulative lost (٢٤ بت — صافي الفقد)، وextended highest sequence، وinterarrival jitter (٣٢ بت — تقدير التذبذب بوحدات الطابع الزمني)، وLSR وDLSR (آخر SR وكم الفرق — عشان المصدر يحسب RTT). ٢٠٢ SDES (بيانات المصدر: CNAME إلزامي)، ٢٠٣ BYE، ٢٠٥ RTPFB (ملاحظات نقل زي NACK وPLI)، ٢٠٦ PSFB (ملاحظات حمولة زي REMB). الحساب: jitter = jitter + (|D(i-1,i)| − jitter)/16، حيث D هو الفرق بين الوصول والطابع الزمني. ومعدل إرسال RTCP بيتحدد حسب عدد المشاركين (٥٪ من عرض النطاق للجلسة)، عشان المؤتمر الكبير ما يغرقش بالتقارير.',
    en: 'RTCP (RFC 3550 §6) follows the same path as RTP but on a different port (RTP on an even port, RTCP on the next one). Packet types: 200 SR (Sender Report) — sent by the talker: NTP timestamp, RTP timestamp, packet and octet counts. 201 RR (Receiver Report) — sent by the listener: per source a block with the SSRC, fraction lost (8 bits — loss since the last report × 256), cumulative lost (24 bits — net loss), extended highest sequence, interarrival jitter (32 bits — the jitter estimate in timestamp units), and LSR with DLSR (the last SR and how long ago — so the sender can compute RTT). 202 SDES (source description: CNAME is mandatory), 203 BYE, 205 RTPFB (transport feedback such as NACK and PLI), 206 PSFB (payload feedback such as REMB). The arithmetic: jitter = jitter + (|D(i-1,i)| − jitter)/16, where D is the difference between arrival spacing and timestamp spacing. And the RTCP send rate is set by the participant count (5% of session bandwidth), so a large conference is not flooded with reports.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «فقد» و«تذبذب» وشوف الحقول بتتغيّر: fraction lost ٨ بت بيمثّل نسبة، والتذبذب بيتحسب بمتوسط متحرك. وبص على LSR/DLSR: من الاتنين دول المصدر بيحسب زمن الرحلة.',
    en: '<b>Try this:</b> move “loss” and “jitter” and watch the fields change: fraction lost is an 8-bit fraction, and jitter comes from a moving average. And watch LSR/DLSR: from those two the sender computes the round-trip time.'
  },
  rfcLabel: 'RFC 3550 §6.4.1',
  sourceLabel: 'RFC 3550 §6.4 (SR/RR), §6.4.1 (receiver report block), §6.4.4 (interarrival jitter), §6.2 (RTCP bandwidth)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4',

  init: function (api) {
    var st = { loss: 2, jitter: 15 };

    var wireBody = api.card('wire', { ar: 'حزمة RR على السلك', en: 'The RR packet on the wire' }, 'RFC 3550 §6.4.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var chartBody = api.card('stage', { ar: 'التذبذب مع الوقت', en: 'Jitter over time' }, 'RFC 3550 §6.4.4');
    var hist = [];
    var chart = LAB.chart(chartBody, { yMin: 0, yMax: 60, xLabel: { ar: 'تقرير', en: 'report' }, series: [{ data: hist, color: '#e08bd0' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mLoss = api.metric({ label: { ar: 'fraction lost', en: 'Fraction lost' } });
    var mCum = api.metric({ label: { ar: 'cumulative', en: 'Cumulative' } });
    var mJit = api.metric({ label: { ar: 'jitter', en: 'Jitter' }, unit: 'ts' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });

    api.ui.slider(api.panel, {
      label: { ar: 'الفقد من آخر تقرير', en: 'Loss since last report' }, min: 0, max: 30, value: 2,
      format: function (v) { return v + '%'; },
      oninput: function (v) { st.loss = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'التذبذب', en: 'Jitter' }, min: 0, max: 60, value: 15,
      format: function (v) { return v + ' ts'; },
      oninput: function (v) { st.jitter = v; build(); }
    });

    function build() {
      var ssrc = [0x9c, 0x4d, 0x5e, 0x6f];
      var fraction = Math.round(st.loss * 256 / 100) & 255;
      var cum = st.loss * 7; // ٧ حزم ضايعة من كل ١٠٠
      var extHigh = 0x00001a2b;
      var jit = st.jitter * 800; // بوحدات الطابع الزمني (٨٠٠٠ هرتز)
      // رأس RTCP: V=2، P=0، RC=1، PT=201، length
      var block = ssrc
        .concat([fraction, (cum >> 16) & 255, (cum >> 8) & 255, cum & 255])
        .concat([(extHigh >>> 24) & 255, (extHigh >>> 16) & 255, (extHigh >>> 8) & 255, extHigh & 255])
        .concat([(jit >>> 24) & 255, (jit >>> 16) & 255, (jit >>> 8) & 255, jit & 255])
        .concat([0x00, 0x00, 0x0d, 0x80])   // LSR
        .concat([0x00, 0x00, 0x02, 0x1c]);  // DLSR
      var body = ssrc.concat(block);
      var words = (body.length / 4) | 0;
      var bytes = [0x81, 201, (words >> 8) & 255, words & 255].concat(body);

      wire.set({ bytes: bytes, fields: [
        { key: 'hdr', name: { ar: 'V · P · RC · PT', en: 'V · P · RC · PT' }, bit: 0, bits: 16,
          meaning: { ar: 'V=2، RC=1 (بلوك واحد)، PT=201 = RR.', en: 'V=2, RC=1 (one block), PT=201 = RR.' }, rfc: 'RFC 3550 §6.4.2' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 16, bits: 16,
          meaning: { ar: words + ' كلمة (٣٢ بت) ناقص واحد — مش بالبايت.', en: words + ' 32-bit words minus one — not bytes.' }, rfc: 'RFC 3550 §6.4.2' },
        { key: 'ssrc', name: { ar: 'SSRC المستقبِل', en: 'Reporter SSRC' }, bit: 32, bits: 32,
          meaning: { ar: '0x9c4d5e6f — مين بيبعت التقرير ده.', en: '0x9c4d5e6f — who is sending this report.' }, rfc: 'RFC 3550 §6.4.2' },
        { key: 's1', name: { ar: 'SSRC المصدر', en: 'Source SSRC' }, bit: 64, bits: 32,
          meaning: { ar: '0x9c4d5e6f — المصدر اللي التقرير عنه.', en: '0x9c4d5e6f — the source this block is about.' }, rfc: 'RFC 3550 §6.4.1' },
        { key: 'frac', name: { ar: 'fraction lost', en: 'Fraction lost' }, bit: 96, bits: 8,
          meaning: { ar: fraction + ' = ' + st.loss + '٪ × ٢٥٦ — الفقد من آخر تقرير بس.', en: fraction + ' = ' + st.loss + '% × 256 — loss since the last report only.' }, rfc: 'RFC 3550 §6.4.1' },
        { key: 'cum', name: { ar: 'cumulative lost', en: 'Cumulative lost' }, bit: 104, bits: 24,
          meaning: { ar: cum + ' حزمة — صافي الفقد (بيقل لو حزمة اتأخرت ووصلت بعدين).', en: cum + ' packets — net loss (it can go down when a late packet arrives).' }, rfc: 'RFC 3550 §6.4.1' },
        { key: 'jitter', name: { ar: 'interarrival jitter', en: 'Interarrival jitter' }, bit: 160, bits: 32,
          meaning: { ar: jit + ' بوحدات الطابع الزمني = ' + st.jitter + ' مللي ثانية تقريبًا — متوسط متحرك بوزن ١/١٦.', en: jit + ' timestamp units ≈ ' + st.jitter + ' ms — a moving average weighted 1/16.' }, rfc: 'RFC 3550 §6.4.4' },
        { key: 'lsr', name: { ar: 'LSR وDLSR', en: 'LSR and DLSR' }, bit: 224, bits: 64,
          meaning: { ar: 'آخر SR استلمناه، وكم ثانية عدّت منّه — من الاتنين المصدر بيحسب زمن الرحلة.', en: 'The last SR we saw, and how long ago — from the two the sender computes the round-trip time.' }, rfc: 'RFC 3550 §6.4.1' }
      ], bitWords: 4,
        title: { ar: 'RTCP RR — ' + bytes.length + ' بايت', en: 'RTCP RR — ' + bytes.length + ' bytes' } });

      hist.push(st.jitter);
      if (hist.length > 24) hist.shift();
      chart.set(hist.slice());
      mLoss.set(String(st.loss) + '%');
      mCum.set(String(cum));
      mJit.set(String(st.jitter));
      mSize.set(String(bytes.length));
      log.clear();
      log.add(api.t('RR: فقد ' + st.loss + '٪ · تذبذب ' + st.jitter + ' مللي · ' + bytes.length + ' بايت', 'RR: ' + st.loss + '% loss · ' + st.jitter + ' ms jitter · ' + bytes.length + ' bytes'), 'send');
      if (st.jitter > 30) log.add(api.t('تذبذب عالي: المخزن المؤقت في المستقبل هيكبر، وده بيزوّد التأخير — مقايضة بين التقطيع والتأخير.', 'High jitter: the receiver’s buffer grows, which adds delay — a trade between glitching and lag.'), 'warn');
      if (st.loss > 10) log.add(api.t('فقد عالي: التطبيق بيقلّل معدل الإرسال أو يغيّر الكوديك.', 'High loss: the application lowers its send rate or switches codec.'), 'err');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RTP بيسلّم الصوت، وRTCP بيسلّم الحقيقة عن الصوت. والتقرير مش ترف: منه بيتبني قرار تغيير الكوديك وتقليل المعدل. وfraction lost بيتكلم عن آخر فترة بس، وcumulative عن الرحلة كلها — والفرق بينهم مهم عند التشخيص.',
      '<b>Takeaway:</b> RTP delivers the audio and RTCP delivers the truth about it. The report is not decoration: codec switching and rate reduction are decided from it. Fraction lost covers only the last interval and cumulative covers the whole session — the difference matters when diagnosing.'));
  }
});
