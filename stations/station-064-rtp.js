// ==========================================================================
// المحطة ٦٤ — رأس RTP (RFC 3550 §5.1)
// الصوت والفيديو مش بيتحطوا في SIP: بيتحطوا في RTP — وده رأسه ١٢ بايت
// فيها رقم تسلسل وطابع زمني وSSRC. الرقم التسلسلي هو اللي بيكشف الفقد.
// ==========================================================================
LAB.define({
  num: 64, id: 'rtp', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h3l2-5 3 10 3-7 2 4h5"/></svg>',
  title: { ar: 'RTP: التسلسل والزمن', en: 'RTP: sequence and time' },
  subtitle: { ar: 'RTP · رأس ١٢ بايت', en: 'RTP · the 12-byte header' },
  card: {
    ar: '١٢ بايت بس: رقم تسلسل لكشف الفقد، وطابع زمني لإعادة الترتيب، وSSRC لتمييز المصدر.',
    en: 'Only 12 bytes: a sequence number for loss, a timestamp for reordering, and an SSRC to tell sources apart.'
  },
  fact: {
    ar: 'رأس RTP (RFC 3550 §5.1) ١٢ بايت على الأقل: V (٢ بت = ٢)، P (bit padding)، X (bit extension — لو ١ يبقى فيه هيدر إضافي بعد الرأس)، CC (٤ بت = عدد CSRC)، M (bit marker — آخر حزمة في إطار فيديو مثلاً)، PT (٧ بت = نوع الحمولة زي SDP)، Sequence Number (١٦ بت — بيزيد واحد لكل حزمة ويلف عند ٢^١٦)، Timestamp (٣٢ بت — ساعة أخذ العينات، ٨٠٠٠ هرتز في PCMU، وبيزيد ١٦٠ لكل ٢٠ مللي ثانية)، SSRC (٣٢ بت — معرّف المصدر عشوائي، بيميّز الأجهزة)، وCSRC (٠ لـ ١٥ × ٤ بايت — للمزج في المؤتمرات). الفرق المهم: الـ Timestamp مش وقت حقيقي — ده عدّاد عينات، وبيزيد بمعدل الكوديك؛ عشان كده جهازين بساعات مختلفة بيشتغلوا تمام. RTP نفسه مش بيعمل إعادة إرسال ولا ترتيب ولا تحكّم في الازدحام — ده شغل التطبيق والـ RTCP. والفقد بيتكشف من فجوة في الـ Sequence Number، والترتيب من الـ Timestamp، والتذبذب (jitter) بيتقاس بفرق الوصول مقارنة بالطابع الزمني.',
    en: 'The RTP header (RFC 3550 §5.1) is at least 12 bytes: V (2 bits = 2), P (padding bit), X (extension bit — a following header when set), CC (4 bits = CSRC count), M (marker bit — the last packet of a video frame, for instance), PT (7 bits = payload type as in SDP), Sequence Number (16 bits — one per packet, wrapping at 2^16), Timestamp (32 bits — the sampling clock, 8000 Hz for PCMU, advancing 160 per 20 ms), SSRC (32 bits — a random source identifier that distinguishes devices), and CSRCs (0 to 15 × 4 bytes — for conferencing mixers). The important distinction: the timestamp is not wall-clock time — it counts samples at the codec’s rate, which is why two devices with different clocks work fine. RTP itself does no retransmission, no reordering and no congestion control — that is the application’s job and RTCP’s. Loss shows up as a gap in the sequence numbers, ordering comes from the timestamp, and jitter is measured from the difference between arrival spacing and timestamp spacing.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «فقد حزم» وشوف الفجوة في أرقام التسلسل — ده بالظبط اللي RTCP بيبلّغ عنه. بعد كده بدّل الكوديك وشوف الطابع الزمني بيتحرك بمعدل مختلف: ١٦٠ لكل حزمة في PCMU، و٩٦٠ في opus.',
    en: '<b>Try this:</b> move “packet loss” and watch the gap in the sequence numbers — exactly what RTCP reports. Then change the codec and watch the timestamp step change: 160 per packet for PCMU, 960 for opus.'
  },
  rfcLabel: 'RFC 3550 §5.1',
  sourceLabel: 'RFC 3550 §5.1 (RTP header), §5.3 (profile), §6 (RTCP), RFC 3551 (payload types)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1',

  init: function (api) {
    var st = { pt: 0, loss: 0, ext: false, marker: false };

    var wireBody = api.card('wire', { ar: 'حزمة RTP', en: 'The RTP packet' }, 'RFC 3550 §5.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'التدفق', en: 'The stream' }, 'RFC 3550 §5.1');
    var tbl = LAB.table(seqBody, { cols: [{ ar: 'seq', en: 'seq' }, { ar: 'timestamp', en: 'timestamp' }, { ar: 'الحالة', en: 'State' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSeq = api.metric({ label: { ar: 'التسلسل', en: 'Sequence' } });
    var mTs = api.metric({ label: { ar: 'Timestamp', en: 'Timestamp' } });
    var mLoss = api.metric({ label: { ar: 'فقد', en: 'Lost' }, unit: '%' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'الكوديك', en: 'Codec' }, value: '0',
      options: [{ value: '0', label: { ar: 'PCMU 20ms', en: 'PCMU 20ms' } },
                { value: '111', label: { ar: 'opus 20ms', en: 'opus 20ms' } }],
      onchange: function (v) { st.pt = Number(v); build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'فقد حزم', en: 'Packet loss' }, min: 0, max: 30, value: 0,
      format: function (v) { return v + '%'; },
      oninput: function (v) { st.loss = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'هيدر إضافي (X)', en: 'Extension header (X)' }, value: false,
      onLabel: { ar: 'موجود', en: 'present' }, offLabel: { ar: 'غايب', en: 'absent' },
      onchange: function (v) { st.ext = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Marker (M)', en: 'Marker (M)' }, value: false,
      onLabel: { ar: 'مضبوط', en: 'set' }, offLabel: { ar: 'مش مضبوط', en: 'clear' },
      onchange: function (v) { st.marker = v; build(); }
    });

    function build() {
      var rate = st.pt === 0 ? 8000 : 48000;
      var step = rate / 50; // ٢٠ مللي ثانية
      var b0 = 0x80 | (st.ext ? 0x10 : 0);
      var b1 = (st.marker ? 0x80 : 0) | (st.pt & 0x7f);
      var seq = 0x1a2b, ts = 0x000f4240, ssrc = 0x9c4d5e6f;
      var bytes = [b0, b1, (seq >> 8) & 255, seq & 255]
        .concat([(ts >>> 24) & 255, (ts >>> 16) & 255, (ts >>> 8) & 255, ts & 255])
        .concat([(ssrc >>> 24) & 255, (ssrc >>> 16) & 255, (ssrc >>> 8) & 255, ssrc & 255]);
      var offExt = bytes.length;
      if (st.ext) bytes = bytes.concat([0xbe, 0xde, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00]);
      // حمولة: ١٦٠ عينة لـ PCMU (٣٢٠ بايت) — هنا شكلية أقصر
      var payloadLen = st.pt === 0 ? 160 : 80;
      for (var i = 0; i < payloadLen; i++) bytes.push((0x40 + i) & 255);

      wire.set({ bytes: bytes, fields: [
        { key: 'v', name: { ar: 'V · P · X · CC', en: 'V · P · X · CC' }, bit: 0, bits: 8,
          meaning: { ar: 'V=2، P=0 (مفيش حشو)، X=' + (st.ext ? '1' : '0') + '، CC=0 (مفيش CSRC).', en: 'V=2, P=0 (no padding), X=' + (st.ext ? '1' : '0') + ', CC=0 (no CSRC).' }, rfc: 'RFC 3550 §5.1' },
        { key: 'mpt', name: { ar: 'M · PT', en: 'M · PT' }, bit: 8, bits: 8,
          meaning: { ar: 'Marker=' + (st.marker ? '1' : '0') + '، نوع الحمولة ' + st.pt + ' (' + (st.pt === 0 ? 'PCMU' : 'opus') + ').', en: 'Marker=' + (st.marker ? '1' : '0') + ', payload type ' + st.pt + ' (' + (st.pt === 0 ? 'PCMU' : 'opus') + ').' }, rfc: 'RFC 3550 §5.1' },
        { key: 'seq', name: { ar: 'Sequence Number', en: 'Sequence number' }, bit: 16, bits: 16,
          meaning: { ar: '0x1a2b — بيزيد واحد لكل حزمة ويلف عند ٢^١٦؛ الفجوة = فقد.', en: '0x1a2b — one per packet, wrapping at 2^16; a gap means loss.' }, rfc: 'RFC 3550 §5.1' },
        { key: 'ts', name: { ar: 'Timestamp', en: 'Timestamp' }, bit: 32, bits: 32,
          meaning: { ar: '0x000f4240 — عدّاد عينات بمعدل ' + rate + ' هرتز، بيزيد ' + step + ' كل ٢٠ مللي ثانية.', en: '0x000f4240 — a sample counter at ' + rate + ' Hz, advancing ' + step + ' every 20 ms.' }, rfc: 'RFC 3550 §5.1' },
        { key: 'ssrc', name: { ar: 'SSRC', en: 'SSRC' }, bit: 64, bits: 32,
          meaning: { ar: '0x9c4d5e6f — معرّف المصدر (عشوائي) بيميّز الجهاز عن أي جهاز تاني.', en: '0x9c4d5e6f — the source identifier (random), telling this device from any other.' }, rfc: 'RFC 3550 §5.1' },
        { key: 'ext', name: { ar: 'هيدر إضافي', en: 'Extension header' }, bit: offExt * 8, bits: st.ext ? 64 : 0,
          meaning: { ar: '0xBEDE = المعرّف السحري للامتداد الصوتي (RFC 5285)، ثم الطول والبيانات.', en: '0xBEDE is the magic id for the audio level extension (RFC 5285), then length and data.' }, rfc: 'RFC 3550 §5.3.1' },
        { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: (offExt + (st.ext ? 8 : 0)) * 8, bits: payloadLen * 8,
          meaning: { ar: 'عينات الكوديك — RTP مش بيفهمها ولا بيفسّرها.', en: 'Codec samples — RTP neither understands nor interprets them.' }, rfc: 'RFC 3550 §5.1' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'RTP — ' + bytes.length + ' بايت', en: 'RTP — ' + bytes.length + ' bytes' } });

      // جدول التدفق: ٦ حزم، وحزم مفقودة حسب النسبة
      var rows = [], lost = 0, n = 6;
      for (var k = 0; k < n; k++) {
        var isLost = st.loss > 0 && (k % Math.max(1, Math.round(100 / st.loss)) === 0) && k > 0;
        if (isLost) { lost++; rows.push({ cells: ['—', '—', api.t('ضاعت', 'lost')] }); }
        else rows.push({ cells: [String(seq + k), String(ts + k * step), api.t('وصلت', 'arrived')], on: k === 0 });
      }
      tbl.set(rows);
      mSeq.set(String(seq));
      mTs.set(String(ts));
      mLoss.set(String(st.loss));
      mSize.set(String(bytes.length));
      log.clear();
      log.add(api.t('RTP · PT ' + st.pt + ' · seq ' + seq + ' · ts ' + ts + ' · ' + bytes.length + ' بايت', 'RTP · PT ' + st.pt + ' · seq ' + seq + ' · ts ' + ts + ' · ' + bytes.length + ' bytes'), 'send');
      if (st.loss > 0) log.add(api.t('فجوة في التسلسل: RTCP بيرفع fraction lost، والتطبيق بيقرر — RTP نفسه مش بيعيد الإرسال.', 'A gap in the sequence: RTCP reports the loss fraction and the application decides — RTP itself never retransmits.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RTP رأسه ١٢ بايت وبس: تسلسل للفقد، وطابع زمني للترتيب، وSSRC للهوية. ومش بيعمل إعادة إرسال ولا ازدحام — لأن الصوت الحقيقي بيتحمّل فقد بسيط أحسن ما بيتحمّل تأخير. وده الفرق الجوهري بينه وبين TCP.',
      '<b>Takeaway:</b> RTP carries a 12-byte header and no more: a sequence for loss, a timestamp for ordering, an SSRC for identity. It never retransmits and never controls congestion — real audio tolerates some loss far better than delay. That is the essential difference from TCP.'));
  }
});
