// ==========================================================================
// المحطة ٩٣ — تفتيت IPv4 (RFC 791 §3.2)
// حزمة أكبر من MTU الوصلة بتتقطّع لأجزاء، وكل جزء بيشيل offset (بوحدات ٨ بايت)
// وMF. غيّر الـ MTU وشوف الأجزاء بتتغيّر — والحساب حقيقي مش تقديري.
// ==========================================================================
LAB.define({
  num: 93, id: 'ipv4-frag', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="2" y="5" width="7" height="6" rx="1"/><rect x="2" y="13" width="7" height="6" rx="1"/><rect x="12" y="9" width="10" height="6" rx="1"/></svg>',
  title: { ar: 'تفتيت IPv4: لما الحزمة تبقى أكبر من الطريق', en: 'IPv4 fragmentation: when the packet outgrows the path' },
  subtitle: { ar: 'IPv4 · الأجزاء والـ MTU', en: 'IPv4 · fragments and MTU' },
  card: {
    ar: 'الراوتر اللي MTU بتاعه أصغر بيقطّع الحزمة لأجزاء بـ offset وMF، والمستقبل بيعيد تجميعها — ولو جزء واحد ضاع، الحزمة كلها تروح.',
    en: 'A router with a smaller MTU cuts the packet into fragments with offsets and MF bits, and the receiver reassembles — if one fragment is lost, the whole packet is gone.'
  },
  fact: {
    ar: 'لما حزمة IPv4 توصل لراوتر والـ MTU بتاع الوصلة اللي بعدها أصغر منها، والـ DF مش مرفوع، الراوتر بيقطّعها (RFC 791 §3.2). القواعد: (١) كل جزء بيشيل رأس IPv4 كامل — الرأس بيتكرر، والبيانات هي اللي بتتقسّم. (٢) البيانات في كل جزء (غير الأخير) لازم تكون مضاعف ٨ بايت، لأن الـ Fragment Offset بيتقاس بوحدات ٨ بايت ومكانه ١٣ بت. (٣) MF = 1 في كل الأجزاء ما عدا الأخير. (٤) Identification زي ما هو في كل الأجزاء، فالمستقبل بيعرف يجمّعهم. (٥) الـ checksum بيتحسب من جديد لكل جزء. مثال: حزمة ٣٠٠٠ بايت (٢٠ رأس + ٢٩٨٠ بيانات) على وصلة MTU ١٥٠٠: الجزء الأول ٢٠ + ١٤٨٠ (offset 0، MF 1)، التاني offset = 1480/8 = 185 (MF 1)، والتالت ٢٠ + ٢٠ (offset = 2960/8 = 370، MF 0). لو حزمة فيهم ضاعت، المستقبل بيرمي الباقي بعد مهلة التجميع (٣٠ ثانية في معظم الأنظمة) وبيرجع ICMP Time Exceeded لو كان هو أول جزء. عشان كده PMTUD (RFC 1191) بيفضّل: بتبعت DF مرفوع، والراوتر بيرجع ICMP Fragmentation Needed ومعاه MTU الصح، فتقلّل الحجم من غير تفتيت. وفي IPv6 التفتيت اتشال من الراوترز خالص واتحوّل للمرسل (RFC 8200 §4.5).',
    en: 'When an IPv4 packet reaches a router whose next link has a smaller MTU and DF is clear, the router fragments it (RFC 791 §3.2). The rules: (1) every fragment carries a full IPv4 header — the header repeats, only the data is split. (2) Each fragment except the last carries a multiple of 8 data bytes, because the Fragment Offset is counted in 8-byte units inside a 13-bit field. (3) MF = 1 on all fragments but the last. (4) Identification is copied to every fragment so the receiver can group them. (5) The checksum is recomputed per fragment. Example: a 3000-byte packet (20 header + 2980 data) on a 1500 MTU link: the first fragment is 20 + 1480 (offset 0, MF 1), the second has offset 1480/8 = 185 (MF 1), the third 20 + 20 (offset 2960/8 = 370, MF 0). If any fragment is lost the receiver discards the rest after its reassembly timeout (30 seconds on most systems) and returns ICMP Time Exceeded if it held the first one. That is why PMTUD (RFC 1191) is preferred: send with DF set, let the router return ICMP Fragmentation Needed with the right MTU, and shrink instead of fragmenting. In IPv6 fragmentation moved out of routers entirely and into the sender (RFC 8200 §4.5).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> نزّل الـ MTU لـ ٥٧٦ (أقل MTU مضمون) وشوف عدد الأجزاء بيزيد. بعد كده بص على offset الجزء الأخير: لازم يبقى مضاعف ٨ بايت دايمًا — ده شرط الـ RFC.',
    en: '<b>Try this:</b> drop the MTU to 576 (the guaranteed minimum) and watch the fragment count grow. Then look at the last offset: it is always a multiple of 8 bytes — that is the RFC rule.'
  },
  rfcLabel: 'RFC 791 §3.2',
  sourceLabel: 'RFC 791 §3.1–3.2 (fragmentation), RFC 1191 §4 (PMTUD), RFC 8200 §4.5 (IPv6 has no router fragmentation), RFC 8899 §4 (DPLPMTUD)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc791.html#section-3.2',

  init: function (api) {
    var st = { mtu: 1500, size: 3000, df: false };

    var wireBody = api.card('wire', { ar: 'الجزء الأول', en: 'The first fragment' }, 'RFC 791 §3.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الأجزاء', en: 'The fragments' }, 'RFC 791 §3.2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الجزء', en: 'Fragment' }, { ar: 'Offset', en: 'Offset' }, { ar: 'MF', en: 'MF' }, { ar: 'البيانات', en: 'Data' }, { ar: 'الحجم', en: 'Size' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCount = api.metric({ label: { ar: 'الأجزاء', en: 'Fragments' } });
    var mPay = api.metric({ label: { ar: 'بيانات/جزء', en: 'Data each' }, unit: 'B' });
    var mOver = api.metric({ label: { ar: 'زيادة', en: 'Overhead' }, unit: 'B' });
    var mMtu = api.metric({ label: { ar: 'MTU', en: 'MTU' }, unit: 'B' });

    var mtu = api.ui.slider(api.panel, {
      label: { ar: 'MTU الوصلة', en: 'Link MTU' }, min: 296, max: 1500, step: 4, value: 1500,
      oninput: function (v) { st.mtu = v; build(); }
    });
    var size = api.ui.slider(api.panel, {
      label: { ar: 'حجم الحزمة الأصلية', en: 'Original packet size' }, min: 600, max: 6000, step: 20, value: 3000,
      oninput: function (v) { st.size = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'DF (لا تفتّت)', en: 'DF (do not fragment)' }, value: false,
      onLabel: { ar: 'مرفوع', en: 'set' }, offLabel: { ar: 'واقع', en: 'clear' },
      onchange: function (v) { st.df = v; build(); }
    });

    function u16(v) { return [(v >> 8) & 255, v & 255]; }

    function build() {
      var mtuB = st.mtu;
      var room = mtuB - 20;                       // البيانات اللي بتشيلها الوصلة في كل جزء
      room = Math.floor(room / 8) * 8;            // لازم مضاعف ٨ بايت
      var data = st.size - 20;
      var rows = [], frags = [], off = 0, n = 1;
      var canFrag = !st.df;
      if (data <= room || !canFrag) {
        frags = [{ off: 0, mf: 0, len: data, idx: 1 }];
      } else {
        while (off < data) {
          var take = Math.min(room, data - off);
          var last = off + take >= data;
          frags.push({ off: off, mf: last ? 0 : 1, len: take, idx: n++ });
          off += take;
        }
      }
      frags.forEach(function (f) {
        rows.push({ cells: ['#' + f.idx, String(f.off / 8), String(f.mf), f.len + ' B', (20 + f.len) + ' B'], on: f.idx === 1 });
      });
      tbl.set(rows);

      var first = frags[0];
      var flags = (st.df ? 0x40 : 0) | (first.mf ? 0x20 : 0);
      var total = 20 + first.len;
      var h = [0x45, 0x00].concat(u16(total)).concat([0x1C, 0x46])
        .concat([flags, 0x00])
        .concat([0x40, 0x11]).concat(u16(0))
        .concat([10, 0, 0, 5]).concat([93, 184, 216, 34]);
      // checksum حقيقي على الرأس
      var sum = 0;
      for (var i = 0; i < h.length; i += 2) {
        sum += (h[i] << 8) | h[i + 1];
        if (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >>> 16);
      }
      var c = (~sum) & 0xFFFF;
      h[10] = (c >> 8) & 255; h[11] = c & 255;
      var payload = [];
      for (var k = 0; k < first.len; k++) payload.push(0x41 + (k % 26));
      var bytes = h.concat(payload);

      wire.set({ bytes: bytes, bitWords: 4,
        title: { ar: 'الجزء #١ — ' + bytes.length + ' بايت من ' + st.size, en: 'Fragment #1 — ' + bytes.length + ' bytes of ' + st.size },
        fields: [
          { key: 'hdr', name: { ar: 'رأس IPv4', en: 'IPv4 header' }, bit: 0, bits: 160, meaning: { ar: '٢٠ بايت بتتكرر في كل جزء — الأجزاء مش بتشيل رأس مشترك، كل واحد رأس كامل.', en: '20 bytes repeated on every fragment — fragments do not share a header, each carries a full one.' }, rfc: 'RFC 791 §3.2' },
          { key: 'id', name: { ar: 'Identification', en: 'Identification' }, bit: 32, bits: 16, meaning: { ar: '0x1C46 — نفس الرقم في كل الأجزاء، وهو اللي بيجمعهم عند المستقبل.', en: '0x1C46 — the same value on every fragment, and what groups them at the receiver.' }, rfc: 'RFC 791 §3.1' },
          { key: 'fl', name: { ar: 'Flags', en: 'Flags' }, bit: 48, bits: 3, value: st.df ? 'DF=1, MF=' + first.mf : 'DF=0, MF=' + first.mf, meaning: { ar: 'DF ' + (st.df ? 'مرفوع: الراوتر مش مسموح له يفتّت، فبيرجع ICMP Fragmentation Needed بدل ما يقطّع.' : 'واقع: الراوتر مسموح له يقطّع.') + ' وMF = ' + first.mf + (first.mf ? ' يعني في أجزاء بعده.' : ' يعني ده الأخير.'), en: 'DF ' + (st.df ? 'set: the router may not fragment, so it returns ICMP Fragmentation Needed instead.' : 'clear: the router may fragment.') + ' MF = ' + first.mf + (first.mf ? ' means more follow.' : ' means this is the last.') }, rfc: 'RFC 791 §3.1' },
          { key: 'off', name: { ar: 'Fragment Offset', en: 'Fragment offset' }, bit: 51, bits: 13, value: String(first.off / 8), meaning: { ar: first.off / 8 + ' وحدة × ٨ بايت = البايت ' + first.off + ' من بيانات الحزمة الأصلية. الـ offset بيتقاس بوحدات ٨ بايت عشان يوفر بتات.', en: first.off / 8 + ' units of 8 bytes = byte ' + first.off + ' of the original data. The offset is in 8-byte units to save bits.' }, rfc: 'RFC 791 §3.1' },
          { key: 'tl', name: { ar: 'Total Length', en: 'Total length' }, bit: 16, bits: 16, meaning: { ar: total + ' بايت = ٢٠ رأس + ' + first.len + ' بيانات. كل جزء طوله بيحسب لوحده.', en: total + ' bytes = 20 header + ' + first.len + ' data. Each fragment has its own length.' }, rfc: 'RFC 791 §3.1' },
          { key: 'pl', name: { ar: 'بيانات الجزء', en: 'Fragment data' }, bit: 160, bits: first.len * 8, meaning: { ar: first.len + ' بايت — مضاعف ٨ بايت (إلا الجزء الأخير)، وده شرط الـ offset.', en: first.len + ' bytes — a multiple of 8 (except on the last fragment), which the offset requires.' }, rfc: 'RFC 791 §3.2' }
        ] });

      mCount.set(String(frags.length));
      mPay.set(String(first.len));
      mOver.set(String(frags.length * 20 - 20));
      mMtu.set(String(mtuB));

      log.clear();
      if (!canFrag && data > room) {
        log.add(api.t('الحزمة ' + st.size + ' بايت أكبر من MTU ' + mtuB + ' وDF مرفوع: الراوتر مش هيقطّع، هيرميها ويرجع ICMP نوع ٣ كود ٤ (Fragmentation Needed) ومعاه MTU الصح.', 'The ' + st.size + '-byte packet exceeds MTU ' + mtuB + ' with DF set: the router will not fragment, it drops it and returns ICMP type 3 code 4 (Fragmentation Needed) carrying the right MTU.'), 'err');
        log.add(api.t('ده أساس PMTUD (RFC 1191): المرسل بيصغّر ويبعت تاني بدل ما يعتمد على تفتيت الراوترز.', 'That is the basis of PMTUD (RFC 1191): the sender shrinks and retries instead of relying on router fragmentation.'), 'warn');
      } else if (frags.length === 1) {
        log.add(api.t('حزمة ' + st.size + ' بايت بتدخل في MTU ' + mtuB + ' — مفيش تفتيت، أسرع وأرخص.', 'The ' + st.size + '-byte packet fits MTU ' + mtuB + ' — no fragmentation, faster and cheaper.'), 'ok');
      } else {
        log.add(api.t('تفتيت: ' + frags.length + ' أجزاء · كل جزء ' + first.len + ' بايت بيانات + ٢٠ رأس · زيادة ' + (frags.length * 20 - 20) + ' بايت رأس.', 'Fragmented into ' + frags.length + ' pieces · ' + first.len + ' data bytes + 20 header each · ' + (frags.length * 20 - 20) + ' bytes of extra header.'), 'send');
        log.add(api.t('لو جزء واحد ضاع في الطريق، الحزمة كلها بتترمي بعد مهلة التجميع — فالتفتيت بيزوّد احتمال الفقد.', 'If one fragment is lost in flight the whole packet is discarded after the reassembly timeout — fragmentation multiplies the chance of loss.'), 'warn');
      }
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التفتيت حلّ شغّال بس غالي: رأس بيتكرر، وزيادة احتمال الفقد، وتجميع بيستهلك ذاكرة عند المستقبل. عشان كده IPv6 شالته من الراوترز، والـ PMTUD بقت الطريقة الصح: اكتشف الـ MTU بدري وابعت بحجم مناسب.',
      '<b>Takeaway:</b> Fragmentation works but costs: a repeated header, a higher chance of loss, and reassembly memory at the receiver. That is why IPv6 removed it from routers, and why PMTUD is the right answer: discover the MTU early and send the right size.'));
  }
});
