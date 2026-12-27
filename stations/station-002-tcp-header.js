// ==========================================================================
// المحطة ٢ — هيدر TCP بتة بتة (RFC 9293 §3.1)
// المحطة بتخلي المستخدم يبني الهيدر بنفسه: يغيّر المنافذ والأرقام والأعلام،
// ويشوف البايتات بتتغيّر قدامه، ويعرف كل بتة بتعمل إيه.
// ==========================================================================
LAB.define({
  num: 2, id: 'tcp-header', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="18" height="12" rx="2"/><path d="M3 10h18M9 10v8M15 10v8"/></svg>',
  title: { ar: 'هيدر TCP: عشرين بايت بتحكم في الاتصال كله', en: 'The TCP header: twenty bytes that run the connection' },
  subtitle: { ar: 'TCP · الهيدر', en: 'TCP · header' },
  card: {
    ar: 'منفذين، رقمی تسلسل، ٨ أعلام، نافذة، ومجموع اختباري — كل ده في ٢٠ بايت. غيّر أي حقل وشوف البايت اللي بيتغيّر.',
    en: 'Two ports, two sequence numbers, eight flags, a window and a checksum in 20 bytes. Change any field and watch the byte change.'
  },
  fact: {
    ar: 'هيدر TCP ثابت الطول الأساسي: ٢٠ بايت، وبيزيد بمضاعفات ٤ بايت لما يكون فيه خيارات. حقل «طول الهيدر» (٤ بتات) بيعدّ كلمات ٣٢ بت: ٥ = ٢٠ بايت. الأعلام التمانية في بايت واحد: CWR وECE للازدحام، URG للبيانات المستعجلة، ACK لصلاحية رقم الإقرار، PSH للتسليم الفوري، RST لإعادة الضبط، SYN للبداية، FIN للنهاية. رقم التسلسل بيعدّ البايتات مش القطع — عشان كده هو الأساس في إعادة التجميع وكشف الفقدان. النافذة ١٦ بت، وبتتكبّر بخيار Window Scale لحد ٢^٣٠.',
    en: 'The TCP header is 20 bytes, growing in multiples of 4 when options are present. The 4-bit data offset counts 32-bit words: 5 means 20 bytes. The eight flags sit in one byte: CWR and ECE for congestion, URG for urgent data, ACK for a valid acknowledgment, PSH to deliver immediately, RST to abort, SYN to open, FIN to close. The sequence number counts bytes, not segments, which is why it underpins reassembly and loss detection. The window is 16 bits and window scaling stretches it to 2^30.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل علم ACK وشوف رقم الإقرار بقى بلا معنى — الرقم موجود في البايتات لكن محدش له حق يقرأه. بعدها فعّل SYN وPSH مع بعض: مش خطأ، بس غريب.',
    en: '<b>Try this:</b> clear the ACK flag: the acknowledgment number is still in the bytes but nobody may read it. Then set SYN and PSH together: not illegal, just strange.'
  },
  rfcLabel: 'RFC 9293 §3.1',
  sourceLabel: 'RFC 9293 §3.1 (TCP header)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9293.html#section-3.1',

  init: function (api) {
    var st = { sport: 49152, dport: 443, seq: 0x2C4A1F3B, ack: 0x8B7E2D91, win: 64240,
      flags: { syn: false, ack: true, psh: true, fin: false, rst: false, urg: false, ece: false, cwr: false } };
    var CIP = 0xC0A8010A, SIP = 0x5DB8D822;

    var body = api.card('wire', { ar: 'الهيدر زي ما بيطلع على السلك', en: 'The header as it goes on the wire' }, 'RFC 9293 §3.1');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 5 });

    var mapBody = api.card('stage', { ar: 'تقسيم العشرين بايت', en: 'How the twenty bytes are split' }, '');
    var map = LAB.fieldmap(mapBody, { onSelect: function (k) { wire.select(k); } });

    var flagBody = api.card('extra', { ar: 'الأعلام الثمانية — اضغط للتبديل', en: 'The eight flags — click to toggle' }, 'bits 104–111');
    var flagNames = [['cwr', 'CWR'], ['ece', 'ECE'], ['urg', 'URG'], ['ack', 'ACK'], ['psh', 'PSH'], ['rst', 'RST'], ['syn', 'SYN'], ['fin', 'FIN']];
    var chips = LAB.flags(flagBody, {
      items: flagNames.map(function (f) { return { key: f[0], label: { ar: f[1], en: f[1] }, value: st.flags[f[0]] }; }),
      onchange: function (s) { st.flags = s; update(); }
    });
    var hint = api.el('div', 'small muted');
    hint.style.marginTop = '8px';
    hint.textContent = api.t('كل علم = بتة واحدة. الاسم اللي فوق البتة هو اللي بيحدد معنى البتة اللي تحتها.',
      'Each flag is one bit. The name above the bit is what gives that bit its meaning.');
    flagBody.appendChild(hint);

    var mDoff = api.metric({ label: { ar: 'طول الهيدر', en: 'Header length' }, unit: 'B' });
    var mFlags = api.metric({ label: { ar: 'الأعلام', en: 'Flags' } });
    var mWin = api.metric({ label: { ar: 'النافذة', en: 'Window' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع القطعة', en: 'Segment type' }, value: 'data',
      options: [
        { value: 'syn', label: { ar: 'SYN', en: 'SYN' } },
        { value: 'data', label: { ar: 'ACK + PSH', en: 'ACK + PSH' } },
        { value: 'fin', label: { ar: 'FIN + ACK', en: 'FIN + ACK' } },
        { value: 'rst', label: { ar: 'RST', en: 'RST' } }
      ],
      onchange: function (v) {
        st.flags = { syn: v === 'syn', ack: v !== 'rst', psh: v === 'data', fin: v === 'fin', rst: v === 'rst', urg: false, ece: false, cwr: false };
        chips.set(st.flags);
        update();
      }
    });
    api.ui.slider(api.panel, { label: { ar: 'منفذ المصدر', en: 'Source port' }, min: 1, max: 65535, value: st.sport, oninput: function (v) { st.sport = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'منفذ الوجهة', en: 'Destination port' }, min: 1, max: 65535, value: st.dport, oninput: function (v) { st.dport = v; update(); } });
    api.ui.slider(api.panel, { label: { ar: 'النافذة المعلنة', en: 'Advertised window' }, min: 0, max: 65535, value: st.win, format: function (v) { return LAB.fmt(v) + ' B'; }, oninput: function (v) { st.win = v; update(); } });

    function update() {
      var bytes = LAB.buildTcp({
        sport: st.sport, dport: st.dport, seq: st.seq, ack: st.flags.ack ? st.ack : 0,
        win: st.win, flags: st.flags, options: [], srcIP: CIP, dstIP: SIP
      });
      var fields = LAB.f.tcp({ options: false });
      wire.set({ bytes: bytes, fields: fields, bitWords: 5,
        title: { ar: 'هيدر TCP — ٢٠ بايت، بدون خيارات', en: 'TCP header — 20 bytes, no options' } });
      map.set(fields.filter(function (f) { return f.key !== 'opt'; }));
      mDoff.set('20'); mWin.set(LAB.fmt(st.win));
      mFlags.set(LAB.flagNames(st.flags));
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كل بتة في الهيدر ليها شغل. طول الهيدر بيقول لمستقبِل الهيدر فين يخلص، والأعلام بتقول إيه نوع القطعة، والنافذة بتقول مستعد أستقبل قد إيه. أي بتة غلط في الحقول دي بتغيّر معنى القطعة كلها — مش بس قيمتها.',
      '<b>Takeaway:</b> Every bit does a job. The data offset tells the receiver where the header ends, the flags say what kind of segment this is, and the window says how much can be accepted. One wrong bit in these fields changes what the whole segment means, not just a value.'));

    api.setTakeaway = api.setTakeaway;
  }
});
