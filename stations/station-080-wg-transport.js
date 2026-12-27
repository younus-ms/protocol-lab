// ==========================================================================
// المحطة ٨٠ — WireGuard: نقل البيانات (WireGuard §5.4.6)
// بعد المصافحة، كل حزمة IP بتتحوّل لرسالة نقل: نوع ٤، ومعرّف الجلسة،
// وعدّاد ٦٤ بت — والباقي مشفّر. والحزمة الفاضية بتبقى keepalive.
// ==========================================================================
LAB.define({
  num: 80, id: 'wg-transport', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="9" width="18" height="6" rx="3"/><path d="M8 12h8"/></svg>',
  title: { ar: 'WireGuard: حزمة بيانات وعدّاد', en: 'WireGuard: a data packet and a counter' },
  subtitle: { ar: 'WireGuard · Transport Data', en: 'WireGuard · transport data' },
  card: {
    ar: 'نوع ٤، ومعرّف المستقبل، وعدّاد ٦٤ بت، ثم الحزمة المشفّرة — والعدّاد بيمنع التكرار للأبد.',
    en: 'Type 4, the receiver index, a 64-bit counter, then the encrypted packet — and the counter blocks replay forever.'
  },
  fact: {
    ar: 'رسالة النقل (Transport Data) في WireGuard: Type (٨ بت = ٤)، Reserved (٢٤ بت = أصفار)، Receiver Index (٣٢ بت — معرّف الجلسة عند المستقبل، زي Sender Index اللي جاله في المصافحة)، Counter (٦٤ بت — بيزيد مع كل حزمة، وبيبدأ من صفر لكل مفتاح)، ثم الحزمة المشفّرة بـ ChaCha20-Poly1305 ومعاها ١٦ بايت tag. الحمولة جواها: هيدر IP كامل (بالإصدارين) + النقل — يعني WireGuard بيلفّ الحزمة كلها، فبيشتغل نفق دايمًا. الحزمة الفاضية (بدون IP) بتبقى keepalive — بيتبعت كل ١٠ ثواني لو مفيش ترافيك، وبتخلّي الجدار الناري يفتح المسار. إدارة المفاتيح: كل ١٢٠ ثانية (Rekey-After-Time) أو ٢^٦٠ حزمة بيبدأ مصافحة جديدة، والمفاتيح القديمة بتتشال بعد ١٨٠ ثانية إضافية عشان الحزم اللي في الطريق توصل. الـ cryptokey routing: كل مفتاح عام في الكونفيج مرتبط بقائمة عناوين IP مسموحة — فالسيرفر بيعرف يبعت الحزمة لمين بناءً على عنوانها، والعكس.',
    en: 'WireGuard’s transport data message: type (8 bits = 4), reserved (24 bits = zero), receiver index (32 bits — the session id at the receiver, echoing the sender index from the handshake), counter (64 bits — one per packet, starting at zero for each key), then the packet encrypted with ChaCha20-Poly1305 plus a 16-byte tag. The payload holds a full IP header (either version) plus transport — so WireGuard always wraps the whole packet and is always a tunnel. An empty packet (no IP) is a keepalive, sent every 10 seconds when idle, which also keeps a firewall’s mapping open. Key management: a rekey starts every 120 seconds (Rekey-After-Time) or 2^60 packets, and old keys are dropped 180 seconds later so packets still in flight can arrive. Cryptokey routing: every public key in the configuration is tied to a list of allowed IP addresses — so the server knows which peer to send a packet to from its address, and the reverse.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك العدّاد وشوفه بيزيد مع كل حزمة — المستقبل بيرفض أي عدّاد أقل من اللي شافه. بعد كده فعّل «حزمة فاضية» وشوف keepalive: نفس البنية بدون IP جوّا.',
    en: '<b>Try this:</b> move the counter and watch it rise per packet — the receiver rejects any counter below the highest it has seen. Then turn on “empty packet” and see a keepalive: the same structure with no IP inside.'
  },
  rfcLabel: 'WireGuard §5.4.6',
  sourceLabel: 'WireGuard protocol paper §5.4.6 (transport data), §5.4.5 (keepalive), §6.2 (rekey), §5.1 (cryptokey routing)',
  sourceUrl: 'https://www.wireguard.com/papers/wireguard.pdf',

  init: function (api) {
    var st = { counter: 1, keepalive: false, v6: false };

    var wireBody = api.card('wire', { ar: 'Transport Data', en: 'Transport data' }, 'WireGuard §5.4.6');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'المفاتيح والوقت', en: 'Keys and time' }, 'WireGuard §6');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الحدث', en: 'Event' }, { ar: 'بعد', en: 'After' }, { ar: 'المفتاح', en: 'Key' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mOver = api.metric({ label: { ar: 'زيادة', en: 'Overhead' }, unit: 'B' });
    var mCount = api.metric({ label: { ar: 'العدّاد', en: 'Counter' } });
    var mIdx = api.metric({ label: { ar: 'Receiver Index', en: 'Receiver index' } });

    api.ui.slider(api.panel, {
      label: { ar: 'العدّاد', en: 'Counter' }, min: 0, max: 60, value: 1,
      oninput: function (v) { st.counter = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'حزمة فاضية (keepalive)', en: 'Empty packet (keepalive)' }, value: false,
      onLabel: { ar: 'keepalive', en: 'keepalive' }, offLabel: { ar: 'بيانات', en: 'data' },
      onchange: function (v) { st.keepalive = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'IPv6 جوّه', en: 'IPv6 inside' }, value: false,
      onLabel: { ar: 'IPv6', en: 'IPv6' }, offLabel: { ar: 'IPv4', en: 'IPv4' },
      onchange: function (v) { st.v6 = v; build(); }
    });

    function build() {
      var inner;
      if (st.keepalive) inner = [];
      else if (st.v6) {
        inner = [0x60, 0x00, 0x00, 0x00, 0x00, 0x14, 0x11, 0x40]
          .concat([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5])
          .concat([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6])
          .concat([0x04, 0xd2, 0x04, 0xd2, 0x00, 0x14, 0x00, 0x00]).concat((function () { var b = []; for (var i = 0; i < 12; i++) b.push((0x51 + i) & 255); return b; })());
      } else {
        inner = [0x45, 0x00, 0x00, 0x28, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x05, 0x0a, 0x00, 0x00, 0x06]
          .concat([0xc3, 0x50, 0x01, 0xbb]).concat((function () { var b = []; for (var i = 0; i < 20; i++) b.push((0x31 + i) & 255); return b; })());
      }
      var encLen = inner.length + 16;
      var bytes = [0x04, 0x00, 0x00, 0x00]
        .concat([0x9e, 0x8d, 0x7c, 0x6b])
        .concat([0, 0, 0, 0, (st.counter >>> 8) & 255, st.counter & 255])
        .concat((function () { var b = []; for (var i = 0; i < encLen; i++) b.push((0x77 + i * 3) & 255); return b; })());

      wire.set({ bytes: bytes, fields: [
        { key: 'type', name: { ar: 'Type + Reserved', en: 'Type and reserved' }, bit: 0, bits: 32,
          meaning: { ar: '٤ = Transport Data، و٣ بايت أصفار.', en: '4 = transport data, and three zero bytes.' }, rfc: 'WireGuard §5.4.6' },
        { key: 'idx', name: { ar: 'Receiver Index', en: 'Receiver index' }, bit: 32, bits: 32,
          meaning: { ar: '0x9e8d7c6b — معرّف الجلسة عند المستقبل: هو اللي بيقول له أي مفتاح يستخدم من غير أي بحث.', en: '0x9e8d7c6b — the session id at the receiver: it names the key to use with no lookup.' }, rfc: 'WireGuard §5.4.6' },
        { key: 'ctr', name: { ar: 'Counter', en: 'Counter' }, bit: 64, bits: 64,
          meaning: { ar: st.counter + ' — بيزيد مع كل حزمة، والمستقبل بيرفض أي رقم أقل من أعلى رقم شافه (منع تكرار).', en: st.counter + ' — one per packet, and the receiver rejects anything below the highest seen (replay protection).' }, rfc: 'WireGuard §5.4.6' },
        { key: 'ct', name: { ar: 'الحزمة المشفّرة', en: 'Encrypted packet' }, bit: 128, bits: encLen * 8,
          meaning: { ar: st.keepalive ? 'مفيش IP جوّا: دي رسالة keepalive — نفس البنية بالظبط، والحجم أصغر.' : (st.v6 ? 'حزمة IPv6 كاملة (هيدر ٤٠ بايت + UDP + بيانات) مشفّرة، ومعاها ١٦ بايت tag.' : 'حزمة IPv4 كاملة (هيدر + TCP + بيانات) مشفّرة، ومعاها ١٦ بايت tag.'), en: st.keepalive ? 'No IP inside: a keepalive — the same structure exactly, just smaller.' : (st.v6 ? 'A whole IPv6 packet (40-byte header, UDP, data) encrypted, with a 16-byte tag.' : 'A whole IPv4 packet (header, TCP, data) encrypted, with a 16-byte tag.') }, rfc: 'WireGuard §5.4.6' }
      ], bitWords: 4,
        title: { ar: 'Transport Data — ' + bytes.length + ' بايت', en: 'Transport data — ' + bytes.length + ' bytes' } });

      tbl.set([
        { cells: [api.t('مصافحة', 'Handshake'), '0 s', api.t('مفتاح جديد', 'a new key')] },
        { cells: [api.t('إعادة توليد', 'Rekey'), '120 s', api.t('مصافحة جديدة', 'a new handshake')], on: true },
        { cells: [api.t('حذف المفتاح القديم', 'Drop the old key'), '300 s', api.t('بيتشال', 'removed')] },
        { cells: [api.t('keepalive', 'keepalive'), '10 s', api.t('نفس المفتاح', 'same key')] }
      ]);
      mSize.set(String(bytes.length));
      mOver.set(String(st.keepalive ? 32 : (st.v6 ? 32 + 48 : 32 + 40)));
      mCount.set(String(st.counter));
      mIdx.set('0x9e8d7c6b');
      log.clear();
      log.add(api.t('Transport Data · عدّاد ' + st.counter + ' · ' + bytes.length + ' بايت' + (st.keepalive ? ' (keepalive)' : ''), 'Transport data · counter ' + st.counter + ' · ' + bytes.length + ' bytes' + (st.keepalive ? ' (keepalive)' : '')), 'send');
      if (st.keepalive) log.add(api.t('keepalive كل ١٠ ثواني بيخلّي الجدار الناري فاتح المسار — من غير ما يبعت أي بيانات.', 'A keepalive every 10 seconds keeps the firewall mapping open — without sending any data.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> رسالة النقل بسيطة جدًا: نوع، ومعرّف جلسة، وعدّاد، وحزمة مشفّرة. والعدّاد ٦٤ بت معناه إن التكرار مستحيل عمليًا، وإعادة التوليد كل دقيقتين معناها إن المفتاح عمره قصير. وكل ده من غير تفاوض ولا رأس كبير — ٣٢ بايت زيادة على الحزمة الأصلية.',
      '<b>Takeaway:</b> The transport message is minimal: a type, a session id, a counter and an encrypted packet. A 64-bit counter makes replay practically impossible, and rekeying every two minutes keeps the key’s life short. All of it with no negotiation and no large header — 32 bytes on top of the original packet.'));
  }
});
