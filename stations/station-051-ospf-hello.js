// ==========================================================================
// المحطة ٥١ — OSPF Hello (RFC 2328 §A.3.2)
// قبل ما جهازين يتبادلوا مسارات، لازم يتعرفوا: Hello كل ١٠ ثواني، ولو سكت
// ٤٠ ثانية الجار بيتشال. والـ Hello هو اللي بيعمل انتخاب DR وBDR.
// ==========================================================================
LAB.define({
  num: 51, id: 'ospf-hello', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="3"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="M7 7l3 3M17 7l-3 3M7 17l3-3M17 17l-3-3"/></svg>',
  title: { ar: 'OSPF Hello: الجيران قبل المسارات', en: 'OSPF Hello: neighbours before routes' },
  subtitle: { ar: 'OSPF · Hello وانتخاب DR', en: 'OSPF · hello and DR election' },
  card: {
    ar: 'كل ١٠ ثواني Hello، ولو ٤٠ ثانية سكت الجار بيتشال — والـ Hello هو اللي بينتخب DR وBDR.',
    en: 'A Hello every 10 seconds; 40 seconds of silence drops the neighbour — and the Hello is what elects the DR and BDR.'
  },
  fact: {
    ar: 'OSPFv2 (RFC 2328) بيشتغل مباشرة فوق IP برقم بروتوكول ٨٩ (مش TCP ولا UDP)، وبيتبعت للعناوين 224.0.0.5 (كل أجهزة OSPF) و224.0.0.6 (DR/BDR بس). كل حزمة بتبدأ برأس ٢٤ بايت: النسخة (٢)، النوع (١ = Hello، ٢ = Database Description، ٣ = Link State Request، ٤ = Link State Update، ٥ = Link State Ack)، طول الحزمة (١٦ بت)، Router ID (٤ بايت — عادة أعلى IP على الجهاز)، Area ID (٤ بايت)، المجموع الاختباري (١٦ بت — بيتحسب على الحزمة كلها ما عدا حقل المصادقة الـ ٨ بايتات)، نوع المصادقة (٠ = مفيش، ١ = كلمة سر واضحة، ٢ = MD5)، والمصادقة (٨ بايت). جسم الـ Hello: قناع الشبكة (٤)، Hello Interval (١٦ بت — ١٠ ثواني على إيثرنت)، Options (٨ بت: E = external، N = NSSA، DC)، Router Priority (٨ بت — الأعلى بيبقى DR)، Router Dead Interval (٣٢ بت — ٤ أضعاف الـ Hello عادة)، عنوان DR (٤)، عنوان BDR (٤)، ثم قائمة Router IDs للجيران اللي سمعهم. الشرط الأساسي للجار: نفس Area ID، نفس القناع، نفس الـ Hello والـ Dead Interval، ونفس نوع المصادقة — أي اختلاف والـ Hello بيترفض في صمت، وده أشهر سبب لجار مش بيقوم.',
    en: 'OSPFv2 (RFC 2328) runs directly over IP as protocol number 89 (not TCP, not UDP), and is sent to 224.0.0.5 (all OSPF routers) and 224.0.0.6 (DR/BDR only). Every packet starts with a 24-byte header: version (2), type (1 = Hello, 2 = Database Description, 3 = Link State Request, 4 = Link State Update, 5 = Link State Ack), packet length (16 bits), Router ID (4 bytes — usually the highest IP on the device), Area ID (4 bytes), checksum (16 bits — computed over the whole packet except the 8-byte authentication field), authentication type (0 = none, 1 = cleartext password, 2 = MD5), and the authentication field (8 bytes). The Hello body: network mask (4), Hello interval (16 bits — 10 seconds on Ethernet), Options (8 bits: E = external, N = NSSA, DC), Router priority (8 bits — the highest becomes DR), Router dead interval (32 bits — usually four Hellos), DR address (4), BDR address (4), then the Router IDs of neighbours heard from. The conditions for a neighbour: same Area ID, same mask, same Hello and dead intervals, and the same authentication type — any mismatch silently drops the Hello, which is the most common reason a neighbour never comes up.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الـ Hello Interval وشوف الـ Dead Interval بيتغيّر معاه (٤ أضعافه). بعد كده شيل علامة «نفس المنطقة» وشوف الحزمة بتتبعت لكن الجار مش بيقوم — ده أشهر عطل OSPF.',
    en: '<b>Try this:</b> change the Hello interval and watch the dead interval follow (four times it). Then clear “same area” and watch the packet still go out while the neighbour never comes up — the most common OSPF fault.'
  },
  rfcLabel: 'RFC 2328 §A.3.2',
  sourceLabel: 'RFC 2328 §A.3.1 (header), §A.3.2 (Hello), §10.5 (receiving Hello), §9.1 (DR election)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2328.html#section-A.3.2',

  init: function (api) {
    var st = { hello: 10, prio: 1, sameArea: true, auth: 0 };

    var wireBody = api.card('wire', { ar: 'حزمة Hello على السلك', en: 'The Hello packet on the wire' }, 'RFC 2328 §A.3.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'الجيران والانتخاب', en: 'Neighbours and election' }, 'RFC 2328 §9.1');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'r1', label: { ar: 'R1 (ID 10.0.0.1)', en: 'R1 (ID 10.0.0.1)' } },
              { id: 'r2', label: { ar: 'R2 (ID 10.0.0.2)', en: 'R2 (ID 10.0.0.2)' } },
              { id: 'r3', label: { ar: 'R3 (ID 10.0.0.3)', en: 'R3 (ID 10.0.0.3)' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'حالة الجار', en: 'Neighbour state' } });
    var mDead = api.metric({ label: { ar: 'Dead Interval', en: 'Dead interval' }, unit: 's' });
    var mDr = api.metric({ label: { ar: 'DR', en: 'DR' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });

    api.ui.slider(api.panel, {
      label: { ar: 'Hello Interval', en: 'Hello interval' }, min: 1, max: 30, value: 10,
      format: function (v) { return v + ' s'; },
      oninput: function (v) { st.hello = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'أولوية R1', en: 'R1 priority' }, min: 0, max: 10, value: 1,
      oninput: function (v) { st.prio = v; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'المصادقة', en: 'Authentication' }, value: '0',
      options: [{ value: '0', label: { ar: 'بدون', en: 'none' } },
                { value: '1', label: { ar: 'كلمة سر', en: 'password' } },
                { value: '2', label: { ar: 'MD5', en: 'MD5' } }],
      onchange: function (v) { st.auth = Number(v); build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'R2 في نفس المنطقة', en: 'R2 is in the same area' }, value: true,
      onLabel: { ar: 'نفس المنطقة', en: 'same area' }, offLabel: { ar: 'منطقة تانية', en: 'other area' },
      onchange: function (v) { st.sameArea = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت Hello', en: 'Send Hello' }, kind: 'primary', wide: true,
      onclick: function () { send(); }
    });

    function build() {
      var dead = st.hello * 4;
      var rid = [10, 0, 0, 1];
      var area = st.sameArea ? [0, 0, 0, 0] : [0, 0, 0, 1];
      var auth = st.auth === 1 ? [0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0, 0]
        : st.auth === 2 ? [0, 0, 0, 1, 0x2b, 0x3c, 0x4d, 0x5e] : [0, 0, 0, 0, 0, 0, 0, 0];
      // جسم الـ Hello
      var body = [255, 255, 255, 0]                                   // قناع الشبكة
        .concat([(st.hello >> 8) & 255, st.hello & 255])              // Hello interval
        .concat([0x02])                                               // options: E
        .concat([st.prio & 255])                                      // أولوية الراوتر
        .concat([(dead >> 24) & 255, (dead >> 16) & 255, (dead >> 8) & 255, dead & 255])
        .concat([10, 0, 0, 1])                                        // DR (R1 نفسه لو أعلى أولوية)
        .concat([10, 0, 0, 2])                                        // BDR
        .concat([10, 0, 0, 2])                                        // جار معروف: R2
        .concat([10, 0, 0, 3]);                                       // جار معروف: R3
      var total = 24 + body.length;
      // الرأس (المجموع = صفر مؤقتًا)
      var hdr = [2, 1, (total >> 8) & 255, total & 255]
        .concat(rid, area, [0, 0], [(st.auth >> 8) & 255, st.auth & 255], auth);
      var pkt = hdr.concat(body);
      // المجموع بيتحسب على الحزمة ما عدا حقل المصادقة (آخر ٨ بايتات)
      var sum = LAB.checksum(pkt.slice(0, 16).concat(body));
      pkt[12] = (sum >> 8) & 255; pkt[13] = sum & 255;

      wire.set({ bytes: pkt, fields: [
        { key: 'ver', name: { ar: 'النسخة والنوع', en: 'Version and type' }, bit: 0, bits: 16,
          meaning: { ar: '٢ = OSPFv2، النوع ١ = Hello.', en: '2 = OSPFv2, type 1 = Hello.' }, rfc: 'RFC 2328 §A.3.1' },
        { key: 'len', name: { ar: 'طول الحزمة', en: 'Packet length' }, bit: 16, bits: 16,
          meaning: { ar: total + ' بايت — الرأس ٢٤ + الجسم.', en: total + ' bytes — a 24-byte header plus the body.' }, rfc: 'RFC 2328 §A.3.1' },
        { key: 'rid', name: { ar: 'Router ID', en: 'Router ID' }, bit: 32, bits: 32,
          meaning: { ar: '10.0.0.1 — عادةً أعلى عنوان على الجهاز، وهو اللي بيحدد الانتخاب عند التساوي.', en: '10.0.0.1 — usually the highest address on the device, and the tie-breaker in elections.' }, rfc: 'RFC 2328 §A.3.1' },
        { key: 'area', name: { ar: 'Area ID', en: 'Area ID' }, bit: 64, bits: 32,
          meaning: { ar: st.sameArea ? '0.0.0.0 — المنطقة ٠ (الـ backbone).' : '0.0.0.1 — منطقة تانية: الـ Hello هيتجاهله الجار.', en: st.sameArea ? '0.0.0.0 — area 0, the backbone.' : '0.0.0.1 — a different area: the neighbour will ignore the Hello.' }, rfc: 'RFC 2328 §A.3.1' },
        { key: 'sum', name: { ar: 'المجموع الاختباري', en: 'Checksum' }, bit: 96, bits: 16,
          meaning: { ar: '0x' + LAB.hx(sum, 4) + ' — على الحزمة كلها ما عدا حقل المصادقة.', en: '0x' + LAB.hx(sum, 4) + ' — over the whole packet except the authentication field.' }, rfc: 'RFC 2328 §A.3.1' },
        { key: 'auth', name: { ar: 'المصادقة', en: 'Authentication' }, bit: 112, bits: 80,
          meaning: { ar: st.auth === 0 ? 'النوع ٠: مفيش مصادقة.' : st.auth === 1 ? 'النوع ١: كلمة سر واضحة (٨ بايت).' : 'النوع ٢: MD5 — الحقل فيه معرّف المفتاح وبايتات مكملة.', en: st.auth === 0 ? 'Type 0: no authentication.' : st.auth === 1 ? 'Type 1: a cleartext password (8 bytes).' : 'Type 2: MD5 — the field holds a key id and pad bytes.' }, rfc: 'RFC 2328 §D' },
        { key: 'mask', name: { ar: 'قناع الشبكة', en: 'Network mask' }, bit: 192, bits: 32,
          meaning: { ar: '255.255.255.0 — لازم يطابق قناع الجار، وإلا مفيش جيرة.', en: '255.255.255.0 — must match the neighbour’s, or no adjacency.' }, rfc: 'RFC 2328 §10.5' },
        { key: 'hello', name: { ar: 'Hello Interval', en: 'Hello interval' }, bit: 224, bits: 16,
          meaning: { ar: st.hello + ' ثانية — لازم يطابق الجار بالحرف.', en: st.hello + ' seconds — must match the neighbour exactly.' }, rfc: 'RFC 2328 §10.5' },
        { key: 'opt', name: { ar: 'Options + الأولوية', en: 'Options and priority' }, bit: 240, bits: 16,
          meaning: { ar: 'Options = 0x02 (E: قادر على external LSAs)، والأولوية ' + st.prio + '.', en: 'Options = 0x02 (E: external LSAs capable), priority ' + st.prio + '.' }, rfc: 'RFC 2328 §A.2' },
        { key: 'dead', name: { ar: 'Dead Interval', en: 'Dead interval' }, bit: 256, bits: 32,
          meaning: { ar: dead + ' ثانية = ٤ × Hello — لو ما سمعناش Hello في المدة دي الجار بيتشال.', en: dead + ' seconds = 4 × Hello — silence this long drops the neighbour.' }, rfc: 'RFC 2328 §9.4' },
        { key: 'dr', name: { ar: 'DR وBDR', en: 'DR and BDR' }, bit: 288, bits: 64,
          meaning: { ar: 'DR = 10.0.0.1 (أعلى أولوية)، BDR = 10.0.0.2.', en: 'DR = 10.0.0.1 (highest priority), BDR = 10.0.0.2.' }, rfc: 'RFC 2328 §9.1' },
        { key: 'nb', name: { ar: 'الجيران', en: 'Neighbours' }, bit: 352, bits: (pkt.length - 44) * 8,
          meaning: { ar: 'R2 وR3 — قائمة الـ Router IDs اللي سمعنا منهم Hello في نافذة الـ Dead Interval.', en: 'R2 and R3 — the Router IDs heard from within the dead interval.' }, rfc: 'RFC 2328 §A.3.2' }
      ], bitWords: 4,
        title: { ar: 'OSPF Hello — ' + pkt.length + ' بايت', en: 'OSPF Hello — ' + pkt.length + ' bytes' } });

      mDead.set(String(dead));
      mSize.set(String(pkt.length));
      mDr.set('10.0.0.1');
      mState.set(st.sameArea ? api.t('Init → 2-Way', 'Init → 2-Way') : api.t('Down', 'Down'));
      log.clear();
      log.add(api.t('Hello → 224.0.0.5 · ' + pkt.length + ' بايت · Hello ' + st.hello + 's · Dead ' + dead + 's', 'Hello → 224.0.0.5 · ' + pkt.length + ' bytes · Hello ' + st.hello + 's · dead ' + dead + 's'), 'send');
      if (!st.sameArea) log.add(api.t('المنطقة مختلفة: الجار مش هيرد — الحزمة بتتبعت ومفيش جيرة.', 'Different area: no reply — the packet goes out and no adjacency forms.'), 'err');
      else log.add(api.t('المنطقة والقناع والمؤقتات متطابقة: الجار بيدخل 2-Way.', 'Area, mask and timers match: the neighbour reaches 2-Way.'), 'ok');
    }
    build();

    function send() {
      seq.clear();
      seq.add({ from: 'r1', to: 'r2', label: { ar: 'Hello (R1، DR 10.0.0.1)', en: 'Hello (R1, DR 10.0.0.1)' } });
      if (!st.sameArea) {
        seq.add({ from: 'r2', to: 'r1', label: { ar: 'مفيش رد — منطقة مختلفة', en: 'no reply — wrong area' }, dashed: true });
        log.add(api.t('الجار فضل Down.', 'The neighbour stays Down.'), 'err');
        return;
      }
      seq.add({ from: 'r2', to: 'r1', label: { ar: 'Hello (R2، BDR 10.0.0.2)', en: 'Hello (R2, BDR 10.0.0.2)' }, dashed: true });
      seq.add({ from: 'r3', to: 'r1', label: { ar: 'Hello (R3، أولوية ٠: مش داخل الانتخاب)', en: 'Hello (R3, priority 0: does not take part)' }, dashed: true });
      log.add(api.t('R1 أعلى أولوية → DR. R2 → BDR. R3 أولويته ٠ فمش داخل الانتخاب.', 'R1 has the highest priority → DR. R2 → BDR. R3 has priority 0, so it does not take part.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الـ Hello هو كل حاجة قبل المسارات: بيأسّس الجيرة، بيختار DR، وبيموت الجار لو سكت. وكل قيم المؤقتات والقناع والمنطقة لازم تتطابق بالحرف — أي فرق بيخلي الحزم بتتبعت ومفيش جيرة، ومن غير أي رسالة خطأ.',
      '<b>Takeaway:</b> The Hello is everything before routes: it forms the adjacency, elects the DR, and drops the neighbour when it goes quiet. Timers, mask and area must match exactly — any difference leaves packets going out with no adjacency and no error message.'));
  }
});
