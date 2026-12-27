// ==========================================================================
// المحطة ٥٢ — أنواع LSA في OSPF (RFC 2328 §12, §A.4)
// OSPF مش بيبعت مسارات: بيبعت «إعلانات حالة وصلة». كل راوتر بيوصف نفسه
// ووصلاته، وكل راوتر تاني بيرسم الخريطة من الإعلانات دي بنفسه.
// ==========================================================================
LAB.define({
  num: 52, id: 'ospf-lsa', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="5" width="16" height="6" rx="1"/><rect x="4" y="13" width="10" height="6" rx="1"/><path d="M16 16h4"/></svg>',
  title: { ar: 'LSA: الراوتر بيوصف نفسه', en: 'LSA: a router describes itself' },
  subtitle: { ar: 'OSPF · أنواع الإعلانات', en: 'OSPF · the advertisement types' },
  card: {
    ar: 'مفيش مسارات بتتبعت: كل راوتر بيعلن وصولاته، وكل واحد بيرسم الخريطة بنفسه.',
    en: 'No routes are sent: each router advertises its links, and every router draws the map itself.'
  },
  fact: {
    ar: 'الـ LSA (RFC 2328 §12) هو وحدة المعلومات في OSPF. كل LSA ليه رأس ٢٠ بايت: LS Age (١٦ بت — ثواني من إنشائه، ولو عدّى ٣٦٠٠ بيتجدّد)، Options (٨ بت)، LS Type (٨ بت)، Link State ID (٤ بايت — معناه بيتغيّر حسب النوع)، Advertising Router (٤ بايت — مين أنشأه)، LS Sequence Number (٣٢ بت — بيزيد مع كل تحديث، والبداية 0x80000001 والأكبر 0x7FFFFFFF)، LS Checksum (١٦ بت — على الـ LSA كله ما عدا الـ Age)، Length (١٦ بت). الأنواع: ١ Router LSA — كل راوتر بيبعت واحدة لكل منطقة، فيها وصولاته وأنواعها (point-to-point، transit، stub، virtual) وتكلفتها. ٢ Network LSA — بتبعت من الـ DR وبتمثّل الشبكة المشتركة وكل الراوترات المتصلة بيها. ٣ Summary LSA — بتبعت من راوتر الحدود (ABR) عشان تلخّص شبكات منطقة لمنطقة تانية. ٤ Summary ASBR — مين الراوتر اللي بيوصّل للخارج. ٥ AS External LSA — شبكات من بروتوكول تاني (static أو BGP) مع E1/E2. ٧ NSSA External — نفس الفكرة جوّه منطقة NSSA. وكل LSA بيتميّز بـ (النوع، Link State ID، Advertising Router) — الثلاثة مع بعض هي المفتاح، مش النوع لوحده.',
    en: 'The LSA (RFC 2328 §12) is OSPF’s unit of information. Every LSA has a 20-byte header: LS age (16 bits — seconds since creation, refreshed at 3600), Options (8 bits), LS type (8 bits), Link State ID (4 bytes — meaning varies by type), Advertising Router (4 bytes — who created it), LS sequence number (32 bits — increases with each update, starting at 0x80000001 and topping out at 0x7FFFFFFF), LS checksum (16 bits — over the whole LSA except the age), and length (16 bits). Types: 1 Router LSA — one per router per area, listing its links, their types (point-to-point, transit, stub, virtual) and costs. 2 Network LSA — sent by the DR, representing a shared network and every router attached to it. 3 Summary LSA — sent by an area border router to summarise one area’s networks into another. 4 Summary ASBR — who reaches the outside. 5 AS External LSA — networks from another protocol (static or BGP) with E1/E2 metrics. 7 NSSA External — the same inside an NSSA. Every LSA is identified by (type, Link State ID, Advertising Router) — all three together are the key, not the type alone.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل نوع الـ LSA وشوف الـ Link State ID معناه بيتغيّر: في النوع ١ هو Router ID، وفي النوع ٢ هو عنوان الـ DR، وفي النوع ٣ هو عنوان الشبكة. وبص على الجسم: النوع ١ فيه وصف الوصلات، والنوع ٥ فيه القناع والـ metric.',
    en: '<b>Try this:</b> switch the LSA type and watch what the Link State ID means change: the Router ID for type 1, the DR address for type 2, a network address for type 3. And read the body: type 1 lists links, type 5 carries a mask and a metric.'
  },
  rfcLabel: 'RFC 2328 §12.1',
  sourceLabel: 'RFC 2328 §12.1 (LSA header), §12.4 (router LSA), §12.4.2 (network LSA), §12.4.3 (summary), §12.4.5 (external)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2328.html#section-12.1',

  init: function (api) {
    var st = { type: 1 };

    var wireBody = api.card('wire', { ar: 'الـ LSA على السلك', en: 'The LSA on the wire' }, 'RFC 2328 §A.4');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الأنواع ومفتاح التمييز', en: 'Types and the key' }, 'RFC 2328 §12.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'النوع', en: 'Type' }, { ar: 'مين بيبعته', en: 'Sent by' }, { ar: 'Link State ID', en: 'Link State ID' }, { ar: 'الوصف', en: 'Describes' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mSeq = api.metric({ label: { ar: 'التسلسل', en: 'Sequence' } });
    var mAge = api.metric({ label: { ar: 'العمر', en: 'Age' }, unit: 's' });

    var NAMES = {
      1: { ar: 'Router', en: 'Router' }, 2: { ar: 'Network', en: 'Network' },
      3: { ar: 'Summary', en: 'Summary' }, 5: { ar: 'AS External', en: 'AS External' }
    };
    var IDS = { 1: [10, 0, 0, 1], 2: [10, 0, 0, 1], 3: [192, 168, 20, 0], 5: [0, 0, 0, 0] };

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الـ LSA', en: 'LSA type' }, value: '1',
      options: [{ value: '1', label: { ar: '١ Router', en: '1 Router' } },
                { value: '2', label: { ar: '٢ Network', en: '2 Network' } },
                { value: '3', label: { ar: '٣ Summary', en: '3 Summary' } },
                { value: '5', label: { ar: '٥ External', en: '5 External' } }],
      onchange: function (v) { st.type = Number(v); build(); }
    });

    function build() {
      var age = 42;
      var body, fields, meaning;
      var lsid = IDS[st.type];
      if (st.type === 1) {
        // جسم Router LSA: flags (1) + عدد الوصلات (1) + ٣ وصلات × ١٢ بايت
        body = [0x00, 0x03]
          .concat([10, 0, 0, 0, 255, 255, 255, 0, 0x00, 0x01, 0x00, 0x0a])   // شبكة 10.0.0.0/24 cost 10
          .concat([10, 0, 0, 2, 255, 255, 255, 0, 0x00, 0x01, 0x00, 0x0a])   // جار 10.0.0.2 cost 10
          .concat([172, 16, 1, 0, 255, 255, 255, 0, 0x00, 0x03, 0x00, 0x64]); // stub cost 100
        meaning = { ar: 'وصلات الراوتر: نوع ١ (شبكة مشتركة) بتكلفة ١٠، نوع ١ تاني لجار، ونوع ٣ (stub) بتكلفة ١٠٠.', en: 'The router’s links: type 1 (shared network) at cost 10, another type 1 for a neighbour, and type 3 (stub) at cost 100.' };
      } else if (st.type === 2) {
        // Network LSA: قناع + قائمة RIDs المتصلة
        body = [255, 255, 255, 0].concat([10, 0, 0, 1], [10, 0, 0, 2], [10, 0, 0, 3]);
        meaning = { ar: 'قناع الشبكة ثم Router IDs لكل الراوترات المتصلة بيها — وبتبعت من الـ DR.', en: 'The network mask then the Router IDs of every router attached — sent by the DR.' };
      } else if (st.type === 3) {
        body = [255, 255, 255, 0].concat([0, 0, 0, 0], [0, 0, 0, 0x0a], [0, 0, 0, 0x00], [0, 0, 0, 0x00]);
        meaning = { ar: 'قناع + (TOS، metric، TOS، TOS metric) — ملخّص شبكة 192.168.20.0/24 بتكلفة ١٠ من ABR.', en: 'A mask plus (TOS, metric, TOS, TOS metric) — summarising 192.168.20.0/24 at cost 10 from the ABR.' };
      } else {
        body = [255, 255, 255, 0, 0x80, 0, 0, 0].concat([0, 0, 0, 0x14], [0x80, 0x00, 0x00, 0x00]).concat([0, 0, 0, 0]);
        meaning = { ar: 'قناع + E-bit (0x80 = E2) + metric 20 + forwarding address 0.0.0.0 + tag — المسار الافتراضي من بروتوكول تاني.', en: 'A mask, the E-bit (0x80 = E2), metric 20, forwarding address 0.0.0.0 and a tag — a default route from another protocol.' };
      }
      var length = 20 + body.length;
      var seq = [0x80, 0x00, 0x00, 0x03];
      var hdr = [(age >> 8) & 255, age & 255, 0x02, st.type]
        .concat(lsid, [10, 0, 0, 1], seq, [0, 0], [(length >> 8) & 255, length & 255]);
      var lsa = hdr.concat(body);
      // المجموع الاختباري: Fletcher على الـ LSA ما عدا الـ Age
      var sum = LAB.checksum(lsa.slice(2));
      lsa[16] = (sum >> 8) & 255; lsa[17] = sum & 255;

      wire.set({ bytes: lsa, fields: [
        { key: 'age', name: { ar: 'LS Age', en: 'LS age' }, bit: 0, bits: 16,
          meaning: { ar: age + ' ثانية — عند ٣٦٠٠ بيتجدّد، وعند MaxAge (٣٦٠٠) بيتشال من الجدول.', en: age + ' seconds — refreshed at 3600, and flushed from the database at MaxAge (3600).' }, rfc: 'RFC 2328 §A.4.1' },
        { key: 'opt', name: { ar: 'Options', en: 'Options' }, bit: 16, bits: 8,
          meaning: { ar: '0x02 = E: الراوتر ده بيفهم external LSAs.', en: '0x02 = E: this router understands external LSAs.' }, rfc: 'RFC 2328 §A.2' },
        { key: 'type', name: { ar: 'LS Type', en: 'LS type' }, bit: 24, bits: 8,
          meaning: { ar: st.type + ' = ' + api.pick(NAMES[st.type]) + '.', en: st.type + ' = ' + NAMES[st.type].en + '.' }, rfc: 'RFC 2328 §12.1.1' },
        { key: 'lsid', name: { ar: 'Link State ID', en: 'Link State ID' }, bit: 32, bits: 32,
          meaning: {
            ar: st.type === 1 ? '10.0.0.1 = Router ID صاحب الـ LSA.'
              : st.type === 2 ? '10.0.0.1 = عنوان واجهة الـ DR (مش الشبكة).'
              : st.type === 3 ? '192.168.20.0 = عنوان الشبكة الملخّصة.'
              : '0.0.0.0 = المسار الافتراضي.',
            en: st.type === 1 ? '10.0.0.1 = the Router ID of the originator.'
              : st.type === 2 ? '10.0.0.1 = the DR’s interface address (not the network).'
              : st.type === 3 ? '192.168.20.0 = the summarised network address.'
              : '0.0.0.0 = the default route.'
          }, rfc: 'RFC 2328 §12.1.1' },
        { key: 'adv', name: { ar: 'Advertising Router', en: 'Advertising router' }, bit: 64, bits: 32,
          meaning: { ar: '10.0.0.1 — مين أنشأ الـ LSA. مع النوع والـ LSID بيكوّنوا المفتاح الفريد.', en: '10.0.0.1 — who created it. With the type and the LSID it forms the unique key.' }, rfc: 'RFC 2328 §12.1.1' },
        { key: 'seq', name: { ar: 'LS Sequence', en: 'LS sequence' }, bit: 96, bits: 32,
          meaning: { ar: '0x80000003 — بيزيد مع كل تحديث؛ الرقم الأكبر أحدث. 0x80000001 هو البداية.', en: '0x80000003 — increases with each update; the larger number is newer. 0x80000001 is the start.' }, rfc: 'RFC 2328 §12.1.6' },
        { key: 'sum', name: { ar: 'LS Checksum', en: 'LS checksum' }, bit: 128, bits: 16,
          meaning: { ar: '0x' + LAB.hx(sum, 4) + ' — على الـ LSA كله ما عدا الـ Age (لأنه بيتغيّر).', en: '0x' + LAB.hx(sum, 4) + ' — over the whole LSA except the age (which changes).' }, rfc: 'RFC 2328 §12.1.7' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 144, bits: 16,
          meaning: { ar: length + ' بايت = ٢٠ رأس + ' + body.length + ' جسم.', en: length + ' bytes = a 20-byte header plus ' + body.length + '.' }, rfc: 'RFC 2328 §A.4.1' },
        { key: 'body', name: { ar: 'جسم الـ LSA', en: 'LSA body' }, bit: 160, bits: body.length * 8,
          meaning: meaning, rfc: 'RFC 2328 §12.4' }
      ], bitWords: 4,
        title: { ar: 'LSA type ' + st.type + ' — ' + lsa.length + ' بايت', en: 'LSA type ' + st.type + ' — ' + lsa.length + ' bytes' } });

      mType.set(api.pick(NAMES[st.type]));
      mSize.set(String(lsa.length));
      mSeq.set('0x80000003');
      mAge.set(String(age));
      tbl.set([
        { cells: ['1 Router', api.t('كل راوتر', 'every router'), api.t('Router ID', 'Router ID'), api.t('وصلات الراوتر وتكلفتها', 'the router’s links and costs')], on: st.type === 1 },
        { cells: ['2 Network', 'DR', api.t('عنوان DR', 'DR address'), api.t('الشبكة المشتركة وجيرانها', 'the shared network and its routers')], on: st.type === 2 },
        { cells: ['3 Summary', 'ABR', api.t('عنوان الشبكة', 'network address'), api.t('تلخيص منطقة لمنطقة', 'one area summarised into another')], on: st.type === 3 },
        { cells: ['5 External', 'ASBR', api.t('عنوان الشبكة', 'network address'), api.t('شبكة من بروتوكول تاني', 'a network from another protocol')], on: st.type === 5 }
      ]);
      log.clear();
      log.add(api.t('LSA نوع ' + st.type + ' · LSID ' + lsid.join('.') + ' · من 10.0.0.1 · ' + lsa.length + ' بايت', 'LSA type ' + st.type + ' · LSID ' + lsid.join('.') + ' · from 10.0.0.1 · ' + lsa.length + ' bytes'), 'send');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> OSPF مش بيسلّم مسارات — بيسلّم وصف للوصلات، وكل راوتر بيحسب بنفسه. عشان كده كل LSA ليه تسلسل وعمر ومجموع اختباري: عشان الجدول يفضل متزامن على كل الأجهزة، وأي LSA قديم يتشال بدل ما يفضل يدور.',
      '<b>Takeaway:</b> OSPF does not hand out routes — it hands out descriptions of links, and every router computes for itself. That is why each LSA carries a sequence, an age and a checksum: so the database stays identical everywhere and stale LSAs get flushed instead of circulating.'));
  }
});
