// ==========================================================================
// المحطة ٩٦ — NAT وNAPT (RFC 3022 §2)
// الراوتر بيغيّر عنوان المصدر وبورت المصدر، ويحتفظ بجدول يرجّع الرد صح.
// الـ checksum بيتحسب من جديد — لأن العنوان جزء منه.
// ==========================================================================
LAB.define({
  num: 96, id: 'nat', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 8h7l4 8h7"/><path d="M3 16h7l4-8h7"/></svg>',
  title: { ar: 'NAT: عنوان واحد لكذا جهاز', en: 'NAT: one address for many devices' },
  subtitle: { ar: 'NAPT · الترجمة والجدول', en: 'NAPT · translation and the table' },
  card: {
    ar: 'الراوتر بيبدّل عنوانك الخاص وبورتك بعنوانه هو وبورت عنده، ويسجّل الربط — والرد بيرجع صح من الجدول ده.',
    en: 'The router swaps your private address and port for its own address and a port it owns, records the binding, and the reply finds its way back from that table.'
  },
  fact: {
    ar: 'NAT (RFC 3022 §2) اتعمل عشان يحل مشكلة نقص عناوين IPv4، وبقى حجر أساس في كل شبكة بيت. NAPT (المعروف بـ NAT) بيترجم الاتنين: عنوان المصدر وبورت المصدر. الخطوات: (١) الجهاز 10.0.0.5:54321 بيبعت لـ 93.184.216.34:443. (٢) الراوتر بيختار بورت من برّه — مثلاً 203.0.113.7:40001 — ويسجّل الصف: (10.0.0.5, 54321, 93.184.216.34, 443) ↔ (203.0.113.7, 40001). (٣) بيغيّر عنوان المصدر وبورته، ويعيد حساب checksum الرأس (لأن العنوان جزء منه) وchecksum TCP (لأنه بيغطي pseudo-header فيه العنوان). (٤) الرد بيوصل على 203.0.113.7:40001، والراوتر بيدوّر في الجدول ويرجّعه لـ 10.0.0.5:54321 بنفس الطريقة. القيود الحقيقية: (أ) جهاز من برّه مش بيقدر يبدأ اتصال جوه — الحل port forwarding أو UPnP. (ب) البورتات محدودة: ٦٥٥٣٥ بورت لكل عنوان عام، فلو آلاف الأجهزة بتفتح اتصالات كتير الجدول بيتملى. (ج) البروتوكولات اللي بتحط عنوانها جوه الحمولة (FTP النشط، SIP، IPsec AH) بتحتاج ALG. (د) سلوك الجدول مش موحّد — RFC 4787 بيحدد الأنواع: mapping (endpoint-independent أو address-dependent) وfiltering. أغلب الراوترز المنزلية endpoint-independent mapping مع address-dependent filtering. وده سبب إن IPv6 اتعمل: عنوان لكل جهاز، ومفيش ترجمة.',
    en: 'NAT (RFC 3022 §2) was made to survive IPv4 address exhaustion and became a cornerstone of every home network. NAPT (what people call NAT) translates both the source address and the source port. The steps: (1) host 10.0.0.5:54321 sends to 93.184.216.34:443. (2) The router picks an outside port — say 203.0.113.7:40001 — and records the row (10.0.0.5, 54321, 93.184.216.34, 443) ↔ (203.0.113.7, 40001). (3) It rewrites the source address and port and recomputes the header checksum (the address is covered) and the TCP checksum (its pseudo-header holds the address). (4) The reply arrives at 203.0.113.7:40001, the router looks the table up and rewrites it back to 10.0.0.5:54321. The real limits: (a) a host outside cannot start a connection in — solved by port forwarding or UPnP. (b) Ports are finite: 65535 per public address, so thousands of hosts opening many connections fill the table. (c) Protocols that carry addresses inside the payload (active FTP, SIP, IPsec AH) need an ALG. (d) Table behaviour is not uniform — RFC 4787 defines the types: mapping (endpoint-independent or address-dependent) and filtering. Most home routers are endpoint-independent mapping with address-dependent filtering. This is why IPv6 exists: an address per device and no translation.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر بورت المصدر وشوف البورت العام والـ checksum بيتغيّروا. بعد كده بص على الجدول: كل اتصال له صف، وده اللي بيحدد مين بيرجع له الرد.',
    en: '<b>Try this:</b> change the source port and watch the public port and the checksum change. Then look at the table: one row per connection, and that row decides who gets the reply.'
  },
  rfcLabel: 'RFC 3022 §2.2',
  sourceLabel: 'RFC 3022 §2.2 (NAPT), §4.1 (translation), RFC 4787 §4 (mapping and filtering behaviour), RFC 1918 §3 (private addresses), RFC 5508 (NAT for ICMP)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3022.html#section-2.2',

  init: function (api) {
    var st = { sport: 54321, pub: 40001, proto: 6 };

    var wireBody = api.card('wire', { ar: 'الحزمة بعد الترجمة', en: 'The packet after translation' }, 'RFC 3022 §4.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'جدول NAT', en: 'The NAT table' }, 'RFC 3022 §3.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'داخلي', en: 'Inside' }, { ar: 'خارجي', en: 'Outside' }, { ar: 'الوجهة', en: 'Peer' }, { ar: 'الحالة', en: 'State' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSport = api.metric({ label: { ar: 'بورت داخلي', en: 'Inside port' } });
    var mPub = api.metric({ label: { ar: 'بورت عام', en: 'Public port' } });
    var mSum = api.metric({ label: { ar: 'IP checksum', en: 'IP checksum' } });
    var mLeft = api.metric({ label: { ar: 'بورتات متاحة', en: 'Ports left' } });

    api.ui.slider(api.panel, {
      label: { ar: 'بورت المصدر الداخلي', en: 'Inside source port' }, min: 1024, max: 65000, step: 1, value: 54321,
      oninput: function (v) { st.sport = v; st.pub = 40000 + (v % 1000); build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'البورت العام', en: 'Public port' }, min: 32768, max: 60999, step: 1, value: 40001,
      oninput: function (v) { st.pub = v; build(); }
    });

    function u16(v) { return [(v >> 8) & 255, v & 255]; }

    function build() {
      var total = 40;
      var h = [0x45, 0x00].concat(u16(total)).concat([0x1C, 0x46, 0x40, 0x00, 0x3F, st.proto]).concat(u16(0))
        .concat([203, 0, 113, 7]).concat([93, 184, 216, 34]);
      var sum = 0;
      for (var i = 0; i < h.length; i += 2) {
        sum += (h[i] << 8) | h[i + 1];
        if (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >>> 16);
      }
      var c = (~sum) & 0xFFFF;
      h[10] = (c >> 8) & 255; h[11] = c & 255;
      var tcp = u16(st.pub).concat(u16(443)).concat([0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00]);
      var bytes = h.concat(tcp);

      wire.set({ bytes: bytes, bitWords: 4,
        title: { ar: 'بعد NAT — ' + bytes.length + ' بايت', en: 'After NAT — ' + bytes.length + ' bytes' },
        fields: [
          { key: 'src', name: { ar: 'عنوان المصدر', en: 'Source address' }, bit: 96, bits: 32, value: '203.0.113.7', meaning: { ar: 'العنوان العام للراوتر بدل 10.0.0.5 — والإنترنت مش شايف غير ده.', en: 'The router public address instead of 10.0.0.5 — the internet never sees anything else.' }, rfc: 'RFC 3022 §4.1' },
          { key: 'sum', name: { ar: 'Header Checksum', en: 'Header checksum' }, bit: 80, bits: 16, value: '0x' + ('0000' + c.toString(16).toUpperCase()).slice(-4), meaning: { ar: 'اتحسب من جديد بعد تغيير العنوان — لو ما اتحسبش، الراوتر اللي بعده هيرمي الحزمة.', en: 'Recomputed after the address changed — skip this and the next router drops the packet.' }, rfc: 'RFC 791 §3.1' },
          { key: 'sport', name: { ar: 'بورت المصدر', en: 'Source port' }, bit: 160, bits: 16, value: String(st.pub), meaning: { ar: 'البورت العام اللي الراوتر اختاره — هو المفتاح اللي بيرجّع الرد للجهاز الصح.', en: 'The public port the router chose — it is the key that sends the reply back to the right host.' }, rfc: 'RFC 3022 §2.2' },
          { key: 'dport', name: { ar: 'بورت الوجهة', en: 'Destination port' }, bit: 176, bits: 16, value: '443', meaning: { ar: 'ما اتغيّرش — NAT بيلمس المصدر بس في الاتجاه ده.', en: 'Unchanged — NAT touches the source only in this direction.' }, rfc: 'RFC 3022 §2.2' },
          { key: 'seq', name: { ar: 'Sequence', en: 'Sequence' }, bit: 192, bits: 32, value: '1', meaning: { ar: 'زي ما هو — NAT مش بيعيد ترقيم TCP، بس بيعيد حساب الـ checksum بتاعه.', en: 'Unchanged — NAT does not renumber TCP, but it does recompute its checksum.' }, rfc: 'RFC 793 §3.1' }
        ] });

      tbl.set([
        { cells: ['10.0.0.5:' + st.sport, '203.0.113.7:' + st.pub, '93.184.216.34:443', 'ESTABLISHED'], on: true },
        { cells: ['10.0.0.6:51234', '203.0.113.7:40002', '93.184.216.34:443', 'ESTABLISHED'] },
        { cells: ['10.0.0.7:49152', '203.0.113.7:40003', '140.82.121.4:22', 'TIME_WAIT'] }
      ]);

      mSport.set(String(st.sport));
      mPub.set(String(st.pub));
      mSum.set('0x' + ('0000' + c.toString(16).toUpperCase()).slice(-4));
      mLeft.set('65535');

      log.clear();
      log.add(api.t('10.0.0.5:' + st.sport + ' → 203.0.113.7:' + st.pub + ' · الوجهة 93.184.216.34:443', '10.0.0.5:' + st.sport + ' → 203.0.113.7:' + st.pub + ' · peer 93.184.216.34:443'), 'send');
      log.add(api.t('checksum الرأس وTCP اتحسبوا من جديد — العنوان والبورت جزء من الاتنين.', 'The header and TCP checksums were recomputed — the address and port are covered by both.'), 'ok');
      log.add(api.t('جهاز من برّه مش هيقدر يبدأ اتصال على البورت ده إلا لو في port forwarding أو UPnP — ده أثر NAT الجانبي على أي خدمة داخلية.', 'A host outside cannot start a connection to that port without port forwarding or UPnP — the side effect NAT has on any internal service.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> NAT حلّ نقص العناوين بجدول ترجمة، لكنه كسر فكرة «الاتصال من أي طرف» وخلى العنوان معناه ضاع. IPv6 رجّع العنوان لكل جهاز، ورجّع معاه الاتصال المباشر.',
      '<b>Takeaway:</b> NAT solved address exhaustion with a translation table, but it broke the idea that either side can start a connection and blurred what an address means. IPv6 gave every device an address again, and with it direct connectivity.'));
  }
});
