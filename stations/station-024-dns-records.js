// ==========================================================================
// المحطة ٢٤ — أنواع سجلات DNS (RFC 1035، 3596، 2782، 6844)
// النوع هو رقم، وشكل البيانات بعده بيتغيّر حسب النوع. الحقل نفسه ثابت:
// اسم، نوع، صنف، TTL، طول البيانات، ثم البيانات.
// ==========================================================================
LAB.define({
  num: 24, id: 'dns-records', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 11h16M4 16h10"/><circle cx="18" cy="16" r="2.5"/></svg>',
  title: { ar: 'أنواع سجلات DNS: النوع بيحدد شكل البيانات', en: 'DNS record types: the type decides the data' },
  subtitle: { ar: 'DNS · السجلات', en: 'DNS · records' },
  card: {
    ar: 'A وAAAA عناوين، MX بريد، CNAME اسم بديل، TXT نص، SOA سلطة النطاق. الحقل ثابت والبيانات بتتغيّر.',
    en: 'A and AAAA are addresses, MX is mail, CNAME an alias, TXT text, SOA the zone authority. The field is fixed; the data changes.'
  },
  fact: {
    ar: 'سجل المورد (RFC 1035 §3.2) خمسة حقول: NAME (الاسم المالك)، TYPE (رقم ١٦ بت)، CLASS (١ = IN)، TTL (٣٢ بت بالثواني — أقصى مدة يُسمح فيها بالكاش)، RDLENGTH (طول البيانات)، RDATA (البيانات، وشكلها بيتحدد بالنوع). أهم الأنواع وأرقامها: A = ١ (٤ بايت عنوان IPv4)، NS = ٢ (اسم سيرفر أسماء)، CNAME = ٥ (اسم قانوني واحد)، SOA = ٦ (سجل السلطة: السيرفر الأصلي، بريد المسؤول، الرقم التسلسلي، تحديث، إعادة محاولة، انتهاء، TTL السلبي)، MX = ١٥ (أولوية ١٦ بت + اسم)، TXT = ١٦ (نص بطول)، AAAA = ٢٨ (١٦ بايت IPv6، RFC 3596)، SRV = ٣٣ (أولوية ووزن ومنفذ وهدف، RFC 2782)، CAA = ٢٥٧ (أي سلطة إصدار شهادات مسموحة، RFC 6844). ملاحظة عملية: CNAME ممنوع يتواجد مع أي نوع آخر في نفس الاسم — لأنه بيحوّل كل حاجة.',
    en: 'A resource record (RFC 1035 §3.2) has five fields: NAME (the owner), TYPE (16-bit number), CLASS (1 = IN), TTL (32 bits in seconds — the longest it may be cached), RDLENGTH (data length), RDATA (the data, whose shape depends on the type). The important types and their numbers: A = 1 (a 4-byte IPv4 address), NS = 2 (a name server), CNAME = 5 (one canonical name), SOA = 6 (zone authority: primary server, responsible mailbox, serial, refresh, retry, expire, negative TTL), MX = 15 (16-bit preference plus a name), TXT = 16 (length-prefixed strings), AAAA = 28 (16-byte IPv6, RFC 3596), SRV = 33 (priority, weight, port, target, RFC 2782), CAA = 257 (which certificate authorities may issue, RFC 6844). One practical rule: CNAME may not coexist with any other type at the same name, because it redirects everything.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> قارن A مع AAAA: نفس الشكل لكن ٤ بايت مقابل ١٦. بعدها بص على MX: أول حقلين أولوية ووزن، مش عنوان — عشان كده محتاج سجل A منفصل للاسم اللي جواه.',
    en: '<b>Try this:</b> compare A with AAAA: same shape, 4 bytes against 16. Then look at MX: the first field is a preference, not an address — which is why the name inside it needs its own A record.'
  },
  rfcLabel: 'RFC 1035 §3.2',
  sourceLabel: 'RFC 1035 §3.2–3.3; RFC 3596 (AAAA); RFC 2782 (SRV); RFC 6844 (CAA)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc1035.html#section-3.2',

  init: function (api) {
    var TYPES = [
      { id: 'a', num: 1, name: 'A', desc: { ar: 'عنوان IPv4', en: 'IPv4 address' }, rdata: [93, 184, 216, 34], fields: [{ ar: 'عنوان IPv4 (٤ بايت)', en: 'IPv4 address (4 bytes)' }] },
      { id: 'aaaa', num: 28, name: 'AAAA', desc: { ar: 'عنوان IPv6', en: 'IPv6 address' }, rdata: [0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46], fields: [{ ar: 'عنوان IPv6 (١٦ بايت)', en: 'IPv6 address (16 bytes)' }] },
      { id: 'mx', num: 15, name: 'MX', desc: { ar: 'سيرفر البريد', en: 'mail exchanger' }, rdata: [0x00, 0x0a, 0x04, 0x6d, 0x61, 0x69, 0x6c, 0xc0, 0x0c], fields: [{ ar: 'أولوية (١٦ بت)', en: 'preference (16 bits)' }, { ar: 'اسم السيرفر', en: 'exchange name' }] },
      { id: 'cname', num: 5, name: 'CNAME', desc: { ar: 'اسم قانوني بديل', en: 'canonical name' }, rdata: [0x03, 0x77, 0x77, 0x77, 0xc0, 0x0c], fields: [{ ar: 'الاسم الهدف (مضغوط)', en: 'target name (compressed)' }] },
      { id: 'txt', num: 16, name: 'TXT', desc: { ar: 'نص حر', en: 'free text' }, rdata: [0x0b].concat(Array.prototype.map.call('v=spf1 -all', function (c) { return c.charCodeAt(0); })), fields: [{ ar: 'طول النص (بايت)', en: 'string length' }, { ar: 'النص', en: 'the text' }] },
      { id: 'soa', num: 6, name: 'SOA', desc: { ar: 'سلطة النطاق', en: 'zone authority' }, rdata: [0x01, 0x61, 0xc0, 0x0c, 0x04, 0x68, 0x6f, 0x73, 0x74, 0xc0, 0x0c, 0x78, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x00, 0x03, 0x84, 0x00, 0x09, 0x3a, 0x80, 0x00, 0x00, 0x01, 0x2c], fields: [{ ar: 'السيرفر الأصلي', en: 'primary NS' }, { ar: 'بريد المسؤول', en: 'responsible mailbox' }, { ar: 'الرقم التسلسلي', en: 'serial' }, { ar: 'تحديث/إعادة/انتهاء/TTL سالب', en: 'refresh/retry/expire/negative TTL' }] },
      { id: 'ns', num: 2, name: 'NS', desc: { ar: 'سيرفر الأسماء', en: 'name server' }, rdata: [0x02, 0x6e, 0x73, 0x31, 0xc0, 0x0c], fields: [{ ar: 'اسم السيرفر', en: 'name server name' }] },
      { id: 'srv', num: 33, name: 'SRV', desc: { ar: 'خدمة ومنفذ', en: 'service and port' }, rdata: [0x00, 0x0a, 0x00, 0x05, 0x01, 0xbb, 0x04, 0x73, 0x69, 0x70, 0x73, 0xc0, 0x0c], fields: [{ ar: 'أولوية (١٦)', en: 'priority (16)' }, { ar: 'وزن (١٦)', en: 'weight (16)' }, { ar: 'منفذ (١٦)', en: 'port (16)' }, { ar: 'الهدف', en: 'target' }] },
      { id: 'caa', num: 257, name: 'CAA', desc: { ar: 'من يحق له إصدار شهادة', en: 'who may issue certificates' }, rdata: [0x00, 0x05, 0x69, 0x73, 0x73, 0x75, 0x65, 0x3b, 0x03, 0x63, 0x6f, 0x6d], fields: [{ ar: 'أعلام (٨)', en: 'flags (8)' }, { ar: 'وسم (طول + نص)', en: 'tag (length + text)' }, { ar: 'القيمة', en: 'value' }] }
    ];
    var st = { idx: 0, ttl: 3600 };

    var body = api.card('wire', { ar: 'سجل المورد على السلك', en: 'The resource record on the wire' }, 'RFC 1035 §3.2');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 2 });

    var tblBody = api.card('stage', { ar: 'كل الأنواع', en: 'All the types' }, '');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'النوع', en: 'Type' }, { ar: 'الرقم', en: 'Number' }, { ar: 'المعنى', en: 'Meaning' }, { ar: 'حجم البيانات', en: 'RDATA' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'رقم النوع', en: 'Type number' } });
    var mRdl = api.metric({ label: { ar: 'RDLENGTH', en: 'RDLENGTH' }, unit: 'B' });
    var mTtl = api.metric({ label: { ar: 'TTL', en: 'TTL' }, unit: 's' });
    var mTotal = api.metric({ label: { ar: 'حجم السجل', en: 'Record size' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع السجل', en: 'Record type' }, value: '0',
      options: TYPES.slice(0, 5).map(function (t, i) { return { value: String(i), label: { ar: t.name, en: t.name } }; }),
      onchange: function (v) { st.idx = Number(v); update(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'المزيد', en: 'More' }, value: '',
      options: TYPES.slice(5).map(function (t, i) { return { value: String(i + 5), label: { ar: t.name, en: t.name } }; }),
      onchange: function (v) { if (v !== '') { st.idx = Number(v); update(); } }
    });
    api.ui.slider(api.panel, { label: { ar: 'TTL', en: 'TTL' }, min: 0, max: 86400, step: 60, value: 3600, format: function (v) { return LAB.fmt(v) + ' s'; }, oninput: function (v) { st.ttl = v; update(); } });

    function update() {
      var t = TYPES[st.idx];
      // NAME كمؤشر لـ example.com (0xC00C)، ثم النوع والصنف والTTL وRDLENGTH والبيانات.
      var bytes = [0xc0, 0x0c, 0x00, t.num & 255, 0x00, 0x01,
        (st.ttl >> 24) & 255, (st.ttl >> 16) & 255, (st.ttl >> 8) & 255, st.ttl & 255,
        0x00, t.rdata.length].concat(t.rdata);
      // النوع ٢٥٧ أكبر من ٢٥٥ — بنكتبه ١٦ بت.
      if (t.num > 255) { bytes[2] = (t.num >> 8) & 255; bytes[3] = t.num & 255; }

      var fields = [
        { key: 'name', name: { ar: 'NAME', en: 'NAME' }, bit: 0, bits: 16, meaning: { ar: 'مؤشر 0xC00C لاسم example.com — بدل تكراره.', en: 'Pointer 0xC00C to example.com instead of repeating it.' }, rfc: 'RFC 1035 §4.1.4' },
        { key: 'type', name: { ar: 'TYPE', en: 'TYPE' }, bit: 16, bits: 16, meaning: { ar: t.name + ' = ' + t.num + ' — ' + api.pick(t.desc) + '.', en: t.name + ' = ' + t.num + ' — ' + api.pick(t.desc) + '.' }, rfc: 'RFC 1035 §3.2.2' },
        { key: 'class', name: { ar: 'CLASS', en: 'CLASS' }, bit: 32, bits: 16, meaning: { ar: '١ = IN (إنترنت).', en: '1 = IN (internet).' }, rfc: 'RFC 1035 §3.2.4' },
        { key: 'ttl', name: { ar: 'TTL', en: 'TTL' }, bit: 48, bits: 32, meaning: { ar: 'أقصى مدة يُسمح بالكاش فيها بالثواني. صفر = مش تتكاش.', en: 'Longest time this may be cached, in seconds. Zero means do not cache.' }, rfc: 'RFC 1035 §3.2.1' },
        { key: 'rdlen', name: { ar: 'RDLENGTH', en: 'RDLENGTH' }, bit: 80, bits: 16, meaning: { ar: 'طول RDATA بالبايت.', en: 'RDATA length in bytes.' }, rfc: 'RFC 1035 §3.2.1' },
        { key: 'rdata', name: { ar: 'RDATA (' + t.name + ')', en: 'RDATA (' + t.name + ')' }, bit: 96, bits: t.rdata.length * 8,
          meaning: { ar: t.fields.map(function (f) { return api.pick(f); }).join(' · '), en: t.fields.map(function (f) { return f.en; }).join(' · ') }, rfc: 'RFC 1035 §3.3' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 2,
        title: { ar: 'سجل ' + t.name + ' لـ example.com', en: t.name + ' record for example.com' } });

      tbl.set(TYPES.map(function (x, i) { return { on: i === st.idx, cells: [x.name, String(x.num), api.pick(x.desc), x.rdata.length + ' B'] }; }));
      mType.set(String(t.num)); mRdl.set(String(t.rdata.length));
      mTtl.set(LAB.fmt(st.ttl)); mTotal.set(String(bytes.length));
      log.add(t.name + ' = ' + t.num + ', RDLENGTH ' + t.rdata.length + ', TTL ' + st.ttl + ' → ' + bytes.length + ' B', 'recv');
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> سجل DNS ثابت الشكل ومتغيّر المحتوى: نفس الستة حقول، والبيانات بتتفسّر حسب النوع. اللي بيتغيّر مع النوع هو RDATA بس — عشان كده أي نظام بيكاش DNS لازم يعرف الأنواع، وأي نوع جديد لازم يوصف بدقة قبل ما ينتشر.',
      '<b>Takeaway:</b> A DNS record has a fixed shape and variable content: the same six fields, with the data interpreted by type. Only RDATA changes with the type, which is why any DNS cache must understand the types, and why a new type must be described precisely before it spreads.'));
  }
});
