// ==========================================================================
// المحطة ٨٦ — IPFIX: قوالب مش سجلات (RFC 7011)
// بدل ما كل حزمة تحمل أسماء الحقول، IPFIX بيبعت «قالب» مرة واحدة،
// وبعدها البيانات بتيجي كأرقام بس — وده اللي بيخلي التصدير سريع.
// ==========================================================================
LAB.define({
  num: 86, id: 'ipfix', category: 'telemetry',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h10v4H4zM4 14h16v4H4z"/><path d="M16 6h4"/></svg>',
  title: { ar: 'IPFIX: القالب مرة والبيانات كتير', en: 'IPFIX: the template once, the data many times' },
  subtitle: { ar: 'IPFIX · قوالب ومجموعات', en: 'IPFIX · templates and sets' },
  card: {
    ar: 'قالب واحد بيوصف ترتيب الحقول، وبعده كل سجل بيانات أرقام بس — من غير أسماء ولا OIDs.',
    en: 'One template describes the field order, then every data record is bare numbers — no names, no OIDs.'
  },
  fact: {
    ar: 'IPFIX (RFC 7011) بروتوكول تصدير معلومات التدفّق على SCTP/TCP/UDP بورت ٤٧٣٩. الرسالة: Header (Version = ١٠، Length، Export Time، Sequence Number، Observation Domain ID)، ثم Sets. كل Set: Set ID (١٦ بت) وLength، والمحتوى حسب النوع: Set ID = ٢ = Template Set، و٣ = Options Template Set، وأي رقم ≥ ٢٥٦ = Data Set مرتبط بالقالب اللي رقمه نفس الـ Set ID. القالب نفسه: Template ID (≥٢٥٦)، Field Count، ثم لكل حقل: Information Element ID (١٦ بت) وField Length (١٦ بت). أمثلة IEs: ١ octetDeltaCount، ٢ packetDeltaCount، ٤ protocolIdentifier، ٨ sourceIPv4Address، ١٢ destinationIPv4Address، ٧ sourceTransportPort، ١١ destinationTransportPort، ١٥٢ flowStartMilliseconds، ١٥٣ flowEndMilliseconds. الـ Enterprise bit في أعلى IE ID بيسمح بحقول خاصة بشركة (مع رقم المؤسسة). والفكرة: القالب بيتبعت مرة كل دقايق أو لما يتغيّر، وكل السجلات بعده أرقام متسلسلة بالترتيب — فحجم البيانات بينزل جدًا. NetFlow v9 (RFC 3954) هو الجد اللي IPFIX اتبني عليه: نفس فكرة القوالب، لكن IPFIX عيّرها وزوّد Options Templates وVariable-Length Encoding ودعم SCTP.',
    en: 'IPFIX (RFC 7011) exports flow information over SCTP/TCP/UDP on port 4739. The message: a header (version 10, length, export time, sequence number, observation domain id), then sets. Each set: a set id (16 bits) and a length, with contents by type: set id 2 is a template set, 3 an options template set, and any id ≥ 256 is a data set tied to the template of that id. The template itself: template id (≥256), field count, then per field an information element id (16 bits) and a field length (16 bits). Example IEs: 1 octetDeltaCount, 2 packetDeltaCount, 4 protocolIdentifier, 8 sourceIPv4Address, 12 destinationIPv4Address, 7 sourceTransportPort, 11 destinationTransportPort, 152 flowStartMilliseconds, 153 flowEndMilliseconds. The enterprise bit at the top of an IE id allows vendor-specific fields (with an enterprise number). The idea: the template goes once every few minutes or when it changes, and every record after it is just numbers in order — so the data volume drops sharply. NetFlow v9 (RFC 3954) is the ancestor IPFIX was built on: the same template idea, but IPFIX standardised it and added options templates, variable-length encoding and SCTP support.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين «قالب» و«بيانات» وشوف الفرق: القالب فيه أسماء وأطوال، والبيانات أرقام بس بنفس الترتيب. ده اللي بيخلي تصدير ملايين التدفّقات ممكن.',
    en: '<b>Try this:</b> switch between “template” and “data” and see the difference: the template carries names and lengths, the data is only numbers in that order. That is what makes exporting millions of flows possible.'
  },
  rfcLabel: 'RFC 7011 §3.1',
  sourceLabel: 'RFC 7011 §3.1 (message header), §3.2 (sets), §3.4 (templates), §4 (data records), RFC 3954 (NetFlow v9)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7011.html#section-3.1',

  init: function (api) {
    var st = { view: 'template' };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 7011 §3.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'حقول القالب', en: 'Template fields' }, 'RFC 7011 §3.2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'IE', en: 'IE' }, { ar: 'الاسم', en: 'Name' }, { ar: 'الطول', en: 'Length' }, { ar: 'القيمة', en: 'Value' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mSet = api.metric({ label: { ar: 'Set ID', en: 'Set id' } });
    var mFields = api.metric({ label: { ar: 'حقول', en: 'Fields' } });
    var mDomain = api.metric({ label: { ar: 'Domain', en: 'Domain' } });

    var FIELDS = [
      { id: 8, name: 'sourceIPv4Address', len: 4, val: '10.0.0.5' },
      { id: 12, name: 'destinationIPv4Address', len: 4, val: '93.184.216.34' },
      { id: 7, name: 'sourceTransportPort', len: 2, val: '51544' },
      { id: 11, name: 'destinationTransportPort', len: 2, val: '443' },
      { id: 4, name: 'protocolIdentifier', len: 1, val: '6' },
      { id: 2, name: 'packetDeltaCount', len: 8, val: '128' },
      { id: 1, name: 'octetDeltaCount', len: 8, val: '163840' }
    ];

    api.ui.segmented(api.panel, {
      label: { ar: 'اللي تشوفه', en: 'What you see' }, value: 'template',
      options: [{ value: 'template', label: { ar: 'Template', en: 'Template' } },
                { value: 'data', label: { ar: 'Data', en: 'Data' } }],
      onchange: function (v) { st.view = v; build(); }
    });

    function u16(v) { return [(v >> 8) & 255, v & 255]; }

    function build() {
      var setBody, setId, fields;
      if (st.view === 'template') {
        setId = 2;
        setBody = u16(256).concat(u16(FIELDS.length));
        FIELDS.forEach(function (f) { setBody = setBody.concat(u16(f.id), u16(f.len)); });
      } else {
        setId = 256;
        // سجلان: كل حقل بقيمته بالبايتات
        for (var rec = 0; rec < 2; rec++) {
          setBody = (setBody || []).concat([10, 0, 0, rec ? 6 : 5], [93, 184, 216, 34]);
          setBody = setBody.concat(u16(rec ? 51545 : 51544), u16(443), [6]);
          setBody = setBody.concat([0, 0, 0, 0, 0, 0, 0, rec ? 64 : 128]);
          setBody = setBody.concat([0, 0, 0, 0, 0, 0x02, 0x80, 0x00]);
        }
      }
      var set = u16(setId).concat(u16(setBody.length + 4), setBody);
      // رأس الرسالة: ١٦ بايت
      var header = u16(10).concat(u16(16 + set.length), [0x67, 0x6d, 0x2a, 0x00], [0x00, 0x00, 0x00, 0x2a], [0x00, 0x00, 0x00, 0x01]);
      var bytes = header.concat(set);

      fields = [
        { key: 'ver', name: { ar: 'Version', en: 'Version' }, bit: 0, bits: 16, meaning: { ar: '١٠ = IPFIX (و٩ = NetFlow v9).', en: '10 = IPFIX (9 = NetFlow v9).' }, rfc: 'RFC 7011 §3.1' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 16, bits: 16, meaning: { ar: bytes.length + ' بايت — الرسالة كلها.', en: bytes.length + ' bytes — the whole message.' }, rfc: 'RFC 7011 §3.1' },
        { key: 'time', name: { ar: 'Export Time', en: 'Export time' }, bit: 32, bits: 32, meaning: { ar: 'وقت التصدير بثواني Unix.', en: 'The export time in Unix seconds.' }, rfc: 'RFC 7011 §3.1' },
        { key: 'seq', name: { ar: 'Sequence Number', en: 'Sequence number' }, bit: 64, bits: 32, meaning: { ar: '٤٢ — عدد السجلات المُصدَّرة قبل كده؛ الفجوة = فقد.', en: '42 — records exported so far; a gap means loss.' }, rfc: 'RFC 7011 §3.1' },
        { key: 'domain', name: { ar: 'Observation Domain ID', en: 'Observation domain id' }, bit: 96, bits: 32, meaning: { ar: '١ — معرّف جهاز القياس (راوتر/مفتاح).', en: '1 — the exporter’s identifier (a router or switch).' }, rfc: 'RFC 7011 §3.1' },
        { key: 'setid', name: { ar: 'Set ID', en: 'Set id' }, bit: 128, bits: 16, meaning: { ar: setId + ' = ' + (setId === 2 ? 'Template Set (تعريف الحقول).' : 'Data Set مرتبط بالقالب ٢٥٦.'), en: setId + ' = ' + (setId === 2 ? 'template set (field definitions).' : 'data set tied to template 256.') }, rfc: 'RFC 7011 §3.3' },
        { key: 'set', name: { ar: 'محتوى الـ Set', en: 'Set contents' }, bit: 144, bits: setBody.length * 8, meaning: { ar: st.view === 'template' ? 'Template ID 256 + عدد الحقول + (IE، الطول) لكل حقل.' : 'سجلان: العناوين والبورتات والبروتوكول والعدّادات — أرقام بس.', en: st.view === 'template' ? 'Template id 256, the field count, then (IE, length) per field.' : 'Two records: addresses, ports, protocol and counters — numbers only.' }, rfc: 'RFC 7011 §3.4' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: (st.view === 'template' ? 'Template Set' : 'Data Set') + ' — ' + bytes.length + ' بايت', en: (st.view === 'template' ? 'Template set' : 'Data set') + ' — ' + bytes.length + ' bytes' } });

      if (st.view === 'template') {
        tbl.set(FIELDS.map(function (f, i) { return { cells: [String(f.id), f.name, String(f.len), '—'], on: i === 0 }; }));
      } else {
        tbl.set(FIELDS.map(function (f, i) { return { cells: [String(f.id), f.name, String(f.len), f.val], on: i === 0 }; }));
      }
      mSize.set(String(bytes.length));
      mSet.set(String(setId));
      mFields.set(String(FIELDS.length));
      mDomain.set('1');
      log.clear();
      log.add(api.t(st.view === 'template' ? 'القالب: ' + FIELDS.length + ' حقل بتعريفهم — بيتبعت مرة كل دقايق.' : 'البيانات: سجلان × ' + FIELDS.length + ' حقل — أرقام بس، من غير أي أسماء.', st.view === 'template' ? 'The template: ' + FIELDS.length + ' fields with their definitions — sent once every few minutes.' : 'The data: two records × ' + FIELDS.length + ' fields — numbers only, with no names at all.'), 'send');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> IPFIX حلّ مشكلة الحجم بفكرة واحدة: التعريف مرة والبيانات كتير. عشان كده سجل تدفّق ٢٠ بايت مش ٢٠٠ — والراوتر بيقدر يصدّر ملايين التدفّقات. والثمن إن المستقبِل لازم يحتفظ بالقالب، ولو ضاع القالب البيانات بتبقى أرقام بلا معنى.',
      '<b>Takeaway:</b> IPFIX solved volume with one idea: define once, send many times. That is why a flow record is 20 bytes rather than 200 — and why a router can export millions of flows. The cost is that the collector must keep the template, and a lost template turns the data into meaningless numbers.'));
  }
});
