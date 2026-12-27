// ==========================================================================
// المحطة ١٤ — تدفقات QUIC والتحكم في التدفّق (RFC 9000 §2، §4)
// التدفق هو الوحدة اللي التطبيق بيقرأ منها، ومعرّفه مش عشوائي: بيتين في آخر
// الرقم بيقولوا مين بدأه وهل هو اتجاه واحد ولا اتجاهين.
// ==========================================================================
LAB.define({
  num: 14, id: 'quic-streams', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h7a3 3 0 0 1 3 3v4a3 3 0 0 0 3 3h3"/><path d="M4 17h4"/></svg>',
  title: { ar: 'تدفقات QUIC: رقم التدفق بيقول كل حاجة', en: 'QUIC streams: the stream ID says it all' },
  subtitle: { ar: 'QUIC · التدفقات', en: 'QUIC · streams' },
  card: {
    ar: 'مفيش ترتيب بين التدفقات: ضياع رزمة في تدفق مش بيوقف الباقي. وكل تدفق ليه رصيد مستقل، وفوقهم رصيد للاتصال كله.',
    en: 'No ordering across streams: a lost packet in one stream does not stall the others. Each stream has its own credit, with connection-wide credit above it.'
  },
  fact: {
    ar: 'معرّف التدفق رقم عشري بيتقرأ من آخر بتين: البتة ٠ = مين بدأ التدفق (٠ عميل، ١ سيرفر)، والبتة ١ = النوع (٠ اتجاهين، ١ اتجاه واحد). يعني ٠ = أول تدفق اتجاهين من العميل، و١ = أول تدفق اتجاه واحد من العميل، و٢ = أول اتجاهين من السيرفر، و٣ = أول اتجاه واحد من السيرفر. الترقيم بالخطوات ٤ عشان كل نوع ليه مساحة مستقلة. التحكم في التدفّق على مستويين: الاتصال كله (MAX_DATA) والتدفق الواحد (MAX_STREAM_DATA)، والمستقبِل بيبعت تحديثات بالرصيد الجديد، والمُرسِل لما يرصيده يخلص بيبعت إطار STREAM_DATA_BLOCKED. الفرق عن TCP إن الفقدان في تدفق مش بيقفل باقي التدفقات — ده اللي بيحل مشكلة حجز الرأس (head-of-line blocking) اللي كانت في HTTP/2 فوق TCP.',
    en: 'A stream ID is a decimal number whose last two bits carry the meaning: bit 0 is the initiator (0 client, 1 server), bit 1 is the direction (0 bidirectional, 1 unidirectional). So 0 is the first client bidirectional stream, 1 the first client unidirectional, 2 the first server bidirectional, 3 the first server unidirectional, and the numbering steps by four so each kind has its own space. Flow control has two levels: the connection (MAX_DATA) and each stream (MAX_STREAM_DATA). The receiver sends updated credit, and a sender that runs out sends a STREAM_DATA_BLOCKED frame. The difference from TCP: loss in one stream does not stall the others, which is what removes the head-of-line blocking HTTP/2 suffered over TCP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ابعت على التدفق ٤ لحد ما الرصيد يخلص — المُرسِل بيقف ويبعت BLOCKED. بعدها زوّد الرصيد من ناحية المستقبِل وشوف الإرسال بيرجع. وبص على الجدول: كل رقم ليه معنى محدد، مفيش أرقام عشوائية.',
    en: '<b>Try this:</b> send on stream 4 until its credit runs out: the sender stops and sends BLOCKED. Then raise the credit on the receiver side and watch sending resume. Look at the table: every number has a fixed meaning, none are arbitrary.'
  },
  rfcLabel: 'RFC 9000 §2 · §4',
  sourceLabel: 'RFC 9000 §2 (streams), §4 (flow control), §19.8 (STREAM frame)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9000.html#section-4',

  init: function (api) {
    var st = { streamId: 4, connMax: 65536, streamMax: 16384, connUsed: 0, streamUsed: 0, offset: 0 };
    var body = api.card('wire', { ar: 'إطار STREAM على السلك', en: 'The STREAM frame on the wire' }, 'RFC 9000 §19.8');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 1 });

    var tblBody = api.card('stage', { ar: 'فك رقم التدفق', en: 'Decoding a stream ID' }, 'RFC 9000 §2.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'المعرّف', en: 'ID' }, { ar: 'البداية', en: 'Initiator' }, { ar: 'النوع', en: 'Direction' }, { ar: 'الترتيب', en: 'Index' }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCredit = api.metric({ label: { ar: 'رصيد التدفق', en: 'Stream credit' }, unit: 'B' });
    var mConn = api.metric({ label: { ar: 'رصيد الاتصال', en: 'Connection credit' }, unit: 'B' });
    var mOff = api.metric({ label: { ar: 'الإزاحة', en: 'Offset' }, unit: 'B' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });

    api.ui.slider(api.panel, { label: { ar: 'معرّف التدفق', en: 'Stream ID' }, min: 0, max: 15, value: 4, oninput: function (v) { st.streamId = v; update(); } });
    api.ui.button(api.panel, { label: { ar: 'ابعت ٤ كيلو', en: 'Send 4 KB' }, onclick: function () { send(4096); } });
    api.ui.button(api.panel, { label: { ar: 'المستقبِل يزوّد الرصيد ٤ كيلو', en: 'Receiver grants 4 KB' }, kind: 'alt', onclick: function () { st.streamMax += 4096; log.add('MAX_STREAM_DATA stream=' + st.streamId + ' max=' + LAB.fmt(st.streamMax), 'recv'); update(); } });
    api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { st.connUsed = 0; st.streamUsed = 0; st.offset = 0; st.streamMax = 16384; log.clear(); update(); } });

    function decode(id) {
      return {
        initiator: (id & 1) ? api.t('السيرفر', 'server') : api.t('العميل', 'client'),
        dir: (id & 2) ? api.t('اتجاه واحد', 'unidirectional') : api.t('اتجاهين', 'bidirectional'),
        index: id >> 2
      };
    }

    function send(n) {
      var d = decode(st.streamId);
      var room = Math.min(st.streamMax - st.streamUsed, st.connMax - st.connUsed);
      var can = Math.min(n, Math.max(0, room));
      if (can <= 0) {
        log.add('STREAM_DATA_BLOCKED stream=' + st.streamId + ' (credit exhausted)', 'warn');
        mState.set('blocked');
        return;
      }
      st.streamUsed += can; st.connUsed += can;
      var frame = buildStreamFrame(can);
      wire.set({ bytes: frame, fields: streamFields(can), bitWords: 1,
        title: { ar: 'STREAM id=' + st.streamId + '، ' + can + ' بايت، إزاحة ' + LAB.fmt(st.offset), en: 'STREAM id=' + st.streamId + ', ' + can + ' bytes, offset ' + LAB.fmt(st.offset) } });
      log.add('STREAM id=' + st.streamId + ' off=' + LAB.fmt(st.offset) + ' len=' + LAB.fmt(can) + ' fin=0', 'send');
      st.offset += can;
      mState.set(room - can > 0 ? 'sending' : 'credit exhausted');
      update(true);
    }

    // إطار STREAM: نوع 0x0A = OFF+LEN، ثم معرّف التدفق (varint)، الإزاحة (varint)، الطول (varint)
    function buildStreamFrame(len) {
      var b = [0x0a];
      b = b.concat(varint(st.streamId));
      b = b.concat(varint(st.offset, true));
      b = b.concat(varint(len));
      for (var i = 0; i < Math.min(len, 12); i++) b.push(0x61 + (i % 26));
      return b;
    }
    // ترميز varint في QUIC (RFC 9000 §16): أول بتين بيحددوا الطول.
    function varint(v, forceTwo) {
      if (v < 64 && !forceTwo) return [v];
      if (v < 16384) return [0x40 | (v >> 8), v & 255];
      return [0x80 | ((v >> 24) & 63), (v >> 16) & 255, (v >> 8) & 255, v & 255];
    }
    function streamFields(len) {
      var off = 8 + varint(st.streamId).length * 8 + varint(st.offset, true).length * 8 + varint(len).length * 8;
      return [
        { key: 'type', name: { ar: 'نوع الإطار', en: 'Frame type' }, bit: 0, bits: 8, meaning: { ar: '0x0A = STREAM مع OFF وLEN (بدون FIN).', en: '0x0A = STREAM with OFF and LEN, no FIN.' }, rfc: 'RFC 9000 §19.8' },
        { key: 'sid', name: { ar: 'معرّف التدفق', en: 'Stream ID' }, bit: 8, bits: varint(st.streamId).length * 8, meaning: { ar: 'آخر بتين: البداية والنوع.', en: 'Last two bits: initiator and direction.' }, rfc: 'RFC 9000 §2.1' },
        { key: 'off', name: { ar: 'الإزاحة', en: 'Offset' }, bit: 8 + varint(st.streamId).length * 8, bits: varint(st.offset, true).length * 8, meaning: { ar: 'موضع أول بايت في التدفق — بيسمح بإعادة التجميع حتى مع وصول غير مرتب.', en: 'Position of the first byte in the stream, which allows reassembly out of order.' }, rfc: 'RFC 9000 §2.2' },
        { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 8 + varint(st.streamId).length * 8 + varint(st.offset, true).length * 8, bits: varint(len).length * 8, meaning: { ar: 'عدد بايتات البيانات.', en: 'Number of data bytes.' }, rfc: 'RFC 9000 §19.8' },
        { key: 'data', name: { ar: 'البيانات', en: 'Data' }, bit: off, bits: Math.min(len, 12) * 8, meaning: { ar: 'بايتات التطبيق (أول ١٢ بايت للعرض).', en: 'Application bytes (first 12 shown).' }, rfc: 'RFC 9000 §19.8' }
      ];
    }

    function update(skipWire) {
      var d = decode(st.streamId);
      var rows = [];
      for (var id = 0; id < 8; id++) {
        var x = decode(id);
        rows.push({ on: id === st.streamId, cells: [String(id), x.initiator, x.dir, String(x.index)] });
      }
      tbl.set(rows);
      mCredit.set(LAB.fmt(Math.max(0, st.streamMax - st.streamUsed)));
      mConn.set(LAB.fmt(Math.max(0, st.connMax - st.connUsed)));
      mOff.set(LAB.fmt(st.offset));
      if (!skipWire) {
        var frame = buildStreamFrame(0);
        wire.set({ bytes: frame, fields: streamFields(0), bitWords: 1,
          title: { ar: 'STREAM id=' + st.streamId + ' — اضغط «ابعت ٤ كيلو»', en: 'STREAM id=' + st.streamId + ' — press “Send 4 KB”' } });
        mState.set(st.streamMax - st.streamUsed > 0 ? 'ready' : 'blocked');
      }
    }
    update();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التدفق هو الوحدة اللي التطبيق شايفها، والنقل بيوصل الرزم بس. عشان كده ضياع رزمة في تدفق مش بيوقف باقي التدفقات — وده الفرق الجوهري عن HTTP/2 فوق TCP. والتحكم في التدفّق على مستويين عشان تدفق واحد ما يستهلكش رصيد الاتصال كله.',
      '<b>Takeaway:</b> The stream is what the application sees; the transport only moves packets. That is why loss in one stream does not stall the others, the essential difference from HTTP/2 over TCP. And flow control works at two levels so a single stream cannot eat the whole connection budget.'));
  }
});
