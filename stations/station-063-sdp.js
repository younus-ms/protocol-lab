// ==========================================================================
// المحطة ٦٣ — SDP: وصف الجلسة (RFC 8866)
// SDP مش بروتوكول نقل: ده نص وصفي بيقول إيه الكوديكات والعناوين والبورتات.
// العرض والرد (offer/answer) لازم يتفقوا، وإلا المكالمة ما بتحصلش.
// ==========================================================================
LAB.define({
  num: 63, id: 'sdp', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 4h14v16H5z"/><path d="M8 8h8M8 12h8M8 16h4"/></svg>',
  title: { ar: 'SDP: وصف الجلسة سطر سطر', en: 'SDP: the session described line by line' },
  subtitle: { ar: 'SDP · عرض ورد', en: 'SDP · offer and answer' },
  card: {
    ar: 'كل سطر حرف واحد وعلامة يساوي: v للنسخة، m للوسائط، a للخصائص — والترتيب مش اختياري.',
    en: 'Every line is one letter and an equals sign: v for version, m for media, a for attributes — and the order is not optional.'
  },
  fact: {
    ar: 'SDP (RFC 8866) نصّي بالكامل: كل سطر حرف واحد ثم "=" ثم القيمة، ونهاية السطر CRLF. الترتيب إلزامي: v= (النسخة، دايمًا ٠)، o= (المُنشئ والجلسة: username، sess-id، sess-version، nettype، addrtype، address)، s= (اسم الجلسة، ولو فاضي بيبقى "s=-")، c= (معلومات الاتصال: IN IP4 192.0.2.44)، t= (وقت البدء والتوقف، "0 0" = غير محدد)، ثم m= لكل وسيط: النوع (audio/video)، البورت، البروتوكول (RTP/AVP أو RTP/SAVP للتشفير)، وقائمة أرقام الحمولات (payload types). بعد كل m= بتيجي خصائص a=: rtpmap بيربط رقم الحمولة بكوديك (a=rtpmap:0 PCMU/8000 — رقم ٠ هو G.711 µ-law بمعدل ٨ كيلو)، fmtp بمعاملات إضافية، وsendrecv/sendonly/recvonly/inactive بتحدد الاتجاه. أرقام الحمولات الثابتة: ٠ = PCMU، ٨ = PCMA، ٩ = G722، ١٨ = G729، و٩٦+ ديناميكية (زي opus 111). العرض والرد (RFC 3264): المتصل بيبعت كل اللي بيقدر عليه، والمتصل بيه بيختار واحد لكل وسيط — والرد لازم يحتوي على الأقل على كوديك واحد من العرض، وإلا الوسيط بيتشال.',
    en: 'SDP (RFC 8866) is pure text: each line is one letter, an equals sign and a value, ending in CRLF. The order is mandatory: v= (version, always 0), o= (originator and session: username, sess-id, sess-version, nettype, addrtype, address), s= (session name, “s=-” when empty), c= (connection info: IN IP4 192.0.2.44), t= (start and stop time, “0 0” meaning unbounded), then m= per medium: the type (audio/video), the port, the protocol (RTP/AVP, or RTP/SAVP for encryption) and a list of payload type numbers. After each m= come a= attributes: rtpmap maps a payload number to a codec (a=rtpmap:0 PCMU/8000 — number 0 is G.711 µ-law at 8 kHz), fmtp adds parameters, and sendrecv/sendonly/recvonly/inactive set the direction. The static payload numbers: 0 = PCMU, 8 = PCMA, 9 = G722, 18 = G729, and 96+ are dynamic (opus is 111). Offer and answer (RFC 3264): the caller lists everything it can do and the callee picks one per medium — the answer must contain at least one codec from the offer, or that medium is dropped.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين العرض والرد وشوف الـ m= line بيقصر: الرد بيختار كوديك واحد. بعد كده اختار كوديك مش موجود في العرض وشوف الوسيط بيتشال من الرد — ده اللي بيخلي المكالمة تفشل بصمت.',
    en: '<b>Try this:</b> switch between offer and answer and watch the m= line shrink: the answer picks one codec. Then pick a codec that is not in the offer and watch the medium drop out of the answer — the way calls fail silently.'
  },
  rfcLabel: 'RFC 8866 §5',
  sourceLabel: 'RFC 8866 §5 (SDP grammar), §6 (attributes), RFC 3264 (offer/answer), RFC 3551 (payload types)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8866.html#section-5',

  init: function (api) {
    var st = { answer: false, codec: 0 };

    var wireBody = api.card('wire', { ar: 'جسم SDP على السلك', en: 'The SDP body on the wire' }, 'RFC 8866 §5');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'أرقام الحمولات', en: 'Payload types' }, 'RFC 3551');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'PT', en: 'PT' }, { ar: 'الكوديك', en: 'Codec' }, { ar: 'المعدل', en: 'Rate' }, { ar: 'البت', en: 'Bitrate' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mLines = api.metric({ label: { ar: 'سطور', en: 'Lines' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mMedia = api.metric({ label: { ar: 'وسائط', en: 'Media' } });
    var mCodec = api.metric({ label: { ar: 'الكوديك المختار', en: 'Chosen codec' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'العرض ولا الرد', en: 'Offer or answer' }, value: 'offer',
      options: [{ value: 'offer', label: { ar: 'عرض', en: 'offer' } },
                { value: 'answer', label: { ar: 'رد', en: 'answer' } }],
      onchange: function (v) { st.answer = v === 'answer'; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الكوديك', en: 'Codec' }, value: '0',
      options: [{ value: '0', label: { ar: 'PCMU 0', en: 'PCMU 0' } },
                { value: '8', label: { ar: 'PCMA 8', en: 'PCMA 8' } },
                { value: '18', label: { ar: 'G729 18', en: 'G729 18' } },
                { value: '111', label: { ar: 'opus 111', en: 'opus 111' } }],
      onchange: function (v) { st.codec = Number(v); build(); }
    });

    var CODECS = {
      0: { name: 'PCMU', rate: '8000', br: '64 kbps' },
      8: { name: 'PCMA', rate: '8000', br: '64 kbps' },
      18: { name: 'G729', rate: '8000', br: '8 kbps' },
      111: { name: 'opus', rate: '48000/2', br: '~24 kbps' }
    };

    function build() {
      var lines;
      if (!st.answer) {
        lines = [
          'v=0',
          'o=ahmed 2890844526 2890844526 IN IP4 192.0.2.44',
          's=-',
          'c=IN IP4 192.0.2.44',
          't=0 0',
          'm=audio 49170 RTP/AVP 0 8 18 111',
          'a=rtpmap:0 PCMU/8000',
          'a=rtpmap:8 PCMA/8000',
          'a=rtpmap:18 G729/8000',
          'a=rtpmap:111 opus/48000/2',
          'a=sendrecv'
        ];
      } else {
        var c = CODECS[st.codec];
        lines = [
          'v=0',
          'o=sara 2890844530 2890844530 IN IP4 192.0.2.77',
          's=-',
          'c=IN IP4 192.0.2.77',
          't=0 0',
          'm=audio 50000 RTP/AVP ' + st.codec,
          'a=rtpmap:' + st.codec + ' ' + c.name + '/' + c.rate,
          'a=sendrecv'
        ];
      }
      var bytes = [], offs = [];
      lines.forEach(function (l) {
        offs.push(bytes.length);
        for (var i = 0; i < l.length; i++) bytes.push(l.charCodeAt(i) & 127);
        bytes.push(13, 10);
      });
      var fieldDefs = [
        { idx: 0, key: 'v', ar: 'النسخة', en: 'Version', meaning: { ar: 'v=0 دايمًا — مفيش نسخة تانية من SDP.', en: 'Always v=0 — there is no other SDP version.' }, rfc: 'RFC 8866 §5.1' },
        { idx: 1, key: 'o', ar: 'المُنشئ', en: 'Originator', meaning: { ar: 'اسم، معرّف جلسة، نسخة الجلسة، نوع الشبكة والعنوان — بيعرّف الجلسة بشكل فريد.', en: 'Name, session id, session version, network type and address — it identifies the session uniquely.' }, rfc: 'RFC 8866 §5.2' },
        { idx: 2, key: 's', ar: 'الاسم', en: 'Session name', meaning: { ar: 's=- يعني مفيش اسم (مش مسموح بسطر فاضي).', en: 's=- means no name (an empty line is not allowed).' }, rfc: 'RFC 8866 §5.3' },
        { idx: 3, key: 'c', ar: 'الاتصال', en: 'Connection', meaning: { ar: 'العنوان اللي هيتبعت عليه الوسائط.', en: 'The address the media will be sent to.' }, rfc: 'RFC 8866 §5.7' },
        { idx: 5, key: 'm', ar: 'الوسائط', en: 'Media', meaning: { ar: 'audio، البورت، البروتوكول، وأرقام الحمولات بالترتيب — الأولوية من الشمال.', en: 'audio, the port, the protocol, and payload numbers in order — preference runs left to right.' }, rfc: 'RFC 8866 §5.14' }
      ];
      var fields = fieldDefs.map(function (f) {
        return { key: f.key, name: { ar: f.ar, en: f.en }, bit: offs[f.idx] * 8, bits: (lines[f.idx].length + 2) * 8, meaning: f.meaning, rfc: f.rfc };
      });
      // سطر rtpmap للكوديك المختار
      var mapIdx = -1;
      lines.forEach(function (l, i) { if (l.indexOf('a=rtpmap:' + st.codec + ' ') === 0) mapIdx = i; });
      if (mapIdx >= 0) fields.push({ key: 'rtpmap', name: { ar: 'rtpmap', en: 'rtpmap' }, bit: offs[mapIdx] * 8, bits: (lines[mapIdx].length + 2) * 8, meaning: { ar: 'بيربط رقم الحمولة بالكوديك: ' + CODECS[st.codec].name + ' بمعدل ' + CODECS[st.codec].rate + '.', en: 'Ties the payload number to the codec: ' + CODECS[st.codec].name + ' at ' + CODECS[st.codec].rate + '.' }, rfc: 'RFC 8866 §6.6' });
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: (st.answer ? 'SDP answer' : 'SDP offer') + ' — ' + bytes.length + ' بايت', en: (st.answer ? 'SDP answer' : 'SDP offer') + ' — ' + bytes.length + ' bytes' } });

      mLines.set(String(lines.length));
      mSize.set(String(bytes.length));
      mMedia.set('1');
      mCodec.set(st.answer ? CODECS[st.codec].name : api.t('مفتوح', 'open'));
      tbl.set([
        { cells: ['0', 'PCMU (G.711 µ-law)', '8000', '64 kbps'], on: st.codec === 0 },
        { cells: ['8', 'PCMA (G.711 A-law)', '8000', '64 kbps'], on: st.codec === 8 },
        { cells: ['9', 'G722', '8000', '64 kbps'] },
        { cells: ['18', 'G729', '8000', '8 kbps'], on: st.codec === 18 },
        { cells: ['96–127', api.t('ديناميكية (opus 111…)', 'dynamic (opus 111…)'), '—', '—'], on: st.codec === 111 }
      ]);
      log.clear();
      log.add(api.t(st.answer ? 'الرد بيختار كوديك واحد بس، والبورت بتاعه.' : 'العرض بيسرد كل الكوديكات، والأولوية من الشمال.', st.answer ? 'The answer picks exactly one codec and its port.' : 'The offer lists every codec, preference left to right.'), 'send');
      if (st.answer && st.codec === 111) log.add(api.t('opus رقم ديناميكي (111) — لازم rtpmap يوضّحه، لأن الأرقام ٩٦+ مالهاش معنى ثابت.', 'opus is a dynamic number (111) — rtpmap must spell it out, because 96+ have no fixed meaning.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SDP مش بروتوكول — ده تفاوض نصّي: العرض بيسرد القدرات، والرد بيختار واحدة، والباقي بيتشال. وكل سطر حرف وترتيب، والأرقام ٩٦+ مالهاش معنى إلا اللي الـ rtpmap بيقولها. وأي كوديك مش في العرض = وسيط بيتشال في صمت.',
      '<b>Takeaway:</b> SDP is not a protocol — it is a textual negotiation: the offer lists capabilities, the answer picks one, and the rest is dropped. Every line is a letter and the order matters, and numbers 96+ mean nothing except what rtpmap says. Any codec missing from the offer means a medium disappears silently.'));
  }
});
