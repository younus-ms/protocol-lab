// ==========================================================================
// المحطة ٤٢ — امتدادات ESMTP (RFC 5321 §4.1.1.1, RFC 1869)
// EHLO مش مجرد تحية: هو إعلان قدرات. كل امتداد بيتعلن في رد EHLO،
// والعميل ما يستخدمهوش إلا لو اتعلن — ودي طريقة تمديد بروتوكول من غير نسخة جديدة.
// ==========================================================================
LAB.define({
  num: 42, id: 'esmtp', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 12h10M4 17h13"/><path d="M17 10l3 2-3 2"/></svg>',
  title: { ar: 'ESMTP: الامتدادات اللي بتتعلن', en: 'ESMTP: the extensions that announce themselves' },
  subtitle: { ar: 'ESMTP · EHLO والتفاوض', en: 'ESMTP · EHLO and negotiation' },
  card: {
    ar: 'السيرفر بيعلن قدراته في رد EHLO، والعميل بيستخدم اللي يفهمه بس — كده البروتوكول بيتمدّد من غير كسر.',
    en: 'The server announces its abilities in the EHLO reply, and the client uses only what it understands — that is how a protocol grows without breaking.'
  },
  fact: {
    ar: 'RFC 1869 عرّف EHLO بدل HELO: رد EHLO عبارة عن سطور متعددة، كل سطر بيبدأ بـ 250- (شرطة) ما عدا الأخير بيبدأ بـ 250 (مسافة). أول سطر اسم النطاق، وبعده كل سطر كلمة مفتاحية ومعاملات اختيارية. أهم الامتدادات: SIZE (RFC 1870) بتقول أقصى حجم رسالة، والعميل يعلن حجمه في MAIL FROM SIZE=n عشان السيرفر يرفض بدري؛ 8BITMIME (RFC 6152) بتسمح ببايتات ٨ بت في الجسم مع BODY=8BITMIME؛ PIPELINING (RFC 2920) بتسمح للعميل يبعت مجموعة أوامر مرة واحدة من غير ما يستنى كل رد — الفايدة رحلة RTT لكل أمر؛ STARTTLS (RFC 3207) بتحوّل الاتصال لـ TLS على نفس البورت، وبعدها لازم EHLO تاني؛ SMTPUTF8 (RFC 6531) بتسمح بعناوين فيها حروف غير ASCII؛ CHUNKING/BDAT (RFC 3030) بديل لـ DATA بيبعت الرسالة في أجزاء بطول مقدّم؛ DSN (RFC 3461) لإشعارات التسليم. أي امتداد ما اتعلنش ممنوع يُستخدم، والرد 500 أو 502 معناه "الأمر مش معروف" — فالعميل بيرجع لـ HELO لو EHLO فشل.',
    en: 'RFC 1869 defined EHLO in place of HELO: the EHLO reply is multi-line, every line starting with 250- (hyphen) except the last, which starts with 250 (space). The first line is the domain name, and each line after is a keyword with optional parameters. The extensions that matter: SIZE (RFC 1870) states the maximum message size, and the client declares its own in MAIL FROM SIZE=n so the server can refuse early; 8BITMIME (RFC 6152) allows 8-bit bytes in the body with BODY=8BITMIME; PIPELINING (RFC 2920) lets the client send a batch of commands at once without waiting for each reply — a round trip saved per command; STARTTLS (RFC 3207) upgrades the connection to TLS on the same port, after which EHLO must be sent again; SMTPUTF8 (RFC 6531) allows non-ASCII characters in addresses; CHUNKING/BDAT (RFC 3030) replaces DATA with length-prefixed chunks; DSN (RFC 3461) covers delivery notifications. An extension that was not announced must not be used, and a 500 or 502 reply means the command is unknown — which is why a client falls back to HELO when EHLO fails.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل «PIPELINING» وشوف عدد الرحلات بيزيد: كل أمر محتاج رد قبل اللي بعده. بعد كده شغّل STARTTLS وشوف EHLO بتتعاد بعد الترقية — لأن القدرات بتتغيّر بعد التشفير.',
    en: '<b>Try this:</b> turn “PIPELINING” off and watch the round-trip count rise: every command needs its reply before the next. Then turn on STARTTLS and see EHLO sent again after the upgrade — the capabilities change once the link is encrypted.'
  },
  rfcLabel: 'RFC 1869',
  sourceLabel: 'RFC 1869 (ESMTP), RFC 5321 §4.1.1.1 (EHLO), RFC 1870 (SIZE), RFC 2920 (PIPELINING), RFC 3207 (STARTTLS), RFC 6152 (8BITMIME)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc1869.html',

  init: function (api) {
    var st = { pipeline: true, tls: false, eightbit: true };

    var wireBody = api.card('wire', { ar: 'رد EHLO على السلك', en: 'The EHLO reply on the wire' }, 'RFC 5321 §4.1.1.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'التفاوض والرحلات', en: 'Negotiation and round trips' }, 'RFC 2920');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'قدرات متاحة', en: 'Available capabilities' }, '');
    var log = LAB.log(logBody);

    var mExt = api.metric({ label: { ar: 'امتدادات', en: 'Extensions' } });
    var mRtt = api.metric({ label: { ar: 'رحلات', en: 'Round trips' } });
    var mMax = api.metric({ label: { ar: 'أقصى حجم', en: 'Max size' }, unit: 'B' });
    var mTls = api.metric({ label: { ar: 'مشفّر', en: 'Encrypted' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'PIPELINING', en: 'PIPELINING' }, value: true,
      onLabel: { ar: 'معلن', en: 'announced' }, offLabel: { ar: 'غير معلن', en: 'absent' },
      onchange: function (v) { st.pipeline = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'STARTTLS', en: 'STARTTLS' }, value: false,
      onLabel: { ar: 'معلن', en: 'announced' }, offLabel: { ar: 'غير معلن', en: 'absent' },
      onchange: function (v) { st.tls = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: '8BITMIME', en: '8BITMIME' }, value: true,
      onLabel: { ar: 'معلن', en: 'announced' }, offLabel: { ar: 'غير معلن', en: 'absent' },
      onchange: function (v) { st.eightbit = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'اعمل المعاملة', en: 'Run the transaction' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    function build() {
      var lines = ['mail.example.com', 'SIZE 35882577', 'ENHANCEDSTATUSCODES', '8BITMIME', 'SMTPUTF8', 'CHUNKING', 'PIPELINING', 'STARTTLS'];
      var chosen = ['mail.example.com', 'SIZE 35882577', 'ENHANCEDSTATUSCODES'];
      if (st.eightbit) chosen.push('8BITMIME');
      chosen.push('SMTPUTF8', 'CHUNKING');
      if (st.pipeline) chosen.push('PIPELINING');
      if (st.tls) chosen.push('STARTTLS');
      // بناء الرد: كل سطر 250- ما عدا الأخير 250 مسافة
      var bytes = [], offsets = [];
      chosen.forEach(function (l, i) {
        offsets.push(bytes.length);
        var prefix = '250' + (i === chosen.length - 1 ? ' ' : '-');
        var s = prefix + l;
        for (var k = 0; k < s.length; k++) bytes.push(s.charCodeAt(k) & 127);
        bytes.push(13, 10);
      });
      var fields = chosen.map(function (l, i) {
        var len = ('250' + (i === chosen.length - 1 ? ' ' : '-') + l).length + 2;
        return {
          key: 'l' + i, name: { ar: i === 0 ? 'اسم النطاق' : l.split(' ')[0], en: i === 0 ? 'Domain' : l.split(' ')[0] },
          bit: offsets[i] * 8, bits: len * 8,
          meaning: {
            ar: i === 0 ? 'أول سطر: اسم نطاق السيرفر.' : 'امتداد معلن: ' + l + (i === chosen.length - 1 ? ' (السطر الأخير بيبدأ بـ 250 مسافة).' : ' (بيبدأ بـ 250 شرطة: في سطور بعده).'),
            en: i === 0 ? 'First line: the server’s domain.' : 'Announced extension: ' + l + (i === chosen.length - 1 ? ' (the last line starts with 250 and a space).' : ' (starts with 250 and a hyphen: more lines follow).')
          },
          rfc: 'RFC 5321 §4.1.1.1'
        };
      });
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: '250 رد EHLO — ' + bytes.length + ' بايت', en: '250 EHLO reply — ' + bytes.length + ' bytes' } });
      mExt.set(String(chosen.length - 1));
      mMax.set('35882577');
      mTls.set(st.tls ? api.t('اختياري', 'optional') : api.t('لأ', 'no'));
      mRtt.set(st.pipeline ? '1' : '6');
      log.clear();
      chosen.slice(1).forEach(function (l) { log.add(l, 'ok'); });
      if (!st.pipeline) log.add(api.t('بلا PIPELINING: كل أمر لازم يستنى رده.', 'Without PIPELINING: every command waits for its reply.'), 'warn');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'c', to: 's', label: { ar: 'EHLO', en: 'EHLO' } });
      seq.add({ from: 's', to: 'c', label: { ar: '250-… (قائمة القدرات)', en: '250-… (capability list)' }, dashed: true });
      if (st.tls) {
        seq.add({ from: 'c', to: 's', label: { ar: 'STARTTLS', en: 'STARTTLS' } });
        seq.add({ from: 's', to: 'c', label: { ar: '220 Ready to start TLS', en: '220 Ready to start TLS' }, dashed: true });
        seq.add({ from: 'c', to: 's', label: { ar: '[مصافحة TLS]', en: '[TLS handshake]' } });
        seq.add({ from: 'c', to: 's', label: { ar: 'EHLO تاني — القدرات بقت مشفّرة', en: 'EHLO again — capabilities now encrypted' } });
      }
      if (st.pipeline) {
        seq.add({ from: 'c', to: 's', label: { ar: 'MAIL + RCPT + RCPT + DATA دفعة واحدة', en: 'MAIL + RCPT + RCPT + DATA in one batch' } });
        seq.add({ from: 's', to: 'c', label: { ar: '250 / 250 / 250 / 354 — بالترتيب', en: '250 / 250 / 250 / 354 — in order' }, dashed: true });
        mRtt.set('2');
      } else {
        ['MAIL FROM', 'RCPT TO', 'RCPT TO', 'DATA'].forEach(function (c) {
          seq.add({ from: 'c', to: 's', label: { ar: c, en: c } });
          seq.add({ from: 's', to: 'c', label: { ar: '250', en: '250' }, dashed: true });
        });
        mRtt.set('9');
      }
      log.add(api.t('المعاملة خلصت — عدد الرحلات: ' + (st.pipeline ? 2 : 9), 'Transaction done — round trips: ' + (st.pipeline ? 2 : 9)), st.pipeline ? 'ok' : 'warn');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ESMTP حلّ مشكلة تمديد بروتوكول قديم من غير نسخة جديدة: القدرات بتتعلن وقت الاتصال، والعميل يستخدم اللي يفهمه بس. وPIPELINING لوحدها بتوفّر رحلة لكل أمر — وده اللي بيخلي إرسال رسالة بعشر مستلمين سريع بدل ما يبقى عشر رحلات.',
      '<b>Takeaway:</b> ESMTP solved extending an old protocol without a new version: capabilities are announced at connect time and the client uses only what it understands. PIPELINING alone saves a round trip per command — which is what makes sending to ten recipients fast instead of ten round trips.'));
  }
});
