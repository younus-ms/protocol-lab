// ==========================================================================
// المحطة ٥٠ — أمان SNMPv3 (RFC 3414, USM)
// v1 وv2c كانوا بيمشوا بكلمة "public" واضحة. v3 حلّ ده بمصادقة وتشفير
// وعدّاد وقت (engineBoots/engineTime) بيمنع إعادة إرسال أي رسالة قديمة.
// ==========================================================================
LAB.define({
  num: 50, id: 'snmp-v3', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6z"/><path d="M9 12l2 2 4-4"/></svg>',
  title: { ar: 'SNMPv3: مصادقة وتشفير وعدّاد', en: 'SNMPv3: authentication, encryption, a clock' },
  subtitle: { ar: 'SNMPv3 · USM', en: 'SNMPv3 · USM' },
  card: {
    ar: 'كل رسالة بتحمل معرّف محرّك وعدّاد وقت، والتوقيع بيتحسب على الرسالة كلها — فالرسالة القديمة ما ينفعش تتعاد.',
    en: 'Every message carries an engine id and a time counter, and the MAC covers the whole message — so an old message cannot be replayed.'
  },
  fact: {
    ar: 'USM (RFC 3414) هو نموذج الأمان في SNMPv3. الرسالة: SEQUENCE { version = 3، headerData (msgID، msgMaxSize، msgFlags (auth/privacy/reportable)، msgSecurityModel = 3)، securityParameters (USM: msgAuthoritativeEngineID، msgAuthoritativeEngineBoots، msgAuthoritativeEngineTime، msgUserName، msgAuthenticationParameters، msgPrivacyParameters)، scopedPDU }. المصادقة: HMAC-SHA-96 أو HMAC-MD5-96 — هاش كامل بيتقصّر لـ ١٢ بايت، وبيتحسب على الرسالة كلها بمفتاح المستخدم (authKey) بعد ما مجال المصادقة بيتصفّر. التشفير (اختياري): AES-128-CFB أو DES — والمفتاح privKey مشتق من كلمة السر. مفتاح المستخدم نفسه مشتق من كلمة السر بـ ١٠٤٨٥٧٦ بايت من هاش كلمة السر (key localization) مع engineID — يعني نفس كلمة السر بتدّي مفاتيح مختلفة على أجهزة مختلفة. حماية إعادة الإرسال: كل رسالة فيها engineBoots وengineTime، والجهاز بيقبل الرسالة لو الوقت في نطاق ١٥٠ ثانية من ساعته — ودي النافذة. الاكتشاف (discovery): العميل مش عارف engineID في الأول، فبيبعت رسالة بلا معرّف والجهاز بيرد بـ Report فيه الـ engineID وboots وtime. v3 كمان بيفصل بين "المستخدم" و"الصلاحية" (VACM): المستخدم له views مقصورة على أجزاء من الـ MIB.',
    en: 'USM (RFC 3414) is the security model in SNMPv3. The message: SEQUENCE { version = 3, headerData (msgID, msgMaxSize, msgFlags (auth/privacy/reportable), msgSecurityModel = 3), securityParameters (USM: msgAuthoritativeEngineID, msgAuthoritativeEngineBoots, msgAuthoritativeEngineTime, msgUserName, msgAuthenticationParameters, msgPrivacyParameters), scopedPDU }. Authentication: HMAC-SHA-96 or HMAC-MD5-96 — a full hash truncated to 12 bytes, computed over the whole message with the user’s authKey after the authentication field is zeroed. Encryption (optional): AES-128-CFB or DES, with a privKey derived from the password. The user key itself is derived from the password through 1048576 bytes of hashing (key localization) with the engineID — so the same password yields different keys on different devices. Replay protection: every message carries engineBoots and engineTime, and a device accepts it only within 150 seconds of its own clock — that is the window. Discovery: the client does not know the engineID at first, so it sends a message without one and the device answers with a Report carrying the engineID, boots and time. v3 also separates the user from the permission (VACM): a user gets views limited to parts of the MIB.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل «المصادقة» وشوف حقل التوقيع بيبقى أصفار والرسالة بتتقرا — ده بالظبط وضع noAuthNoPriv. بعد كده شغّل «التشفير» وشوف الـ PDU كله بيتحوّل بايتات شكلية، وأخيرًا حرّك عدّاد الوقت برّه نافذة ١٥٠ ثانية وشوف الجهاز بيرفض الرسالة.',
    en: '<b>Try this:</b> turn authentication off and watch the signature field become zeros while the message stays readable — that is exactly noAuthNoPriv. Then turn encryption on and watch the whole PDU become opaque, and finally push the time counter outside the 150-second window and watch the device reject the message.'
  },
  rfcLabel: 'RFC 3414 §3',
  sourceLabel: 'RFC 3414 §3 (USM), §3.2 (authentication), §3.2.7 (timeliness), RFC 3826 (AES), RFC 3415 (VACM)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3414.html#section-3',

  init: function (api) {
    var st = { auth: true, priv: false, time: 0 };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 3414 §3.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'الاكتشاف ثم المصادقة', en: 'Discovery, then authentication' }, 'RFC 3414 §4');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'المدير', en: 'Manager' } },
              { id: 'a', label: { ar: 'الجهاز', en: 'Agent' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mLevel = api.metric({ label: { ar: 'مستوى الأمان', en: 'Security level' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mTime = api.metric({ label: { ar: 'engineTime', en: 'engineTime' }, unit: 's' });
    var mAccept = api.metric({ label: { ar: 'مقبولة', en: 'Accepted' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'مصادقة (authPriv/noAuthNoPriv)', en: 'Authentication' }, value: true,
      onLabel: { ar: 'مفعّلة', en: 'on' }, offLabel: { ar: 'مقفولة', en: 'off' },
      onchange: function (v) { st.auth = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'تشفير (priv)', en: 'Encryption (priv)' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { st.priv = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'انحراف الوقت عن الجهاز', en: 'Clock skew from the device' }, min: 0, max: 400, step: 10, value: 0,
      format: function (v) { return v + ' s'; },
      oninput: function (v) { st.time = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'اعمل المصافحة', en: 'Run the exchange' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    function tlv(type, body) {
      var len = body.length;
      return [type].concat(len < 128 ? [len] : [0x81, len], body);
    }
    function intBytes(v) {
      var b = [];
      if (v === 0) b = [0];
      else { while (v > 0) { b.unshift(v & 255); v = v >> 8; } if (b[0] & 0x80) b.unshift(0); }
      return tlv(0x02, b);
    }
    function oct(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return tlv(0x04, b);
    }

    function build() {
      var engineId = [0x80, 0x00, 0x1f, 0x88, 0x80, 0x04, 0x9a, 0x1c, 0x2b, 0x4d, 0x6e];
      var flags = 0x04 | (st.auth ? 0x01 : 0) | (st.priv ? 0x02 : 0); // reportable + auth + priv
      var header = tlv(0x30, intBytes(0x1a2b3c).concat(intBytes(65507), tlv(0x04, [flags]), intBytes(3)));
      var authField = st.auth ? [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc] : [];
      for (var z = 0; z < 12; z++) authField.push(0);
      authField = authField.slice(0, 12);
      var secParams = tlv(0x04, tlv(0x30,
        tlv(0x04, engineId)
          .concat(intBytes(3))
          .concat(intBytes(1234567))
          .concat(oct('monitor'))
          .concat(tlv(0x04, authField))
          .concat(tlv(0x04, st.priv ? [0x00, 0x00, 0x00, 0x01] : []))
      ));
      // scopedPDU: contextEngineID + contextName + PDU
      var pduBody = intBytes(0x7f0011).concat(intBytes(0), intBytes(0))
        .concat(tlv(0x30, tlv(0x30, tlv(0x06, [0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00]).concat(tlv(0x05, [])))));
      var scoped = tlv(0x30, tlv(0x04, engineId).concat(oct('')).concat(tlv(0xa0, pduBody)));
      var scopedBytes = st.priv ? tlv(0x04, (function () {
        var b = [];
        for (var i = 0; i < scoped.length; i++) b.push((0x5c + i * 13) & 255);
        return b;
      })()) : scoped;
      var msg = tlv(0x30, intBytes(3).concat(header, secParams, scopedBytes));

      var offVer = 2, offFlags = offVer + 3 + 3 + 2 + 2 + 4;
      var offAuth = msg.length - scopedBytes.length - 14;
      var within = st.time <= 150;
      wire.set({ bytes: msg, fields: [
        { key: 'seq', name: { ar: 'SEQUENCE', en: 'SEQUENCE' }, bit: 0, bits: 16, meaning: { ar: '0x30 — الرسالة كلها.', en: '0x30 — the whole message.' }, rfc: 'X.690 §8.9' },
        { key: 'ver', name: { ar: 'النسخة', en: 'Version' }, bit: offVer * 8, bits: 24, meaning: { ar: 'INTEGER ٣ = SNMPv3.', en: 'INTEGER 3 = SNMPv3.' }, rfc: 'RFC 3412 §6' },
        { key: 'hdr', name: { ar: 'headerData', en: 'headerData' }, bit: (offVer + 3) * 8, bits: 96, meaning: { ar: 'msgID وmsgMaxSize وmsgFlags (0x0' + flags.toString(16) + ') ونموذج الأمان ٣ = USM.', en: 'msgID, msgMaxSize, msgFlags (0x0' + flags.toString(16) + ') and security model 3 = USM.' }, rfc: 'RFC 3412 §6' },
        { key: 'engine', name: { ar: 'engineID', en: 'engineID' }, bit: (offVer + 15) * 8, bits: (engineId.length + 2) * 8, meaning: { ar: 'معرّف المحرّك — منه بتتشتق مفاتيح المستخدم (key localization).', en: 'The engine id — user keys are localized with it.' }, rfc: 'RFC 3414 §2.3' },
        { key: 'boots', name: { ar: 'engineBoots/Time', en: 'engineBoots/Time' }, bit: (offVer + 15 + engineId.length + 2) * 8, bits: 72, meaning: { ar: 'عدد مرات التشغيل ' + 3 + ' والوقت ' + (1234567 + st.time) + ' — النافذة ١٥٠ ثانية.', en: 'Boots ' + 3 + ' and time ' + (1234567 + st.time) + ' — a 150-second window.' }, rfc: 'RFC 3414 §3.2.7' },
        { key: 'user', name: { ar: 'msgUserName', en: 'msgUserName' }, bit: (offVer + 24 + engineId.length) * 8, bits: 9 * 8, meaning: { ar: '"monitor" — الاسم بس، مفيش كلمة سر في الرسالة.', en: '“monitor” — the name only; no password travels.' }, rfc: 'RFC 3414 §3.1' },
        { key: 'auth', name: { ar: 'msgAuthenticationParameters', en: 'msgAuthenticationParameters' }, bit: offAuth * 8, bits: 12 * 8, meaning: { ar: st.auth ? '١٢ بايت HMAC-SHA-96 مقتصر — على الرسالة كلها بعد تصفير المجال ده.' : 'أصفار: مفيش مصادقة (noAuthNoPriv) — أي حد يقدر يزوّر الرسالة.', en: st.auth ? '12 bytes of truncated HMAC-SHA-96 over the whole message, with this field zeroed first.' : 'Zeros: no authentication (noAuthNoPriv) — anyone can forge the message.' }, rfc: 'RFC 3414 §6' },
        { key: 'priv', name: { ar: 'privParameters', en: 'privParameters' }, bit: (offAuth + 12) * 8, bits: 8 * 8, meaning: { ar: st.priv ? '٨ بايت: ملح التشفير (AES-CFB) — والمفتاح مشتق من كلمة السر.' : 'فاضي: الـ PDU واضح.', en: st.priv ? '8 bytes: the encryption salt (AES-CFB), with the key derived from the password.' : 'Empty: the PDU is in the clear.' }, rfc: 'RFC 3826 §3' },
        { key: 'pdu', name: { ar: 'scopedPDU', en: 'scopedPDU' }, bit: (offAuth + 20) * 8, bits: (msg.length - offAuth - 20) * 8, meaning: { ar: st.priv ? 'مشفّر بالكامل — مفيش OID ولا قيمة ظاهرة.' : 'PDU واضح: فيه الـ OID والقيمة (varbind).', en: st.priv ? 'Fully encrypted — no OID and no value visible.' : 'A clear PDU: the OID and its value (the varbind).' }, rfc: 'RFC 3412 §6' }
      ].filter(function (f) { return f.bit < msg.length * 8 && f.bits > 0; }), bitWords: 4,
        title: { ar: 'SNMPv3 — ' + msg.length + ' بايت', en: 'SNMPv3 — ' + msg.length + ' bytes' } });

      mLevel.set(st.priv ? 'authPriv' : (st.auth ? 'authNoPriv' : 'noAuthNoPriv'));
      mSize.set(String(msg.length));
      mTime.set(String(1234567 + st.time));
      mAccept.set(within ? api.t('نعم', 'yes') : api.t('لأ — خارج النافذة', 'no — outside the window'));
      log.clear();
      log.add(api.t('مستوى الأمان: ' + (st.priv ? 'authPriv' : st.auth ? 'authNoPriv' : 'noAuthNoPriv'), 'Security level: ' + (st.priv ? 'authPriv' : st.auth ? 'authNoPriv' : 'noAuthNoPriv')), st.auth ? 'ok' : 'warn');
      if (!st.auth) log.add(api.t('بلا مصادقة: مفيش توقيع، والرسالة ممكن تتزوّر أو تتعاد.', 'No authentication: no MAC, so the message can be forged or replayed.'), 'err');
      if (!within) log.add(api.t('الوقت برّه ١٥٠ ثانية: الجهاز بيرفض (notInTimeWindow) — ده اللي بيمنع إعادة إرسال رسالة قديمة.', 'Time outside 150 seconds: the device rejects it (notInTimeWindow) — that is what blocks replay of an old message.'), 'err');
      else if (st.auth) log.add(api.t('الوقت داخل النافذة والتوقيع سليم — الرسالة مقبولة.', 'Time inside the window and the MAC verifies — accepted.'), 'ok');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'c', to: 'a', label: { ar: 'طلب بلا engineID (discovery)', en: 'request without an engineID (discovery)' } });
      seq.add({ from: 'a', to: 'c', label: { ar: 'Report: engineID · boots 3 · time 1234567', en: 'Report: engineID · boots 3 · time 1234567' }, dashed: true });
      seq.add({ from: 'c', to: 'a', label: { ar: 'تشتق المفاتيح من كلمة السر + engineID', en: 'derive keys from password plus engineID' } });
      seq.add({ from: 'c', to: 'a', label: { ar: st.priv ? 'GetRequest موقّع ومشفّر' : st.auth ? 'GetRequest موقّع' : 'GetRequest واضح', en: st.priv ? 'signed and encrypted GetRequest' : st.auth ? 'signed GetRequest' : 'cleartext GetRequest' } });
      seq.add({ from: 'a', to: 'c', label: { ar: st.time <= 150 ? 'Response (مقبولة)' : 'Report: notInTimeWindow', en: st.time <= 150 ? 'Response (accepted)' : 'Report: notInTimeWindow' }, dashed: true });
      log.add(api.t('الاكتشاف الأول، بعدها المصادقة — والجهاز هو المرجع في الوقت (authoritative).', 'Discovery first, then authentication — and the device is the time authority.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SNMPv3 مش "v2c بمفتاح": هو نموذج أمان كامل — مفتاح مشتق من كلمة السر ومعرّف الجهاز، توقيع على الرسالة كلها، تشفير اختياري، وعدّاد وقت بيمنع إعادة الإرسال. وأول حاجة لازم تعملها هي الاكتشاف، لأن من غير engineID مفيش مفاتيح.',
      '<b>Takeaway:</b> SNMPv3 is not “v2c with a key”: it is a full security model — a key derived from the password and the device id, a MAC over the whole message, optional encryption, and a time counter that blocks replay. And the first thing to do is discovery, because without the engineID there are no keys.'));
  }
});
