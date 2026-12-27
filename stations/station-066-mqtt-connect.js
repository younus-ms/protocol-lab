// ==========================================================================
// المحطة ٦٦ — MQTT CONNECT (MQTT 3.1.1 / 5.0)
// MQTT مصمّم لأجهزة ضعيفة وشبكات سيئة: رسالة واحدة صغيرة تفتح جلسة،
// وفيها كل حاجة — مين إنت، وهل عايز جلسة تفضل، وآخر كلامك لو وقعت.
// ==========================================================================
LAB.define({
  num: 66, id: 'mqtt-connect', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18V8a8 8 0 0 1 8-8"/><path d="M8 18v-6a4 4 0 0 1 4-4"/><circle cx="8" cy="18" r="1.6"/></svg>',
  title: { ar: 'MQTT CONNECT: رسالة واحدة تفتح كل حاجة', en: 'MQTT CONNECT: one message opens everything' },
  subtitle: { ar: 'MQTT · الجلسة والوصية', en: 'MQTT · session and will' },
  card: {
    ar: 'رسالة واحدة فيها مين إنت، وهل عايز الجلسة تفضل، وآخر كلام يتقال لو وقعت — وكل ده ببايتات قليلة.',
    en: 'One message holds who you are, whether the session should persist, and the last word if you drop — in a handful of bytes.'
  },
  fact: {
    ar: 'MQTT (3.1.1 و5.0) بروتوكول نشر/اشتراك على TCP بورت ١٨٨٣ (أو ٨٨٨٣ مع TLS). كل رسالة بتبدأ برأس ثابت: نوع الرسالة (٤ بت) + flags (٤ بت) + الطول المتبقي (١–٤ بايت بترميز base-128: كل بايت ٧ بت وأعلى بت معناه "فيه بايت بعده"). CONNECT (النوع ١) فيه: اسم البروتوكول "MQTT" (بطول ٢ بايت)، المستوى (٤ = 3.1.1، ٥ = 5.0)، flags الاتصال (Username، Password، Will Retain، Will QoS، Will Flag، Clean Session، Reserved)، Keep Alive (١٦ بت بالثواني)، ثم الحمولة بالترتيب: Client ID، ثم Will Topic وWill Message لو الـ Will Flag، ثم Username، ثم Password. تفاصيل مهمة: (١) Clean Session = ١ معناه ابدأ من الأول وامسح أي حالة قديمة؛ = ٠ معناه الجلسة تفضل (subscribes وطابور الرسائل) لما أرجع. (٢) الـ Will: رسالة بيبعتها السيرفر نيابة عنك لو الاتصال اتقطع من غير DISCONNECT — ودي أساس "الجهاز وقع" في إنترنت الأشياء. (٣) Keep Alive = ٠ معناه مفيش PINGREQ — والاتصال ممكن يفضل معلّق. (٤) الرد: CONNACK (النوع ٢) وفيه byte flags (Session Present) و return code (٠ = نجاح، ٤ = بيانات اعتماد غلط، ٥ = غير مصرّح). (٥) MQTT 5.0 زوّد خصائص (Properties) زي Session Expiry Interval وReceive Maximum وMaximum Packet Size.',
    en: 'MQTT (3.1.1 and 5.0) is a publish/subscribe protocol over TCP on port 1883 (or 8883 with TLS). Every message starts with a fixed header: message type (4 bits), flags (4 bits) and the remaining length (1–4 bytes in base-128: seven bits per byte with the top bit meaning “another byte follows”). CONNECT (type 1) holds: the protocol name “MQTT” (with a 2-byte length), the level (4 = 3.1.1, 5 = 5.0), connect flags (Username, Password, Will Retain, Will QoS, Will Flag, Clean Session, Reserved), Keep Alive (16 bits, seconds), then the payload in order: Client ID, then Will Topic and Will Message when the will flag is set, then Username, then Password. Details that matter: (1) Clean Session = 1 means start fresh and drop any old state; = 0 means the session persists (subscriptions and queued messages) when you come back. (2) The will: a message the broker sends on your behalf if the connection drops without a DISCONNECT — the basis of “the device died” in IoT. (3) Keep Alive = 0 means no PINGREQ, so a dead connection may stay open unnoticed. (4) The reply: CONNACK (type 2) with byte flags (Session Present) and a return code (0 success, 4 bad credentials, 5 not authorised). (5) MQTT 5.0 added properties such as Session Expiry Interval, Receive Maximum and Maximum Packet Size.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل «Clean Session = ٠» وشوف الـ flags بتتغيّر — ده اللي بيخلي الاشتراكات تفضل بعد ما الجهاز يقطع. بعد كده فعّل الـ Will وشوف Topic وMessage بيدخلوا الحمولة بترتيب ثابت.',
    en: '<b>Try this:</b> set “Clean Session = 0” and watch the flags change — that is what keeps subscriptions alive after the device drops. Then enable the will and watch the topic and message enter the payload in a fixed order.'
  },
  rfcLabel: 'MQTT 3.1.1 §3.1',
  sourceLabel: 'OASIS MQTT 3.1.1 §3.1 (CONNECT), §2.2.3 (remaining length), §3.2 (CONNACK); MQTT 5.0 §3.1',
  sourceUrl: 'https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc398718028',

  init: function (api) {
    var st = { clean: true, will: false, user: false, keep: 60 };

    var wireBody = api.card('wire', { ar: 'CONNECT على السلك', en: 'CONNECT on the wire' }, 'MQTT 3.1.1 §3.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'فتح الجلسة', en: 'Opening the session' }, 'MQTT 3.1.1 §3');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'd', label: { ar: 'الجهاز', en: 'Device' } },
              { id: 'b', label: { ar: 'الوسيط (broker)', en: 'Broker' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mFlags = api.metric({ label: { ar: 'Connect flags', en: 'Connect flags' } });
    var mKeep = api.metric({ label: { ar: 'Keep Alive', en: 'Keep alive' }, unit: 's' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mSession = api.metric({ label: { ar: 'الجلسة', en: 'Session' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'Clean Session', en: 'Clean session' }, value: true,
      onLabel: { ar: 'نظيفة (١)', en: 'clean (1)' }, offLabel: { ar: 'مستمرة (٠)', en: 'persistent (0)' },
      onchange: function (v) { st.clean = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Will (وصية)', en: 'Will' }, value: false,
      onLabel: { ar: 'مفعّلة', en: 'set' }, offLabel: { ar: 'مقفولة', en: 'off' },
      onchange: function (v) { st.will = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Username وPassword', en: 'Username and password' }, value: false,
      onLabel: { ar: 'موجودين', en: 'present' }, offLabel: { ar: 'غايبين', en: 'absent' },
      onchange: function (v) { st.user = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'Keep Alive', en: 'Keep alive' }, min: 0, max: 300, step: 10, value: 60,
      format: function (v) { return v + ' s'; },
      oninput: function (v) { st.keep = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'اتصل', en: 'Connect' }, kind: 'primary', wide: true,
      onclick: function () { connect(); }
    });

    function str(s) {
      var b = [(s.length >> 8) & 255, s.length & 255];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return b;
    }
    // الطول المتبقي بترميز base-128
    function varint(n) {
      var out = [];
      do {
        var d = n % 128; n = Math.floor(n / 128);
        if (n > 0) d |= 0x80;
        out.push(d);
      } while (n > 0);
      return out;
    }

    function build() {
      var flags = 0;
      if (st.user) flags |= 0xc0;              // username + password
      if (st.will) flags |= 0x04 | (0x01 << 3); // will flag + will QoS 1
      if (st.clean) flags |= 0x02;
      var payload = str('sensor-42');
      if (st.will) payload = payload.concat(str('sensors/42/status'), str('offline'));
      if (st.user) payload = payload.concat(str('device'), str('s3cr3t'));
      var vh = str('MQTT').concat([4], [flags], [(st.keep >> 8) & 255, st.keep & 255]);
      var body = vh.concat(payload);
      var rem = varint(body.length);
      var bytes = [0x10].concat(rem, body);

      var offProto = 2 + rem.length;
      var offFlags = offProto + 6 + 1;
      var offKeep = offFlags + 1;
      var offPayload = offKeep + 2;
      wire.set({ bytes: bytes, fields: [
        { key: 'type', name: { ar: 'النوع + flags', en: 'Type and flags' }, bit: 0, bits: 8,
          meaning: { ar: '0x10 = CONNECT (النوع ١، والـ flags صفر — الـ flags الحقيقية جوّه).', en: '0x10 = CONNECT (type 1, outer flags zero — the real flags are inside).' }, rfc: 'MQTT §2.2' },
        { key: 'rem', name: { ar: 'الطول المتبقي', en: 'Remaining length' }, bit: 8, bits: rem.length * 8,
          meaning: { ar: body.length + ' بايت بترميز base-128 (٧ بت لكل بايت).', en: body.length + ' bytes in base-128 (seven bits per byte).' }, rfc: 'MQTT §2.2.3' },
        { key: 'proto', name: { ar: 'اسم البروتوكول', en: 'Protocol name' }, bit: offProto * 8, bits: 48,
          meaning: { ar: '"MQTT" بطول ٢ بايت مقدّم.', en: '“MQTT” with a 2-byte length in front.' }, rfc: 'MQTT §3.1.2.1' },
        { key: 'level', name: { ar: 'المستوى', en: 'Level' }, bit: (offProto + 6) * 8, bits: 8,
          meaning: { ar: '٤ = MQTT 3.1.1 (و٥ = MQTT 5.0).', en: '4 = MQTT 3.1.1 (5 = MQTT 5.0).' }, rfc: 'MQTT §3.1.2.2' },
        { key: 'flags', name: { ar: 'Connect flags', en: 'Connect flags' }, bit: offFlags * 8, bits: 8,
          meaning: { ar: '0x' + LAB.hx(flags) + ': ' + (st.user ? 'Username+Password ' : '') + (st.will ? 'Will QoS1 ' : '') + (st.clean ? 'Clean Session' : 'Persistent Session'), en: '0x' + LAB.hx(flags) + ': ' + (st.user ? 'username+password ' : '') + (st.will ? 'will QoS1 ' : '') + (st.clean ? 'clean session' : 'persistent session') }, rfc: 'MQTT §3.1.2.3' },
        { key: 'keep', name: { ar: 'Keep Alive', en: 'Keep alive' }, bit: offKeep * 8, bits: 16,
          meaning: { ar: st.keep + ' ثانية — السيرفر بيعتبر الجهاز ميت بعد ١.٥ ضعف المدة.' + (st.keep === 0 ? ' (٠ = مفيش PINGREQ: الاتصال الميت ممكن يفضل معلّق.)' : ''), en: st.keep + ' seconds — the broker treats the client as dead after 1.5× that.' + (st.keep === 0 ? ' (0 = no PINGREQ: a dead connection may hang around.)' : '') }, rfc: 'MQTT §3.1.2.10' },
        { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: offPayload * 8, bits: (bytes.length - offPayload) * 8,
          meaning: { ar: 'بالترتيب: Client ID' + (st.will ? '، ثم Will Topic وWill Message' : '') + (st.user ? '، ثم Username وPassword' : '') + '.', en: 'In order: client id' + (st.will ? ', then will topic and message' : '') + (st.user ? ', then username and password' : '') + '.' }, rfc: 'MQTT §3.1.3' }
      ], bitWords: 4,
        title: { ar: 'MQTT CONNECT — ' + bytes.length + ' بايت', en: 'MQTT CONNECT — ' + bytes.length + ' bytes' } });

      mFlags.set('0x' + LAB.hx(flags));
      mKeep.set(String(st.keep));
      mSize.set(String(bytes.length));
      mSession.set(st.clean ? api.t('نظيفة', 'clean') : api.t('مستمرة', 'persistent'));
      log.clear();
      log.add(api.t('CONNECT · ' + bytes.length + ' بايت · flags 0x' + LAB.hx(flags) + ' · keep ' + st.keep + 's', 'CONNECT · ' + bytes.length + ' bytes · flags 0x' + LAB.hx(flags) + ' · keep ' + st.keep + 's'), 'send');
      if (!st.clean) log.add(api.t('Clean Session = ٠: الاشتراكات والرسائل المعلّقة بتفضل على السيرفر — بس الجهاز لازم يستخدم نفس الـ Client ID.', 'Clean session 0: subscriptions and queued messages persist on the broker — but the device must reuse the same client id.'), 'ok');
    }
    build();

    function connect() {
      seq.clear();
      seq.add({ from: 'd', to: 'b', label: { ar: 'CONNECT (client id sensor-42)', en: 'CONNECT (client id sensor-42)' } });
      seq.add({ from: 'b', to: 'd', label: { ar: 'CONNACK · Session Present ' + (st.clean ? '0' : '1') + ' · code 0', en: 'CONNACK · session present ' + (st.clean ? '0' : '1') + ' · code 0' }, dashed: true });
      if (st.keep > 0) {
        seq.add({ from: 'd', to: 'b', label: { ar: 'PINGREQ كل ' + st.keep + ' ثانية', en: 'PINGREQ every ' + st.keep + ' seconds' } });
        seq.add({ from: 'b', to: 'd', label: { ar: 'PINGRESP', en: 'PINGRESP' }, dashed: true });
      }
      log.add(api.t('الجلسة قامت. ' + (st.will ? 'لو الاتصال اتقطع من غير DISCONNECT، السيرفر هيبعت "offline" على sensors/42/status.' : 'مفيش Will: القطع مش هيتبعت عنه حاجة.'), 'Session up. ' + (st.will ? 'If the link drops without a DISCONNECT, the broker publishes “offline” to sensors/42/status.' : 'No will: a drop announces nothing.')), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> MQTT بيراهن على إن الشبكة هتقطع: Clean Session بيحدد إيه اللي يفضل، والـ Will بيعرّف إيه اللي يحصل لو الجهاز وقع، وKeep Alive بيكشف الميت. وده كله في رسالة واحدة صغيرة — عشان جهاز بطارية صغيرة يقدر يشغّله.',
      '<b>Takeaway:</b> MQTT assumes the network will drop: clean session decides what persists, the will defines what happens if the device dies, and keep alive detects death. All of that in one small message — so a battery-powered device can afford it.'));
  }
});
