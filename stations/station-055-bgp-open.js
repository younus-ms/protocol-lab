// ==========================================================================
// المحطة ٥٥ — BGP OPEN (RFC 4271 §4.2)
// BGP بيبدأ بـ OPEN: مين أنا، رقم AS بتاعي، وكم ثانية مستعد أسيب الاتصال
// من غير رسالة. وأول ١٦ بايت في كل رسالة BGP كلها واحدات — علامة.
// ==========================================================================
LAB.define({
  num: 55, id: 'bgp-open', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="12" r="3"/><circle cx="18" cy="12" r="3"/><path d="M9 12h6"/><path d="M12 6v3M12 15v3"/></svg>',
  title: { ar: 'BGP OPEN: مين إنت وكم تصبر', en: 'BGP OPEN: who you are and how long you wait' },
  subtitle: { ar: 'BGP · OPEN والـ Hold Time', en: 'BGP · OPEN and hold time' },
  card: {
    ar: 'علامة ١٦ بايت كلها واحدات، ثم النوع والطول، ثم رقم AS والـ Hold Time — وأي اختلاف في الـ Hold Time بينخفض للرقم الأصغر.',
    en: 'A 16-byte marker of all ones, then type and length, then the AS number and hold time — and any mismatch settles on the smaller value.'
  },
  fact: {
    ar: 'كل رسالة BGP (RFC 4271 §4.1) بتبدأ برأس ١٩ بايت: Marker (١٦ بايت — كلها واحدات في BGP العادي، وبتُستخدم للمصادقة في القديم)، Length (١٦ بت — من ١٩ لـ ٤٠٩٦)، Type (٨ بت: ١ OPEN، ٢ UPDATE، ٣ NOTIFICATION، ٤ KEEPALIVE، ٥ ROUTE-REFRESH). OPEN (§4.2): Version (٨ بت = ٤)، My AS (١٦ بت — رقم AS القديم، والـ 4-byte AS بيتنقل في capability)، Hold Time (١٦ بت — لازم ٠ أو ٣ على الأقل، والافتراضي ٩٠، والاتفاق بياخد الأصغر بين الطرفين، وKEEPALIVE كل ثلث المدة)، BGP Identifier (٣٢ بت — Router ID بصيغة IPv4)، Opt Parm Len (٨ بت)، ثم المعاملات الاختيارية: أهمها Capabilities (النوع ٢) اللي جوّاها MP-BGP (RFC 4760) للعائلات المختلفة زي IPv6 وVPNv4، و4-octet AS (RFC 6793)، وRoute Refresh (RFC 2918)، وAdd-Path. لو الـ Hold Time اتفق عليه ٠ يبقى مفيش KEEPALIVE خالص — وده مستخدم في المختبرات بس. ورسالة OPEN فيها خطأ بترد بـ NOTIFICATION وبعدها الاتصال بيقفل.',
    en: 'Every BGP message (RFC 4271 §4.1) starts with a 19-byte header: Marker (16 bytes — all ones in ordinary BGP, used for authentication in the old scheme), Length (16 bits — 19 to 4096), Type (8 bits: 1 OPEN, 2 UPDATE, 3 NOTIFICATION, 4 KEEPALIVE, 5 ROUTE-REFRESH). OPEN (§4.2): Version (8 bits = 4), My AS (16 bits — the old AS number field, with 4-byte AS carried in a capability), Hold Time (16 bits — must be 0 or at least 3, default 90, the agreement takes the smaller of the two, and KEEPALIVE goes every third of it), BGP Identifier (32 bits — a Router ID in IPv4 form), Opt Parm Len (8 bits), then optional parameters: the important one is Capabilities (type 2), carrying MP-BGP (RFC 4760) for other families such as IPv6 and VPNv4, 4-octet AS (RFC 6793), Route Refresh (RFC 2918) and Add-Path. If the hold time agrees at 0 there are no KEEPALIVEs at all — used only in labs. An OPEN with an error gets a NOTIFICATION and the connection closes.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك الـ Hold Time بتاعك وشوف الاتفاق بياخد الأصغر. بعد كده غيّر رقم AS وشوفه في البايتات: ٢ بايت بس في OPEN، ولو الرقم أكبر من ٦٥٥٣٥ لازم يتنقل في capability 4-octet AS.',
    en: '<b>Try this:</b> move your hold time and watch the agreement take the smaller value. Then change the AS number and find it in the bytes: only 2 bytes in OPEN, so anything above 65535 has to travel in the 4-octet AS capability.'
  },
  rfcLabel: 'RFC 4271 §4.2',
  sourceLabel: 'RFC 4271 §4.1 (header), §4.2 (OPEN), §4.2.2 (hold time), RFC 4760 (MP-BGP), RFC 6793 (4-octet AS)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4271.html#section-4.2',

  init: function (api) {
    var st = { hold: 90, as: 64512, four: false };

    var wireBody = api.card('wire', { ar: 'رسالة OPEN على السلك', en: 'The OPEN message on the wire' }, 'RFC 4271 §4.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المصافحة', en: 'The handshake' }, 'RFC 4271 §8.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'a', label: { ar: 'AS 64512', en: 'AS 64512' } },
              { id: 'b', label: { ar: 'AS 64513', en: 'AS 64513' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mHold = api.metric({ label: { ar: 'Hold Time المتفق', en: 'Agreed hold time' }, unit: 's' });
    var mKeep = api.metric({ label: { ar: 'KEEPALIVE كل', en: 'KEEPALIVE every' }, unit: 's' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mCaps = api.metric({ label: { ar: 'Capabilities', en: 'Capabilities' } });

    api.ui.slider(api.panel, {
      label: { ar: 'Hold Time بتاعنا', en: 'Our hold time' }, min: 0, max: 180, step: 3, value: 90,
      format: function (v) { return v + ' s'; },
      oninput: function (v) { st.hold = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'رقم AS', en: 'AS number' }, min: 64512, max: 65000, value: 64512,
      oninput: function (v) { st.as = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: '4-octet AS capability', en: '4-octet AS capability' }, value: false,
      onLabel: { ar: 'معلنة', en: 'announced' }, offLabel: { ar: 'مش معلنة', en: 'absent' },
      onchange: function (v) { st.four = v; build(); }
    });

    function build() {
      var marker = [];
      for (var i = 0; i < 16; i++) marker.push(0xff);
      // المعاملات الاختيارية: capability MP-BGP (AFI 1 / SAFI 1) وRoute Refresh و4-octet AS
      var caps = [];
      // Route Refresh (cap 2، طول ٠)
      caps = caps.concat([2, 4, 0x80, 0x00, 0x02, 0x00]);
      // MP-BGP (cap 1، طول ٤: AFI 1، reserved، SAFI 1)
      caps = caps.concat([2, 6, 0x80, 0x00, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01]);
      if (st.four) caps = caps.concat([2, 6, 0x80, 0x00, 0x41, 0x04, 0x00, 0x00, 0xfc, 0x00]);
      var opt = [(caps.length >> 8) & 255, caps.length & 255].concat(caps);
      var body = [4]
        .concat([(st.as >> 8) & 255, st.as & 255])
        .concat([(st.hold >> 8) & 255, st.hold & 255])
        .concat([10, 0, 0, 1])
        .concat([opt.length & 255])
        .concat(opt);
      var total = 19 + body.length;
      var msg = marker.concat([(total >> 8) & 255, total & 255, 1], body);
      var agreed = Math.min(st.hold, 90);

      wire.set({ bytes: msg, fields: [
        { key: 'marker', name: { ar: 'Marker', en: 'Marker' }, bit: 0, bits: 128,
          meaning: { ar: '١٦ بايت كلها 0xFF — أي رسالة BGP مش بتبدأ كده بتترمي.', en: '16 bytes of 0xFF — any BGP message not starting this way is discarded.' }, rfc: 'RFC 4271 §4.1' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 128, bits: 16,
          meaning: { ar: total + ' بايت (من ١٩ لـ ٤٠٩٦).', en: total + ' bytes (19 to 4096).' }, rfc: 'RFC 4271 §4.1' },
        { key: 'type', name: { ar: 'Type', en: 'Type' }, bit: 144, bits: 8,
          meaning: { ar: '١ = OPEN.', en: '1 = OPEN.' }, rfc: 'RFC 4271 §4.1' },
        { key: 'ver', name: { ar: 'Version', en: 'Version' }, bit: 152, bits: 8,
          meaning: { ar: '٤ — مفيش نسخة تانية مستخدمة.', en: '4 — no other version is in use.' }, rfc: 'RFC 4271 §4.2' },
        { key: 'as', name: { ar: 'My AS', en: 'My AS' }, bit: 160, bits: 16,
          meaning: { ar: st.as + ' — ٢ بايت بس؛ الأرقام الكبيرة بتتنقل في capability.', en: st.as + ' — only 2 bytes; large numbers travel in a capability.' }, rfc: 'RFC 4271 §4.2' },
        { key: 'hold', name: { ar: 'Hold Time', en: 'Hold time' }, bit: 176, bits: 16,
          meaning: { ar: st.hold + ' ثانية — والاتفاق ' + agreed + ' (الأصغر بين الطرفين).', en: st.hold + ' seconds — the agreement is ' + agreed + ' (the smaller of the two).' }, rfc: 'RFC 4271 §4.2' },
        { key: 'id', name: { ar: 'BGP Identifier', en: 'BGP identifier' }, bit: 192, bits: 32,
          meaning: { ar: '10.0.0.1 — Router ID، ولازم يكون فريد في الـ AS.', en: '10.0.0.1 — the Router ID, which must be unique within the AS.' }, rfc: 'RFC 4271 §4.2' },
        { key: 'opt', name: { ar: 'Optional Parameters', en: 'Optional parameters' }, bit: 224, bits: (msg.length - 28) * 8,
          meaning: { ar: 'Capabilities: Route Refresh وMP-BGP' + (st.four ? ' و4-octet AS' : '') + '.', en: 'Capabilities: Route Refresh and MP-BGP' + (st.four ? ' and 4-octet AS' : '') + '.' }, rfc: 'RFC 5492' }
      ], bitWords: 4,
        title: { ar: 'BGP OPEN — ' + msg.length + ' بايت', en: 'BGP OPEN — ' + msg.length + ' bytes' } });

      mHold.set(String(agreed));
      mKeep.set(String(agreed ? Math.round(agreed / 3) : 0));
      mSize.set(String(msg.length));
      mCaps.set(st.four ? '3' : '2');
      log.clear();
      log.add(api.t('OPEN → AS ' + st.as + ' · Hold ' + st.hold + 's · ' + msg.length + ' بايت', 'OPEN → AS ' + st.as + ' · hold ' + st.hold + 's · ' + msg.length + ' bytes'), 'send');
      log.add(api.t('الاتفاق على Hold Time = ' + agreed + ' ثانية، وKEEPALIVE كل ' + (agreed ? Math.round(agreed / 3) : 0) + ' ثانية.', 'Hold time agreed at ' + agreed + ' seconds, so a KEEPALIVE every ' + (agreed ? Math.round(agreed / 3) : 0) + ' seconds.'), 'ok');
      if (st.hold === 0) log.add(api.t('Hold Time = ٠: مفيش KEEPALIVE — أي سكوت مش هيتكشف.', 'Hold time 0: no KEEPALIVEs — silence is never detected.'), 'warn');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'a', to: 'b', label: { ar: 'TCP 179 — الاتصال قام', en: 'TCP 179 — the connection is up' } });
      seq.add({ from: 'a', to: 'b', label: { ar: 'OPEN (AS 64512، Hold 90)', en: 'OPEN (AS 64512, hold 90)' } });
      seq.add({ from: 'b', to: 'a', label: { ar: 'OPEN (AS 64513، Hold 180)', en: 'OPEN (AS 64513, hold 180)' }, dashed: true });
      seq.add({ from: 'a', to: 'b', label: { ar: 'KEEPALIVE', en: 'KEEPALIVE' } });
      seq.add({ from: 'b', to: 'a', label: { ar: 'KEEPALIVE', en: 'KEEPALIVE' }, dashed: true });
      log.add(api.t('الطرفان اتصافوا على Hold 90 (الأصغر) — ودخلوا OpenConfirm ثم Established.', 'Both sides agreed on 90 (the smaller) and moved through OpenConfirm into Established.'), 'ok');
    }
    api.ui.button(api.panel, {
      label: { ar: 'اعمل المصافحة', en: 'Run the handshake' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> BGP بيعتمد على TCP، فمش محتاج يبني نقل بنفسه — لكن محتاج يعرف مين الطرف التاني وكم يصبر عليه. والـ Hold Time بيتفق عليه بالأصغر، والـ KEEPALIVE كل ثلث المدة: قاعدة بسيطة بتخلي الطرفين يعرفوا إمتى يعلنوا الجار ميت.',
      '<b>Takeaway:</b> BGP rides on TCP, so it does not build transport itself — but it does need to know who the peer is and how long to wait. The hold time settles on the smaller value and KEEPALIVEs go every third of it: a simple rule that lets both sides agree on when a peer is dead.'));
  }
});
