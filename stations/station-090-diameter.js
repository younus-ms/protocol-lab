// ==========================================================================
// المحطة ٩٠ — Diameter: خليفة RADIUS (RFC 6733)
// Diameter هو RADIUS بشكل أوضح: رأس ٢٠ بايت، وAVPs متداخلة ومصنّفة،
// وعمليات capability exchange قبل أي شغل — وبيشتغل على TCP/SCTP.
// ==========================================================================
LAB.define({
  num: 90, id: 'diameter', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 4v16M4 12h16"/></svg>',
  title: { ar: 'Diameter: رأس ٢٠ بايت وAVPs', en: 'Diameter: a 20-byte header and AVPs' },
  subtitle: { ar: 'Diameter · الأوامر والخصائص', en: 'Diameter · commands and AVPs' },
  card: {
    ar: 'رأس ثابت ٢٠ بايت بيقول الأمر والتطبيق ومعرّفي التتبّع، وبعده AVPs — كل واحدة بكودها وطولها.',
    en: 'A fixed 20-byte header naming the command, the application and two tracking ids, then AVPs — each with its code and length.'
  },
  fact: {
    ar: 'Diameter (RFC 6733) على TCP أو SCTP بورت ٣٨٦٨. الرأس ٢٠ بايت: Version (٨ بت = ١)، Length (٢٤ بت — الرسالة كلها)، Flags (٨ بت: R = Request، P = Proxiable، E = Error، T = retransmitted)، Command Code (٢٤ بت)، Application ID (٣٢ بت)، Hop-by-Hop ID (٣٢ بت — بيتغيّر مع كل قفزة)، End-to-End ID (٣٢ بت — ثابت من البداية للنهاية). الأوامر الأساسية: 257 Capabilities-Exchange (CER/CEA)، 258 Re-Auth، 274 Accounting (ACR/ACA)، 275 Abort-Session، 280 Device-Watchdog، 316/265/268 الخاصة بـ base. الـ AVP: Code (٣٢ بت)، Flags (٨ بت: V = vendor، M = mandatory، P = protected)، Length (٢٤ بت — شامل الرأس والحشو)، ثم Vendor-ID (لو V مضبوط)، ثم البيانات، وحشو لأقرب مضاعف ٤. أمثلة: 1 User-Name، 258 Auth-Application-Id، 264 Origin-Host، 268 Result-Code، 278 Origin-State-Id، 293 Destination-Realm، 296 Origin-Realm، 263 Session-Id (إلزامي وأول AVP في كل رسالة جلسة). الفرق عن RADIUS: رأس أكبر وواضح، AVPs بتداخل (Grouped)، دعم كامل للوسطاء (proxy) بفضل الـ hop-by-hop، وأمان بـ TLS/IPsec بدل تشفير ضعيف، ورسائل أكبر بكتير (بلا حد ٤٠٩٦ الصغير). والاستخدام الحقيقي: شبكات الجيل الرابع والخامس (AAA للـ VoLTE)، والـ PCRF، والتجوال.',
    en: 'Diameter (RFC 6733) runs on TCP or SCTP port 3868. The 20-byte header: version (8 bits = 1), length (24 bits — the whole message), flags (8 bits: R = request, P = proxiable, E = error, T = retransmitted), command code (24 bits), application id (32 bits), hop-by-hop id (32 bits — changes at every hop), end-to-end id (32 bits — constant end to end). The core commands: 257 Capabilities-Exchange (CER/CEA), 258 Re-Auth, 274 Accounting (ACR/ACA), 275 Abort-Session, 280 Device-Watchdog, plus the base application’s 316/265/268. An AVP: code (32 bits), flags (8 bits: V = vendor, M = mandatory, P = protected), length (24 bits — including the header and padding), then the vendor id when V is set, then the data, padded to a multiple of four. Examples: 1 User-Name, 258 Auth-Application-Id, 264 Origin-Host, 268 Result-Code, 278 Origin-State-Id, 293 Destination-Realm, 296 Origin-Realm, 263 Session-Id (mandatory, and the first AVP in every session message). What differs from RADIUS: a bigger explicit header, nested (grouped) AVPs, full proxy support thanks to hop-by-hop, security via TLS/IPsec instead of weak crypto, and far larger messages (no small 4096 limit). Real uses: 4G and 5G networks (AAA for VoLTE), the PCRF, and roaming.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين CER وACR وشوف الـ command code بيتغيّر (257 و274). وبص على hop-by-hop مقابل end-to-end: الأول بيتغيّر مع كل وسيط، والتاني ثابت — وده اللي بيخلي التتبّع ممكن.',
    en: '<b>Try this:</b> switch between CER and ACR and watch the command code change (257 and 274). And compare hop-by-hop with end-to-end: the first changes at every proxy, the second stays fixed — which is what makes tracing possible.'
  },
  rfcLabel: 'RFC 6733 §3',
  sourceLabel: 'RFC 6733 §3 (header), §4 (AVPs), §5.6 (capabilities exchange), §8.8 (Result-Code), RFC 7155 (base app)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6733.html#section-3',

  init: function (api) {
    var st = { cmd: 257 };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 6733 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الـ AVPs', en: 'The AVPs' }, 'RFC 6733 §4');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'AVP', en: 'AVP' }, { ar: 'الكود', en: 'Code' }, { ar: 'Flags', en: 'Flags' }, { ar: 'القيمة', en: 'Value' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCmd = api.metric({ label: { ar: 'Command', en: 'Command' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mAvps = api.metric({ label: { ar: 'AVPs', en: 'AVPs' } });
    var mApp = api.metric({ label: { ar: 'App ID', en: 'App id' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الأمر', en: 'Command' }, value: '257',
      options: [{ value: '257', label: { ar: 'Capabilities (257)', en: 'Capabilities (257)' } },
                { value: '274', label: { ar: 'Accounting (274)', en: 'Accounting (274)' } },
                { value: '280', label: { ar: 'Watchdog (280)', en: 'Watchdog (280)' } }],
      onchange: function (v) { st.cmd = Number(v); build(); }
    });

    function u32(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }
    function avp(code, flags, value) {
      var len = 8 + value.length;
      var pad = (4 - (len % 4)) % 4;
      var body = [(code >> 24) & 255, (code >> 16) & 255, (code >> 8) & 255, code & 255, flags,
        (len >> 16) & 255, (len >> 8) & 255, len & 255].concat(value);
      for (var i = 0; i < pad; i++) body.push(0);
      return body;
    }
    function str(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return b;
    }

    function build() {
      var avps = [];
      var rows = [];
      if (st.cmd === 257) {
        avps = avps.concat(avp(264, 0x40, str('aaa.example.com')));        // Origin-Host (M)
        avps = avps.concat(avp(296, 0x40, str('example.com')));            // Origin-Realm (M)
        avps = avps.concat(avp(266, 0x40, u32(16777251)));                 // Vendor-Id (M) = 3GPP
        avps = avps.concat(avp(269, 0x40, str('Diameter server 1.0')));    // Product-Name
        avps = avps.concat(avp(257, 0x40, u32(0)));                        // Host-IP-Address
        rows = [
          { cells: ['Origin-Host', '264', '0x40 (M)', 'aaa.example.com'], on: true },
          { cells: ['Origin-Realm', '296', '0x40 (M)', 'example.com'] },
          { cells: ['Vendor-Id', '266', '0x40 (M)', '16777251'] },
          { cells: ['Product-Name', '269', '0x40 (M)', 'Diameter server 1.0'] }
        ];
      } else if (st.cmd === 274) {
        avps = avps.concat(avp(263, 0x40, str('aaa.example.com;1766700001;42')));  // Session-Id (M، أول AVP)
        avps = avps.concat(avp(264, 0x40, str('aaa.example.com')));               // Origin-Host
        avps = avps.concat(avp(296, 0x40, str('example.com')));                   // Origin-Realm
        avps = avps.concat(avp(293, 0x40, str('example.com')));                   // Destination-Realm
        avps = avps.concat(avp(480, 0x40, u32(0)));                               // Accounting-Record-Type = START
        avps = avps.concat(avp(485, 0x40, u32(1766700001)));                      // Accounting-Record-Number
        rows = [
          { cells: ['Session-Id', '263', '0x40 (M)', 'aaa.example.com;…;42'], on: true },
          { cells: ['Origin-Host', '264', '0x40 (M)', 'aaa.example.com'] },
          { cells: ['Destination-Realm', '293', '0x40 (M)', 'example.com'] },
          { cells: ['Accounting-Record-Type', '480', '0x40 (M)', '0 (START)'] }
        ];
      } else {
        avps = avps.concat(avp(278, 0x40, u32(1)));                     // Origin-State-Id
        avps = avps.concat(avp(264, 0x40, str('aaa.example.com')));
        avps = avps.concat(avp(296, 0x40, str('example.com')));
        rows = [
          { cells: ['Origin-State-Id', '278', '0x40 (M)', '1'], on: true },
          { cells: ['Origin-Host', '264', '0x40 (M)', 'aaa.example.com'] },
          { cells: ['Origin-Realm', '296', '0x40 (M)', 'example.com'] }
        ];
      }
      var total = 20 + avps.length;
      // الرأس: version 1، length 24 بت، flags 0x80 (R = Request)، command 24 بت، app id، hop، end
      var header = [0x01, (total >> 16) & 255, (total >> 8) & 255, total & 255, 0x80,
        (st.cmd >> 16) & 255, (st.cmd >> 8) & 255, st.cmd & 255]
        .concat(u32(st.cmd === 257 ? 0 : 0), u32(0x0a1b2c3d), u32(0x11223344));
      var bytes = header.concat(avps);

      wire.set({ bytes: bytes, fields: [
        { key: 'ver', name: { ar: 'Version', en: 'Version' }, bit: 0, bits: 8, meaning: { ar: '١ — النسخة الوحيدة.', en: '1 — the only version.' }, rfc: 'RFC 6733 §3' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 8, bits: 24, meaning: { ar: total + ' بايت — الرسالة كلها بالـ AVPs.', en: total + ' bytes — the whole message including AVPs.' }, rfc: 'RFC 6733 §3' },
        { key: 'flags', name: { ar: 'Flags', en: 'Flags' }, bit: 32, bits: 8, meaning: { ar: '0x80 = R (طلب). 0x40 = P (proxiable)، 0x20 = E (خطأ)، 0x10 = T (معاد).', en: '0x80 = R (request). 0x40 = P (proxiable), 0x20 = E (error), 0x10 = T (retransmitted).' }, rfc: 'RFC 6733 §3' },
        { key: 'cmd', name: { ar: 'Command Code', en: 'Command code' }, bit: 40, bits: 24, meaning: { ar: st.cmd + ' = ' + (st.cmd === 257 ? 'Capabilities-Exchange' : st.cmd === 274 ? 'Accounting' : 'Device-Watchdog') + '.', en: st.cmd + ' = ' + (st.cmd === 257 ? 'Capabilities-Exchange' : st.cmd === 274 ? 'Accounting' : 'Device-Watchdog') + '.' }, rfc: 'RFC 6733 §3' },
        { key: 'app', name: { ar: 'Application ID', en: 'Application id' }, bit: 64, bits: 32, meaning: { ar: '٠ = base — بيقول أي تطبيق Diameter الرسالة بتخصه.', en: '0 = base — it says which Diameter application the message belongs to.' }, rfc: 'RFC 6733 §3' },
        { key: 'hop', name: { ar: 'Hop-by-Hop ID', en: 'Hop-by-hop id' }, bit: 96, bits: 32, meaning: { ar: '0x0a1b2c3d — بيتغيّر مع كل وسيط، وبيربط الطلب بالرد على القفزة دي.', en: '0x0a1b2c3d — changes at every proxy and ties the request to the reply on that hop.' }, rfc: 'RFC 6733 §3' },
        { key: 'e2e', name: { ar: 'End-to-End ID', en: 'End-to-end id' }, bit: 128, bits: 32, meaning: { ar: '0x11223344 — ثابت من البداية للنهاية، فالتتبّع عبر وسيطين ممكن.', en: '0x11223344 — constant end to end, so tracing across proxies works.' }, rfc: 'RFC 6733 §3' },
        { key: 'avps', name: { ar: 'الـ AVPs', en: 'The AVPs' }, bit: 160, bits: avps.length * 8, meaning: { ar: 'كل AVP: كود (٤ بايت) وflags وطول (٣ بايت) ثم القيمة وحشو لمضاعف ٤.', en: 'Each AVP: code (4 bytes), flags, length (3 bytes), then the value padded to a multiple of four.' }, rfc: 'RFC 6733 §4' }
      ], bitWords: 4,
        title: { ar: 'Diameter ' + st.cmd + ' — ' + bytes.length + ' بايت', en: 'Diameter ' + st.cmd + ' — ' + bytes.length + ' bytes' } });

      tbl.set(rows);
      mCmd.set(String(st.cmd));
      mSize.set(String(bytes.length));
      mAvps.set(String(rows.length));
      mApp.set('0 (base)');
      log.clear();
      log.add(api.t('Diameter ' + st.cmd + ' · ' + rows.length + ' AVPs · ' + bytes.length + ' بايت', 'Diameter ' + st.cmd + ' · ' + rows.length + ' AVPs · ' + bytes.length + ' bytes'), 'send');
      if (st.cmd === 274) log.add(api.t('Session-Id إلزامي وأول AVP — من غيره مفيش ربط بين START وSTOP.', 'Session-Id is mandatory and comes first — without it START and STOP cannot be tied together.'), 'ok');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> Diameter خد أفكار RADIUS ونضّفها: رأس واضح بأطوال صريحة، AVPs قابلة للتداخل، معرّفان للتتبّع (واحد لكل قفزة وواحد للنهاية)، وأمان بـ TLS/IPsec. وده اللي خلاّه البروتوكول الافتراضي في شبكات الجيل الرابع والخامس.',
      '<b>Takeaway:</b> Diameter took RADIUS’s ideas and cleaned them up: an explicit header with real lengths, nestable AVPs, two tracking ids (one per hop, one end to end), and TLS/IPsec for security. That is what made it the default in 4G and 5G networks.'));
  }
});
