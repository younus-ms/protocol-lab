// ==========================================================================
// المحطة ٤٥ — FTP: قناتين مش قناة واحدة (RFC 959)
// FTP غريب بين البروتوكولات: الأوامر بتمشي في قناة تحكّم نصّية، والبيانات
// في قناة تانية منفصلة. والمشكلة إن القناة التانية العميل هو اللي بيستقبلها.
// ==========================================================================
LAB.define({
  num: 45, id: 'ftp', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 7h8v10H3zM13 7h8v10h-8z"/><path d="M11 12h2"/></svg>',
  title: { ar: 'FTP: التحكّم في قناة والبيانات في تانية', en: 'FTP: control on one channel, data on another' },
  subtitle: { ar: 'FTP · PASV وقناة البيانات', en: 'FTP · PASV and the data channel' },
  card: {
    ar: 'أوامر نصّية على بورت ٢١، وكل ملف بيتبعت في اتصال TCP جديد على بورت تاني — وده أصله وأكبر مشكلته.',
    en: 'Text commands on port 21, and every file travels in a fresh TCP connection on another port — its origin and its biggest problem.'
  },
  fact: {
    ar: 'FTP (RFC 959) بيستخدم اتصالين: قناة التحكّم (TCP 21) وقناة البيانات. قناة التحكّم نصّية زي SMTP: "USER ahmed"، "PASS …"، وردود بأرقام: ١xx رد مبدئي، ٢xx نجاح، ٣xx محتاج بيانات، ٤xx فشل مؤقت، ٥xx فشل دائم. الأوامر: TYPE A (نص) أو TYPE I (ثنائي — لازم للملفات المضغوطة)، PWD، CWD، LIST، RETR (تنزيل)، STOR (رفع)، DELE، MKD، QUIT. أهم جزء هو إزاي القناة التانية بتتفتح: الوضع النشط (PORT) — العميل بيقول للسيرفر "اتصل بي على IP:port" والسيرفر بيعمل الاتصال، وده بيقع مع أي جدار ناري أو NAT. الوضع السلبي (PASV) — العميل يطلب من السيرفر يفتح بورت ويستنى، والسيرفر يرد 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2) والعنوان والمنفذ محسوبين من الستة أرقام: port = p1×256 + p2. وبعد كده كل RETR/LIST بيعمل اتصال TCP جديد على البورت ده، والملف بيتنقل، والقناة بتتقفل، والرد النهائي (226 Transfer complete) بييجي على قناة التحكّم. FTP مش مشفّر: USER وPASS بيمشوا واضحين — عشان كده FTPS (TLS) أو SFTP (على SSH) موجودين. ومشكلة NAT الشهيرة: PASV بيرجّع IP داخلي أحيانًا، والعميل لازم يتجاهله ويستخدم IP السيرفر.',
    en: 'FTP (RFC 959) uses two connections: the control channel (TCP 21) and the data channel. The control channel is textual like SMTP: “USER ahmed”, “PASS …”, with numeric replies: 1xx preliminary, 2xx success, 3xx need data, 4xx temporary failure, 5xx permanent. Commands: TYPE A (text) or TYPE I (binary — required for archives), PWD, CWD, LIST, RETR (download), STOR (upload), DELE, MKD, QUIT. The important part is how the second channel opens: active mode (PORT) — the client tells the server “connect to my IP:port” and the server dials in, which fails behind any firewall or NAT. Passive mode (PASV) — the client asks the server to open a port and wait; the server replies 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2) with the address and port computed from the six numbers: port = p1×256 + p2. Every RETR/LIST then makes a fresh TCP connection to that port, the file transfers, the channel closes, and the final reply (226 Transfer complete) arrives on the control channel. FTP is not encrypted: USER and PASS travel in the clear — which is why FTPS (TLS) and SFTP (over SSH) exist. And the classic NAT problem: PASV may return an internal IP, and the client must ignore it and use the server’s address.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين PASV وPORT وشوف الفرق في اللي بيبدأ الاتصال — ده أصل كل مشاكل FTP مع الجدران النارية. وبص على الرد 227: البورت محسوب من آخر رقمين (p1×256 + p2). وبدّل TYPE I وTYPE A وشوف الرد.',
    en: '<b>Try this:</b> switch between PASV and PORT and watch who opens the connection — the root of every FTP firewall problem. Look at the 227 reply: the port comes from the last two numbers (p1×256 + p2). Then switch TYPE I and TYPE A and read the replies.'
  },
  rfcLabel: 'RFC 959 §3.2',
  sourceLabel: 'RFC 959 §3.2 (data connection), §4.2 (replies), §5.3 (commands), RFC 3659 (SIZE/MDTM), RFC 2428 (EPSV)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc959.html#section-3.2',

  init: function (api) {
    var st = { mode: 'pasv', type: 'I' };

    var wireBody = api.card('wire', { ar: 'سطر على قناة التحكّم', en: 'A line on the control channel' }, 'RFC 959 §4.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'قناتين', en: 'Two channels' }, 'RFC 959 §3.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'المحادثة', en: 'The conversation' }, '');
    var log = LAB.log(logBody);

    var mPort = api.metric({ label: { ar: 'بورت البيانات', en: 'Data port' } });
    var mInit = api.metric({ label: { ar: 'مين بيبدأ', en: 'Initiator' } });
    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' } });
    var mTls = api.metric({ label: { ar: 'مشفّر', en: 'Encrypted' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'وضع قناة البيانات', en: 'Data channel mode' }, value: 'pasv',
      options: [{ value: 'pasv', label: { ar: 'PASV', en: 'PASV' } },
                { value: 'port', label: { ar: 'PORT (نشط)', en: 'PORT (active)' } }],
      onchange: function (v) { st.mode = v; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'نوع النقل', en: 'Transfer type' }, value: 'I',
      options: [{ value: 'A', label: { ar: 'TYPE A', en: 'TYPE A' } },
                { value: 'I', label: { ar: 'TYPE I', en: 'TYPE I' } }],
      onchange: function (v) { st.type = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'نزّل ملف', en: 'Download a file' }, kind: 'primary', wide: true,
      onclick: function () { download(); }
    });

    function build() {
      var text = st.mode === 'pasv' ? 'a1 PASV' : 'a1 PORT 192,168,1,10,195,44';
      var reply = st.mode === 'pasv' ? '227 Entering Passive Mode (93,184,216,34,195,44)' : '200 PORT command successful';
      var port = 195 * 256 + 44;
      var bytes = [];
      for (var i = 0; i < text.length; i++) bytes.push(text.charCodeAt(i) & 127);
      bytes.push(13, 10);
      var offVerb = text.indexOf(st.mode === 'pasv' ? 'PASV' : 'PORT');
      wire.set({ bytes: bytes, fields: [
        { key: 'verb', name: { ar: 'الأمر', en: 'Command' }, bit: offVerb * 8, bits: 32,
          meaning: { ar: st.mode === 'pasv' ? 'PASV — اطلب من السيرفر يفتح بورت ويستنى.' : 'PORT — السيرفر هو اللي هيتصل بينا.', en: st.mode === 'pasv' ? 'PASV — ask the server to open a port and wait.' : 'PORT — the server will dial us.' }, rfc: 'RFC 959 §4.1.2' },
        { key: 'arg', name: { ar: 'المعامل', en: 'Argument' }, bit: (offVerb + 4) * 8, bits: (text.length - offVerb - 4) * 8,
          meaning: { ar: st.mode === 'pasv' ? 'مفيش معامل.' : 'h1,h2,h3,h4,p1,p2 — عنوان وبورت بصيغة عشرية مفصولة بفواصل.', en: st.mode === 'pasv' ? 'None.' : 'h1,h2,h3,h4,p1,p2 — an address and port in comma-separated decimals.' }, rfc: 'RFC 959 §3.2' },
        { key: 'crlf', name: { ar: 'CRLF', en: 'CRLF' }, bit: text.length * 8, bits: 16,
          meaning: { ar: '0D 0A — الأمر والرد كلهما سطور نصّية.', en: '0D 0A — commands and replies are all text lines.' }, rfc: 'RFC 959 §4' }
      ], bitWords: 4,
        title: { ar: 'قناة التحكّم — ' + bytes.length + ' بايت', en: 'Control channel — ' + bytes.length + ' bytes' } });
      mPort.set(String(port));
      mInit.set(st.mode === 'pasv' ? api.t('العميل', 'client') : api.t('السيرفر', 'server'));
      mType.set(st.type === 'I' ? api.t('ثنائي', 'binary') : api.t('نصّي', 'text'));
      mTls.set(api.t('لأ', 'no'));
      log.clear();
      log.add('C: ' + text, 'send');
      log.add('S: ' + reply, 'recv');
      log.add(api.t('البورت من آخر رقمين: 195×256 + 44 = ' + port, 'Port from the last two numbers: 195×256 + 44 = ' + port), 'ok');
    }
    build();

    function download() {
      seq.clear();
      seq.add({ from: 'c', to: 's', label: { ar: 'USER ahmed · PASS (واضح)', en: 'USER ahmed · PASS (in the clear)' } });
      seq.add({ from: 's', to: 'c', label: { ar: '331 · 230 Logged in', en: '331 · 230 Logged in' }, dashed: true });
      seq.add({ from: 'c', to: 's', label: { ar: st.mode === 'pasv' ? 'PASV' : 'PORT …', en: st.mode === 'pasv' ? 'PASV' : 'PORT …' } });
      seq.add({ from: 's', to: 'c', label: { ar: st.mode === 'pasv' ? '227 (93,184,216,34,195,44)' : '200 OK', en: st.mode === 'pasv' ? '227 (93,184,216,34,195,44)' : '200 OK' }, dashed: true });
      seq.add({ from: 'c', to: 's', label: { ar: 'TYPE ' + st.type + ' · RETR report.pdf', en: 'TYPE ' + st.type + ' · RETR report.pdf' } });
      seq.add({ from: 's', to: 'c', label: { ar: '150 Opening data connection', en: '150 Opening data connection' }, dashed: true });
      seq.add({ from: st.mode === 'pasv' ? 'c' : 's', to: st.mode === 'pasv' ? 's' : 'c', label: { ar: '[قناة بيانات جديدة على البورت 49964]', en: '[new data channel on port 49964]' } });
      seq.add({ from: 's', to: 'c', label: { ar: '226 Transfer complete', en: '226 Transfer complete' }, dashed: true });
      log.add(api.t('ملف اتنزّل على قناة منفصلة — والرد النهائي على قناة التحكّم.', 'The file moved on a separate channel — and the final reply came on the control channel.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> FTP تصميمه من سنة ١٩٨٥: قناة تحكّم نصّية وقناة بيانات منفصلة لكل ملف. الوضع النشط بيبدأ من السيرفر فبيقع مع NAT، والسلبي بيحل ده لكن بيرجّع عنوان داخلي ساعات. ومفيش تشفير خالص — عشان كده أي FTP حقيقي النهاردة لازم يبقى FTPS أو SFTP.',
      '<b>Takeaway:</b> FTP is a 1985 design: a text control channel and a separate data channel per file. Active mode starts from the server and breaks behind NAT; passive mode fixes that but sometimes returns an internal address. And there is no encryption at all — which is why any real FTP today has to be FTPS or SFTP.'));
  }
});
