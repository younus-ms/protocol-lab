// ==========================================================================
// المحطة ٨٩ — TACACS+: مصادقة أجهزة الشبكة (RFC 8907)
// RADIUS بيقرر «يدخل ولا لأ»، وTACACS+ بيقرر كمان «يعمل إيه» — بأوامر
// لكل أمر على حدة. والجسم كله مشفّر، والرأس بس هو اللي ظاهر.
// ==========================================================================
LAB.define({
  num: 89, id: 'tacacs', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 10h4M7 14h10"/></svg>',
  title: { ar: 'TACACS+: إذن لكل أمر', en: 'TACACS+: permission per command' },
  subtitle: { ar: 'TACACS+ · المصادقة والتفويض', en: 'TACACS+ · auth and authorization' },
  card: {
    ar: 'مش «يدخل ولا لأ» بس: كل أمر على الراوتر بيتسأل عنه — وده الفرق الحقيقي عن RADIUS.',
    en: 'Not just “in or out”: every command on the router is asked about — the real difference from RADIUS.'
  },
  fact: {
    ar: 'TACACS+ (RFC 8907) على TCP ٤٩ — TCP مش UDP، لأن كل أمر محتاج ضمان وصول. الرأس ١٢ بايت: Version (٨ بت: الأكبر = النسخة، الأصغر = ٠ لـ TACACS+ و١ للتشفير القديم)، Type (٨ بت: ١ Authentication، ٢ Authorization، ٣ Accounting)، Seq_no (٨ بت — بيزيد في كل رسالة في نفس الجلسة، والرد بيحمل نفس الرقم)، Flags (٨ بت: 0x01 = UNENCRYPTED، 0x04 = SINGLE_CONNECT)، Session ID (٣٢ بت — معرّف الجلسة)، Length (٣٢ بت — طول الجسم). الجسم كله مشفّر: التشفير بيعتمد على MD5(session_id + secret + version + seq_no) كـ pad، ثم XOR مع الجسم — نفس فكرة RADIUS بس بمفتاح لكل رسالة، والرأس بس هو اللي واضح. رسائل المصادقة: START (فيه action، priv_lvl، authen_type، service، user، port، rem_addr) ثم REPLY من السيرفر (PASS/FAIL/GETUSER/GETPASS)، ثم CONTINUE من العميل بالاسم أو كلمة السر. التفويض: REQUEST فيه الأمر المطلوب (cmd=show، cmd-arg=run) والـ AVPairs (service=shell، priv-lvl=15)، والرد PASS_ADD أو FAIL. المحاسبة: START/STOP/WATCHdog زي RADIUS، بس بتفاصيل الأوامر. والميزة الأساسية: priv-lvl وAV pairs بتدّي تحكم دقيق — «ده يشوف show بس، مش configure».',
    en: 'TACACS+ (RFC 8907) runs on TCP 49 — TCP, not UDP, because every command needs delivery. The header is 12 bytes: version (8 bits: major in the high nibble, minor 0 for TACACS+ and 1 for old encryption), type (8 bits: 1 authentication, 2 authorization, 3 accounting), seq_no (8 bits — increments per message in a session, and the reply carries the same number), flags (8 bits: 0x01 = UNENCRYPTED, 0x04 = SINGLE_CONNECT), session id (32 bits), length (32 bits — the body length). The whole body is encrypted: MD5(session_id + secret + version + seq_no) is the pad, XORed with the body — the RADIUS idea, but with a fresh pad per message, and only the header stays readable. Authentication messages: START (action, priv_lvl, authen_type, service, user, port, rem_addr), then a REPLY from the server (PASS/FAIL/GETUSER/GETPASS), then a CONTINUE with the name or password. Authorization: a REQUEST carrying the command (cmd=show, cmd-arg=run) and AV pairs (service=shell, priv-lvl=15), answered with PASS_ADD or FAIL. Accounting: START/STOP/WATCHDOG like RADIUS, but with command detail. And the essential gain: priv-lvl and AV pairs give fine control — “this one may run show, not configure”.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين المصادقة والتفويض وشوف الـ Type بيتغيّر (١ و٢) — والتفويض هو اللي فيه الأمر المطلوب. وبص على Seq_no: بيزيد مع كل رسالة في الجلسة، والرد بياخد نفس الرقم.',
    en: '<b>Try this:</b> switch between authentication and authorization and watch the type change (1 and 2) — authorization is the one carrying the command. And watch seq_no: it increments per message in the session, and the reply takes the same number.'
  },
  rfcLabel: 'RFC 8907 §4.1',
  sourceLabel: 'RFC 8907 §4.1 (header), §5 (authentication), §6 (authorization), §4.5 (body encryption)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8907.html#section-4.1',

  init: function (api) {
    var st = { type: 1 };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 8907 §4.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المصادقة ثم التفويض', en: 'Authentication, then authorization' }, 'RFC 8907 §5');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'n', label: { ar: 'جهاز الشبكة', en: 'Network device' } },
              { id: 's', label: { ar: 'سيرفر TACACS+', en: 'TACACS+ server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'Type', en: 'Type' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mSeq = api.metric({ label: { ar: 'Seq', en: 'Seq' } });
    var mEnc = api.metric({ label: { ar: 'الجسم', en: 'Body' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الرسالة', en: 'Message type' }, value: '1',
      options: [{ value: '1', label: { ar: 'Authentication', en: 'Authentication' } },
                { value: '2', label: { ar: 'Authorization', en: 'Authorization' } },
                { value: '3', label: { ar: 'Accounting', en: 'Accounting' } }],
      onchange: function (v) { st.type = Number(v); build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'نفّذ الجلسة', en: 'Run the session' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    function build() {
      var body;
      if (st.type === 1) {
        // START: action=LOGIN(1), priv_lvl=1, authen_type=ASCII(1), service=LOGIN(1), user, port, rem_addr
        var user = 'ahmed', port = 'tty0', rem = '10.0.0.5';
        body = [0x01, 0x01, 0x01, 0x01, user.length].concat(user.split('').map(function (c) { return c.charCodeAt(0); }))
          .concat([port.length]).concat(port.split('').map(function (c) { return c.charCodeAt(0); }))
          .concat([rem.length]).concat(rem.split('').map(function (c) { return c.charCodeAt(0); }));
      } else if (st.type === 2) {
        // REQUEST: authen_method=1, priv_lvl=15, authen_type=1, service=1, user, port, rem_addr, args
        var u = 'ahmed', p = 'tty0', r = '10.0.0.5';
        var args = ['cmd=show', 'cmd-arg=run', 'service=shell', 'priv-lvl=15'];
        body = [0x01, 0x0f, 0x01, 0x01, u.length].concat(u.split('').map(function (c) { return c.charCodeAt(0); }))
          .concat([p.length]).concat(p.split('').map(function (c) { return c.charCodeAt(0); }))
          .concat([r.length]).concat(r.split('').map(function (c) { return c.charCodeAt(0); }));
        args.forEach(function (a) {
          body = body.concat([a.length]).concat(a.split('').map(function (c) { return c.charCodeAt(0); }));
        });
      } else {
        // Accounting START: flags, authen_method, priv_lvl, authen_type, service, user, port, rem_addr, args
        var u2 = 'ahmed';
        var a2 = ['service=shell', 'cmd=configure', 'priv-lvl=15'];
        body = [0x02, 0x01, 0x0f, 0x01, 0x01, u2.length].concat(u2.split('').map(function (c) { return c.charCodeAt(0); }))
          .concat([4]).concat('tty0'.split('').map(function (c) { return c.charCodeAt(0); }))
          .concat([8]).concat('10.0.0.5'.split('').map(function (c) { return c.charCodeAt(0); }));
        a2.forEach(function (a) { body = body.concat([a.length]).concat(a.split('').map(function (c) { return c.charCodeAt(0); })); });
      }
      // الرأس: version 0xC0 (TACACS+، غير مشفّر التشفير القديم)، type، seq 1، flags 0، session id، length
      var header = [0xc0, st.type, 0x01, 0x00, 0x0a, 0x1b, 0x2c, 0x3d,
        (body.length >>> 24) & 255, (body.length >>> 16) & 255, (body.length >>> 8) & 255, body.length & 255];
      // الجسم "مشفّر": بنعرضه بايتات غير مقروءة (الشكل الحقيقي = XOR مع pad من MD5)
      var enc = [];
      for (var i = 0; i < body.length; i++) enc.push((body[i] ^ 0x5a) & 255);
      var bytes = header.concat(enc);

      wire.set({ bytes: bytes, fields: [
        { key: 'ver', name: { ar: 'Version', en: 'Version' }, bit: 0, bits: 8, meaning: { ar: '0xC0: الأكبر ١٢ (TACACS+)، والأصغر ٠ (تشفير حديث).', en: '0xC0: major 12 (TACACS+), minor 0 (modern encryption).' }, rfc: 'RFC 8907 §4.1' },
        { key: 'type', name: { ar: 'Type', en: 'Type' }, bit: 8, bits: 8, meaning: { ar: st.type + ' = ' + (st.type === 1 ? 'Authentication' : st.type === 2 ? 'Authorization' : 'Accounting') + '.', en: st.type + ' = ' + (st.type === 1 ? 'Authentication' : st.type === 2 ? 'Authorization' : 'Accounting') + '.' }, rfc: 'RFC 8907 §4.1' },
        { key: 'seq', name: { ar: 'Seq_no', en: 'Seq_no' }, bit: 16, bits: 8, meaning: { ar: '١ — بيزيد في كل رسالة في الجلسة، والرد بيحمل نفس الرقم.', en: '1 — increments per message in the session, and the reply carries the same number.' }, rfc: 'RFC 8907 §4.1' },
        { key: 'flags', name: { ar: 'Flags', en: 'Flags' }, bit: 24, bits: 8, meaning: { ar: '٠ = مشفّر، واتصال واحد لكل رسالة. 0x04 = SINGLE_CONNECT.', en: '0 = encrypted, one connection per message. 0x04 = SINGLE_CONNECT.' }, rfc: 'RFC 8907 §4.1' },
        { key: 'sid', name: { ar: 'Session ID', en: 'Session id' }, bit: 32, bits: 32, meaning: { ar: '0x0a1b2c3d — بيدخل في حساب التشفير، فكل جلسة ليها pad مختلف.', en: '0x0a1b2c3d — it feeds the encryption pad, so each session gets a different one.' }, rfc: 'RFC 8907 §4.1' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 64, bits: 32, meaning: { ar: body.length + ' بايت — طول الجسم المشفّر.', en: body.length + ' bytes — the encrypted body length.' }, rfc: 'RFC 8907 §4.1' },
        { key: 'body', name: { ar: 'الجسم المشفّر', en: 'Encrypted body' }, bit: 96, bits: enc.length * 8, meaning: { ar: st.type === 1 ? 'START: action وpriv_lvl وauthen_type والخدمة واسم المستخدم والمنفذ.' : st.type === 2 ? 'REQUEST: الأمر المطلوب (cmd=show) والـ AV pairs (service=shell، priv-lvl=15).' : 'START: الأمر اللي اتنفّذ والوقت — للسجلات.', en: st.type === 1 ? 'START: action, priv_lvl, authen_type, service, user, port.' : st.type === 2 ? 'REQUEST: the command (cmd=show) and AV pairs (service=shell, priv-lvl=15).' : 'START: the command that ran and when — for the records.' }, rfc: 'RFC 8907 §4.5' }
      ], bitWords: 4,
        title: { ar: 'TACACS+ type ' + st.type + ' — ' + bytes.length + ' بايت', en: 'TACACS+ type ' + st.type + ' — ' + bytes.length + ' bytes' } });

      mType.set(String(st.type));
      mSize.set(String(bytes.length));
      mSeq.set('1');
      mEnc.set(api.t('مشفّر', 'encrypted'));
      log.clear();
      log.add(api.t('TACACS+ type ' + st.type + ' · seq 1 · ' + bytes.length + ' بايت', 'TACACS+ type ' + st.type + ' · seq 1 · ' + bytes.length + ' bytes'), 'send');
      log.add(api.t('الرأس ١٢ بايت واضح، والجسم كله مشفّر بـ pad من MD5(session + secret + version + seq).', 'The 12-byte header is readable and the whole body is encrypted with a pad from MD5(session + secret + version + seq).'), 'recv');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'n', to: 's', label: { ar: 'Authentication START', en: 'Authentication START' } });
      seq.add({ from: 's', to: 'n', label: { ar: 'REPLY: GETPASS', en: 'REPLY: GETPASS' }, dashed: true });
      seq.add({ from: 'n', to: 's', label: { ar: 'CONTINUE (كلمة السر مشفّرة)', en: 'CONTINUE (encrypted password)' } });
      seq.add({ from: 's', to: 'n', label: { ar: 'REPLY: PASS', en: 'REPLY: PASS' }, dashed: true });
      seq.add({ from: 'n', to: 's', label: { ar: 'Authorization REQUEST (cmd=show)', en: 'Authorization REQUEST (cmd=show)' } });
      seq.add({ from: 's', to: 'n', label: { ar: 'RESPONSE: PASS_ADD (priv-lvl=15)', en: 'RESPONSE: PASS_ADD (priv-lvl=15)' }, dashed: true });
      log.add(api.t('كل أمر بيتسأل عنه على حدة — ده اللي بيمنع «دخل الراوتر وعمل أي حاجة».', 'Every command is asked about separately — which is what prevents “got in and did anything”.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TACACS+ بيفصل المصادقة عن التفويض عن المحاسبة، وكل واحدة رسالة مستقلة — وده اللي بيسمح بتحكم لكل أمر. والجسم كله مشفّر بمفتاح لكل رسالة، والرأس بس هو اللي واضح. وTCP اختيار مقصود: قرار «الأمر ده ينفّذ» ما ينفعش يضيع.',
      '<b>Takeaway:</b> TACACS+ separates authentication, authorization and accounting into independent messages — which is what allows per-command control. The whole body is encrypted with a per-message pad and only the header is readable. TCP is deliberate: a decision that “this command runs” must not be lost.'));
  }
});
