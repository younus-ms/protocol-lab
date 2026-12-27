// ==========================================================================
// المحطة ٣٩ — SSH: المصادقة والقنوات (RFC 4252, RFC 4254)
// بعد ما النقل يتأمّن، بيتبقى سؤالين: مين إنت (مصادقة)، وإيه اللي عايز
// تعمله (قناة). والقناة مش "اتصال": هي نافذة مشتركة بيتنقل فيها البيانات.
// ==========================================================================
LAB.define({
  num: 39, id: 'ssh-auth', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="8" r="3"/><path d="M3 20c0-3 2.2-5 5-5s5 2 5 5"/><path d="M15 9l2 2 4-4"/></svg>',
  title: { ar: 'SSH: مين إنت وإيه اللي عايزه', en: 'SSH: who you are and what you want' },
  subtitle: { ar: 'SSH · publickey والقنوات', en: 'SSH · publickey and channels' },
  card: {
    ar: 'المصادقة بالمفتاح: العميل بيوقّع على جلسة معيّنة، مش بيبعت سرّ. والقناة نافذة بتتحاسب بالبايت.',
    en: 'Key authentication: the client signs a specific session, it never sends a secret. And a channel is a window counted in bytes.'
  },
  fact: {
    ar: 'بعد NEWKEYS بيبعت العميل SERVICE_REQUEST (٥) بطلب "ssh-userauth"، وبعدها USERAUTH_REQUEST (٥٠): اسم المستخدم، اسم الخدمة "ssh-connection"، الطريقة ("publickey" أو "password" أو "keyboard-interactive")، وبعدها حسب الطريقة. في publickey: بايت boolean (فيه توقيع ولا لأ)، اسم الخوارزمية (ssh-ed25519 أو rsa-sha2-256)، ثم blob المفتاح العام، ولو فيه توقيع: نص فيه التوقيع. السيرفر يقدر يرد USERAUTH_PK_OK (٦٠) الأول لو حابب يتأكد إن المفتاح مقبول قبل ما العميل يبعت التوقيع. التوقيع مش على رسالة عشوائية: هو توقيع على session_id || USERAUTH_REQUEST كاملة — فمينفعش حد يعيد استخدامه في جلسة تانية. بعد المصادقة الناجحة (USERAUTH_SUCCESS ٥٢) بيبدأ بروتوكول الاتصال (RFC 4254): CHANNEL_OPEN (٩٠) بنوع "session"، وCHANNEL_REQUEST (٩٨) بطلب "pty-req" أو "shell" أو "exec"، ثم CHANNEL_DATA (٩٤). كل قناة ليها نافذة (window) وحجم أقصى للحزمة، والطرف المستقبِل بيبعت CHANNEL_WINDOW_ADJUST (٩٣) كل ما يستهلك بيانات — يعني التدفّق متحكّم فيه زي TCP بالظبط. وCHANNEL_CLOSE (٩٧) وCHANNEL_EOF (٩٦) بينهوا القناة، وSSH_MSG_GLOBAL_REQUEST (٨٠) للطلبات العامة زي tcpip-forward (اللي بتعمل -L و-R).',
    en: 'After NEWKEYS the client sends SERVICE_REQUEST (5) asking for “ssh-userauth”, then USERAUTH_REQUEST (50): user name, service “ssh-connection”, method (“publickey”, “password” or “keyboard-interactive”), then method-specific fields. For publickey: a boolean (whether a signature follows), the algorithm name (ssh-ed25519 or rsa-sha2-256), the public key blob, and if signing, a string with the signature. The server may first answer USERAUTH_PK_OK (60) to confirm the key is acceptable before the client signs. The signature is not over a random message: it signs session_id || the whole USERAUTH_REQUEST, so nobody can reuse it in another session. After USERAUTH_SUCCESS (52) the connection protocol (RFC 4254) starts: CHANNEL_OPEN (90) of type “session”, CHANNEL_REQUEST (98) asking for “pty-req”, “shell” or “exec”, then CHANNEL_DATA (94). Each channel has a window and a maximum packet size, and the receiver sends CHANNEL_WINDOW_ADJUST (93) as data is consumed — flow control, just like TCP. CHANNEL_CLOSE (97) and CHANNEL_EOF (96) end the channel, and SSH_MSG_GLOBAL_REQUEST (80) carries requests like tcpip-forward (which implements -L and -R).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار «publickey» واضغط «المصادقة» وشوف البايتات: المفتاح العام هو اللي بيتحسب، والتوقيع في الآخر على الجلسة كلها. بعد كده اختار «password» وشوف الفرق: السرّ بيتبعت (مشفّر على مستوى النقل، بس مفيش توقيع). وبص على نافذة القناة وهي بتنقص وبتزيد.',
    en: '<b>Try this:</b> pick “publickey” and press authenticate and read the bytes: the public key is what travels, and the signature at the end covers the whole session. Then pick “password” and see the difference: a secret is sent (encrypted by the transport, but no signature). Watch the channel window drop and top up.'
  },
  rfcLabel: 'RFC 4252',
  sourceLabel: 'RFC 4252 §7 (publickey), RFC 4253 §10 (service request), RFC 4254 §5 (channels), §5.2 (window)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4252.html#section-7',

  init: function (api) {
    var st = { method: 'publickey', window: 2097152 };

    var wireBody = api.card('wire', { ar: 'USERAUTH_REQUEST', en: 'USERAUTH_REQUEST' }, 'RFC 4252 §7');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'من المصادقة للقناة', en: 'From auth to a channel' }, 'RFC 4254');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mMethod = api.metric({ label: { ar: 'الطريقة', en: 'Method' } });
    var mWin = api.metric({ label: { ar: 'نافذة القناة', en: 'Channel window' }, unit: 'B' });
    var mPkts = api.metric({ label: { ar: 'حزم القناة', en: 'Channel packets' } });
    var mSig = api.metric({ label: { ar: 'توقيع', en: 'Signature' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'طريقة المصادقة', en: 'Auth method' }, value: 'publickey',
      options: [{ value: 'publickey', label: { ar: 'publickey', en: 'publickey' } },
                { value: 'password', label: { ar: 'password', en: 'password' } }],
      onchange: function (v) { st.method = v; build(); }
    });
    var authBtn = api.ui.button(api.panel, {
      label: { ar: 'المصادقة', en: 'Authenticate' }, kind: 'primary', wide: true,
      onclick: function () { auth(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت ٥١٢ كيلو من البيانات', en: 'Send 512 KiB of data' }, wide: true,
      onclick: function () { pump(); }
    });

    function str(s) {
      var b = [(s.length >> 24) & 255, (s.length >> 16) & 255, (s.length >> 8) & 255, s.length & 255];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return b;
    }

    function build() {
      var user = str('deploy');
      var service = str('ssh-connection');
      var bytes, fields;
      if (st.method === 'publickey') {
        var alg = str('ssh-ed25519');
        // blob المفتاح: نوع + ٣٢ بايت مفتاح
        var keyBlob = [0x00, 0x00, 0x00, 0x0b];
        'ssh-ed25519'.split('').forEach(function (ch) { keyBlob.push(ch.charCodeAt(0)); });
        keyBlob = keyBlob.concat([0x00, 0x00, 0x00, 0x20]);
        for (var i = 0; i < 32; i++) keyBlob.push((0x80 + i * 3) & 255);
        var keyStr = [(keyBlob.length >> 24) & 255, (keyBlob.length >> 16) & 255, (keyBlob.length >> 8) & 255, keyBlob.length & 255].concat(keyBlob);
        var sig = [0x00, 0x00, 0x00, 0x40];
        for (var j = 0; j < 64; j++) sig.push((0x11 + j * 5) & 255);
        var method = str('publickey');
        var body = [1].concat(user, service, method, [1], alg, keyStr, [(sig.length >> 24) & 255, (sig.length >> 16) & 255, (sig.length >> 8) & 255, sig.length & 255], sig);
        bytes = body;
        var offUser = 1, offSvc = offUser + user.length, offMethod = offSvc + service.length;
        var offBool = offMethod + method.length, offAlg = offBool + 1, offKey = offAlg + alg.length, offSig = offKey + keyStr.length;
        fields = [
          { key: 'msg', name: { ar: 'رقم الرسالة', en: 'Message number' }, bit: 0, bits: 8, meaning: { ar: '٥٠ = USERAUTH_REQUEST.', en: '50 = USERAUTH_REQUEST.' }, rfc: 'RFC 4252 §5' },
          { key: 'user', name: { ar: 'اسم المستخدم', en: 'User name' }, bit: offUser * 8, bits: user.length * 8, meaning: { ar: 'نص بطول ٤ بايت ثم الحروف — "deploy".', en: 'A 4-byte length then the characters — “deploy”.' }, rfc: 'RFC 4252 §5' },
          { key: 'svc', name: { ar: 'الخدمة', en: 'Service' }, bit: offSvc * 8, bits: service.length * 8, meaning: { ar: '"ssh-connection" — الخدمة اللي بعد المصادقة.', en: '“ssh-connection” — the service that follows authentication.' }, rfc: 'RFC 4252 §5' },
          { key: 'method', name: { ar: 'الطريقة', en: 'Method' }, bit: offMethod * 8, bits: method.length * 8, meaning: { ar: '"publickey".', en: '“publickey”.' }, rfc: 'RFC 4252 §7' },
          { key: 'hasSig', name: { ar: 'فيه توقيع؟', en: 'Has signature?' }, bit: offBool * 8, bits: 8, meaning: { ar: '١ = التوقيع جاي في الآخر (لو ٠ يبقى مجرد اختبار للمفتاح).', en: '1 = a signature follows (0 would just probe whether the key is acceptable).' }, rfc: 'RFC 4252 §7' },
          { key: 'alg', name: { ar: 'الخوارزمية', en: 'Algorithm' }, bit: offAlg * 8, bits: alg.length * 8, meaning: { ar: '"ssh-ed25519".', en: '“ssh-ed25519”.' }, rfc: 'RFC 8332' },
          { key: 'key', name: { ar: 'المفتاح العام', en: 'Public key blob' }, bit: offKey * 8, bits: keyStr.length * 8, meaning: { ar: 'blob كامل: نوع المفتاح ثم ٣٢ بايت — المفتاح العام مش سرّ.', en: 'The whole blob: key type then 32 bytes — a public key is not a secret.' }, rfc: 'RFC 4253 §6.6' },
          { key: 'sig', name: { ar: 'التوقيع', en: 'Signature' }, bit: offSig * 8, bits: (bytes.length - offSig) * 8, meaning: { ar: 'توقيع على session_id || الرسالة كاملة — مربوط بالجلسة، ما ينفعش يتعاد.', en: 'A signature over session_id || the whole message — bound to this session, not reusable.' }, rfc: 'RFC 4252 §7' }
        ];
        mSig.set('64');
      } else {
        var pw = str('hunter2');
        var method2 = str('password');
        var body2 = [1].concat(user, service, method2, [0], pw); // boolean FALSE قبل كلمة السر
        bytes = body2;
        var oU = 1, oS = oU + user.length, oM = oS + service.length, oB = oM + method2.length, oP = oB + 1;
        fields = [
          { key: 'msg', name: { ar: 'رقم الرسالة', en: 'Message number' }, bit: 0, bits: 8, meaning: { ar: '٥٠ = USERAUTH_REQUEST.', en: '50 = USERAUTH_REQUEST.' }, rfc: 'RFC 4252 §5' },
          { key: 'user', name: { ar: 'اسم المستخدم', en: 'User name' }, bit: oU * 8, bits: user.length * 8, meaning: { ar: '"deploy".', en: '“deploy”.' }, rfc: 'RFC 4252 §5' },
          { key: 'svc', name: { ar: 'الخدمة', en: 'Service' }, bit: oS * 8, bits: service.length * 8, meaning: { ar: '"ssh-connection".', en: '“ssh-connection”.' }, rfc: 'RFC 4252 §5' },
          { key: 'method', name: { ar: 'الطريقة', en: 'Method' }, bit: oM * 8, bits: method2.length * 8, meaning: { ar: '"password".', en: '“password”.' }, rfc: 'RFC 4252 §8' },
          { key: 'chg', name: { ar: 'تغيير كلمة السر؟', en: 'Change password?' }, bit: oB * 8, bits: 8, meaning: { ar: '٠ = لأ، دي كلمة سر عادية.', en: '0 = no, this is an ordinary password.' }, rfc: 'RFC 4252 §8' },
          { key: 'pw', name: { ar: 'كلمة السر', en: 'Password' }, bit: oP * 8, bits: pw.length * 8, meaning: { ar: 'بتتبعت مشفّرة على مستوى النقل — بس مفيش توقيع، والسرّ نفسه عدّى على السلك.', en: 'Sent encrypted by the transport — but there is no signature, and the secret itself crossed the wire.' }, rfc: 'RFC 4252 §8' }
        ];
        mSig.set('0');
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: 'USERAUTH_REQUEST (' + st.method + ') — ' + bytes.length + ' بايت', en: 'USERAUTH_REQUEST (' + st.method + ') — ' + bytes.length + ' bytes' } });
      mMethod.set(st.method);
    }
    build();

    function auth() {
      seq.add({ from: 'c', to: 's', label: { ar: 'USERAUTH_REQUEST ٥٠ — ' + st.method, en: 'USERAUTH_REQUEST 50 — ' + st.method } });
      seq.add({ from: 's', to: 'c', label: { ar: 'USERAUTH_SUCCESS ٥٢', en: 'USERAUTH_SUCCESS 52' }, dashed: true });
      log.add(api.t('مصادقة ناجحة بـ ' + st.method, 'Authenticated with ' + st.method), 'ok');
      seq.add({ from: 'c', to: 's', label: { ar: 'CHANNEL_OPEN ٩٠ — session', en: 'CHANNEL_OPEN 90 — session' } });
      seq.add({ from: 's', to: 'c', label: { ar: 'CHANNEL_OPEN_CONFIRMATION ٩١ — window 2 MiB', en: 'CHANNEL_OPEN_CONFIRMATION 91 — window 2 MiB' }, dashed: true });
      seq.add({ from: 'c', to: 's', label: { ar: 'CHANNEL_REQUEST ٩٨ — pty-req + shell', en: 'CHANNEL_REQUEST 98 — pty-req + shell' } });
      st.window = 2097152;
      mWin.set(String(st.window));
      mPkts.set('0');
      authBtn.disable(true);
      setTimeout(function () { authBtn.disable(false); }, 500);
    }

    function pump() {
      var chunk = 32768, sent = 0;
      var t = setInterval(function () {
        st.window -= chunk; sent += chunk;
        seq.add({ from: 'c', to: 's', label: { ar: 'CHANNEL_DATA ٩٤ — ٣٢ ك.ب', en: 'CHANNEL_DATA 94 — 32 KiB' }, dashed: true });
        if (st.window <= 1048576) {
          st.window += 1048576;
          seq.add({ from: 's', to: 'c', label: { ar: 'WINDOW_ADJUST ٩٣ — +١ م.ب', en: 'WINDOW_ADJUST 93 — +1 MiB' }, dashed: true });
          log.add(api.t('النافذة قربت تخلص — السيرفر وسّعها. التدفّق متحكّم فيه بالبايت.', 'The window ran low — the server widened it. Flow control is counted in bytes.'), 'ok');
        }
        mWin.set(String(st.window));
        mPkts.set(String(Math.round(sent / chunk)));
        if (sent >= 524288) clearInterval(t);
      }, 240);
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SSH مابيبعتش سرّ في المصادقة بالمفتاح: بيبعت توقيع مربوط بجلسة معيّنة. والقناة مش اتصال — نافذة بالبايت بيتوسّعها المستقبِل، وده اللي بيمنع طرف سريع إنه يغرق طرف بطيء.',
      '<b>Takeaway:</b> SSH sends no secret when authenticating with a key: it sends a signature bound to one specific session. And a channel is not a connection — it is a byte window the receiver widens, which is what stops a fast side from drowning a slow one.'));
  }
});
