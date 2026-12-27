// ==========================================================================
// المحطة ٨١ — OAuth 2.0: كود التفويض وPKCE (RFC 6749 §4.1, RFC 7636)
// OAuth مش تسجيل دخول: ده تفويض — التطبيق بياخد إذن محدود بدل كلمة السر.
// والكود في العنوان، والتبادل في الخلفية، وPKCE بيقفل ثغرة الاعتراض.
// ==========================================================================
LAB.define({
  num: 81, id: 'oauth-code', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="12" r="3"/><path d="M11 12h9M17 12v3M20 12v2"/></svg>',
  title: { ar: 'OAuth: كود التفويض وPKCE', en: 'OAuth: the authorization code and PKCE' },
  subtitle: { ar: 'OAuth 2.0 · التفويض', en: 'OAuth 2.0 · authorization' },
  card: {
    ar: 'الكود بيروح للواجهة في العنوان، والتبادل بيتم في الخلفية — وPKCE بيمنع أي حد يعترض الكود يستخدمه.',
    en: 'The code travels to the front end in the URL and is exchanged in the back — and PKCE stops anyone who intercepts the code from using it.'
  },
  fact: {
    ar: 'OAuth 2.0 (RFC 6749) بيفصل الأدوار: صاحب المورد (المستخدم)، العميل (التطبيق)، سيرفر التفويض، وسيرفر المورد. مسار كود التفويض (§4.1): (١) التطبيق يوجّه المستخدم لـ /authorize مع response_type=code وclient_id وredirect_uri وscope وstate (قيمة عشوائية ضد CSRF). (٢) المستخدم يوافق، والسيرفر يرجّعه لـ redirect_uri ومعاه code وstate. (٣) التطبيق (في الخلفية) يبعت POST لـ /token مع grant_type=authorization_code وcode وredirect_uri وclient_id، والـ client_secret لو تطبيق سري. (٤) الرد: access_token وtoken_type=Bearer وexpires_in وrefresh_token (اختياري). ليه كود مش توكن مباشرة؟ لأن الكود بيعدّي في المتصفح والتاريخ والـ logs — والكود بيتستخدم مرة واحدة وبيتبدّل بسرّ في قناة خلفية. PKCE (RFC 7636): التطبيق يولّد code_verifier عشوائي (٤٣–١٢٨ حرف)، ويبعت SHA-256 له (code_challenge مع code_challenge_method=S256) في الطلب الأول، ويبعت الـ verifier نفسه في طلب التوكين — فلو حد اعترض الكود، مش عنده الـ verifier. ودي إلزامية للتطبيقات العامة (بدون client_secret) زي تطبيقات الموبايل.',
    en: 'OAuth 2.0 (RFC 6749) separates the roles: the resource owner (the user), the client (the app), the authorization server and the resource server. The authorization code flow (§4.1): (1) the app sends the user to /authorize with response_type=code, client_id, redirect_uri, scope and state (a random value against CSRF). (2) The user consents and the server redirects back to redirect_uri with code and state. (3) The app (server side) POSTs to /token with grant_type=authorization_code, code, redirect_uri and client_id, plus client_secret for a confidential client. (4) The reply: access_token, token_type=Bearer, expires_in and optionally refresh_token. Why a code rather than a token directly? Because the code crosses the browser, its history and its logs — and the code is single-use and exchanged for a secret over a back channel. PKCE (RFC 7636): the app generates a random code_verifier (43–128 characters) and sends its SHA-256 (code_challenge with code_challenge_method=S256) in the first request, then the verifier itself in the token request — so whoever intercepts the code has nothing to redeem. It is mandatory for public clients (no client_secret) such as mobile apps.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين «مع PKCE» و«بدون» وشوف طلب التفويض وطلب التوكين بيتغيّروا. وبص على state: قيمة عشوائية بترجع زي ما هي — من غيرها ممكن حد يلزق كود بتاعه في متصفحك.',
    en: '<b>Try this:</b> switch PKCE on and off and watch the authorization request and the token request change. And look at state: a random value returned unchanged — without it someone can graft their own code into your browser.'
  },
  rfcLabel: 'RFC 6749 §4.1',
  sourceLabel: 'RFC 6749 §4.1 (code flow), §4.1.3 (token request), §10.12 (CSRF and state), RFC 7636 (PKCE), RFC 6750 (Bearer)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1',

  init: function (api) {
    var st = { pkce: true, step: 0 };

    var wireBody = api.card('wire', { ar: 'الطلب على السلك', en: 'The request on the wire' }, 'RFC 6749 §4.1.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المسار', en: 'The flow' }, 'RFC 6749 §4.1');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'u', label: { ar: 'المتصفح', en: 'Browser' } },
              { id: 'a', label: { ar: 'سيرفر التفويض', en: 'Auth server' } },
              { id: 'c', label: { ar: 'التطبيق (خلفية)', en: 'App (back end)' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mStep = api.metric({ label: { ar: 'الخطوة', en: 'Step' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mPkce = api.metric({ label: { ar: 'PKCE', en: 'PKCE' } });
    var mScope = api.metric({ label: { ar: 'Scope', en: 'Scope' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'PKCE', en: 'PKCE' }, value: true,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { st.pkce = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'الخطوة اللي بعدها', en: 'Next step' }, kind: 'primary', wide: true,
      onclick: function () { step(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'من الأول', en: 'Reset' }, wide: true,
      onclick: function () { st.step = 0; seq.clear(); log.clear(); build(); }
    });

    var CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'; // SHA-256 لـ verifier نموذجي (من RFC 7636)

    function build() {
      var text, fields;
      if (st.step === 0) {
        text = 'GET /authorize?response_type=code&client_id=app-42&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20email&state=x7f2k9' + (st.pkce ? '&code_challenge=' + CHALLENGE + '&code_challenge_method=S256' : '');
        fields = [
          { key: 'line', name: { ar: 'سطر الطلب', en: 'Request line' }, bit: 0, bits: 33 * 8, meaning: { ar: 'GET على /authorize — الطلب بيروح للمتصفح مش للـ API.', en: 'A GET to /authorize — the request goes through the browser, not the API.' }, rfc: 'RFC 6749 §4.1.1' },
          { key: 'rt', name: { ar: 'response_type', en: 'response_type' }, bit: 33 * 8, bits: (text.length - 33) * 8, meaning: { ar: 'code — عايزين كود، مش توكن.', en: 'code — we want a code, not a token.' }, rfc: 'RFC 6749 §3.1.1' },
          { key: 'state', name: { ar: 'state', en: 'state' }, bit: (text.length - 24) * 8, bits: 22 * 8, meaning: { ar: 'x7f2k9 — بيرجع زي ما هو، ولو اختلف يبقى الرد مش من طلبنا (CSRF).', en: 'x7f2k9 — returned unchanged; a mismatch means the reply is not ours (CSRF).' }, rfc: 'RFC 6749 §10.12' }
        ];
        if (st.pkce) fields.push({ key: 'pkce', name: { ar: 'code_challenge', en: 'code_challenge' }, bit: (text.length - 24 - 88) * 8, bits: (text.length - 24 - 88) * 8 >= 0 ? 0 : 0, meaning: { ar: 'SHA-256 للـ verifier — السيرفر هيقارنه في خطوة التوكين.', en: 'The SHA-256 of the verifier — the server compares it at the token step.' }, rfc: 'RFC 7636 §4.2' });
      } else if (st.step === 1) {
        text = 'HTTP/1.1 302 Found\r\nLocation: https://app.example/cb?code=SplxlOBeZQQYbYS6WxSbIA&state=x7f2k9';
        fields = [
          { key: 'code', name: { ar: 'code', en: 'code' }, bit: 0, bits: 40 * 8, meaning: { ar: 'كود قصير العمر (عادة ١٠ دقايق) وبيتستخدم مرة واحدة بس.', en: 'A short-lived code (usually 10 minutes) that works exactly once.' }, rfc: 'RFC 6749 §4.1.2' },
          { key: 'state', name: { ar: 'state', en: 'state' }, bit: 40 * 8, bits: (text.length - 40) * 8, meaning: { ar: 'لازم يطابق اللي بعتناه بالحرف.', en: 'Must match the one we sent exactly.' }, rfc: 'RFC 6749 §4.1.2' }
        ];
      } else {
        text = 'POST /token\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ngrant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&client_id=app-42' + (st.pkce ? '&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' : '');
        fields = [
          { key: 'post', name: { ar: 'طلب التوكين', en: 'Token request' }, bit: 0, bits: 40 * 8, meaning: { ar: 'POST من الخلفية — الكود ما بيعدّيش في المتصفح تاني.', en: 'A POST from the back end — the code never crosses the browser again.' }, rfc: 'RFC 6749 §4.1.3' },
          { key: 'code', name: { ar: 'code', en: 'code' }, bit: 40 * 8, bits: 40 * 8, meaning: { ar: 'نفس الكود اللي وصل في الـ redirect.', en: 'The same code that arrived in the redirect.' }, rfc: 'RFC 6749 §4.1.3' },
          { key: 'verifier', name: { ar: 'code_verifier', en: 'code_verifier' }, bit: (text.length - 60) * 8, bits: st.pkce ? 60 * 8 : 0, meaning: { ar: 'السرّ الأصلي: السيرفر بيحسب SHA-256 له ويقارنه بالـ challenge — لو مش مطابق يرفض.', en: 'The original secret: the server hashes it and compares against the challenge — a mismatch is rejected.' }, rfc: 'RFC 7636 §4.5' }
        ];
      }
      var bytes = [];
      for (var i = 0; i < text.length; i++) bytes.push(text.charCodeAt(i) & 127);
      wire.set({ bytes: bytes, fields: fields.filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'الخطوة ' + (st.step + 1) + ' — ' + bytes.length + ' بايت', en: 'Step ' + (st.step + 1) + ' — ' + bytes.length + ' bytes' } });
      mStep.set(String(st.step + 1));
      mSize.set(String(bytes.length));
      mPkce.set(st.pkce ? api.t('مفعّل', 'on') : api.t('مقفول', 'off'));
      mScope.set('openid email');
      log.clear();
      if (!st.pkce) log.add(api.t('بلا PKCE: أي حد يعترض الكود (تاريخ المتصفح، log، بروكسي) يقدر يستبدله بتوكن.', 'Without PKCE: anyone who intercepts the code (browser history, logs, a proxy) can redeem it.'), 'warn');
      else log.add(api.t('PKCE: الكود لوحده ما ينفعش — لازم الـ verifier اللي عمره ما خرج من التطبيق.', 'PKCE: the code alone is useless — it needs the verifier that never left the app.'), 'ok');
    }
    build();

    function step() {
      if (st.step >= 2) return;
      st.step++;
      build();
      if (st.step === 1) {
        seq.add({ from: 'u', to: 'a', label: { ar: 'GET /authorize (state + challenge)', en: 'GET /authorize (state + challenge)' } });
        seq.add({ from: 'a', to: 'u', label: { ar: '302 → redirect_uri?code=…&state=…', en: '302 → redirect_uri?code=…&state=…' }, dashed: true });
      } else {
        seq.add({ from: 'c', to: 'a', label: { ar: 'POST /token (code + verifier)', en: 'POST /token (code + verifier)' } });
        seq.add({ from: 'a', to: 'c', label: { ar: '200 {access_token, expires_in, refresh_token}', en: '200 {access_token, expires_in, refresh_token}' }, dashed: true });
        log.add(api.t('التوكن بيروح لسيرفر المورد في ترويسة Authorization: Bearer — مش في العنوان.', 'The token goes to the resource server in an Authorization: Bearer header — never in the URL.'), 'recv');
      }
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> OAuth بيفصل الإذن عن كلمة السر: المستخدم بيوافق على scope، والتطبيق بياخد توكن محدود بيه. والكود في المسار والسرّ في الخلفية، وPKCE بيقفل الاعتراض. وأهم قاعدة عملية: التوكين ما يعدّيش في العنوان — لأن العناوين بتتسجل في كل مكان.',
      '<b>Takeaway:</b> OAuth separates permission from password: the user consents to a scope and the app gets a token limited to it. The code crosses the front channel and the secret stays in the back, with PKCE closing interception. And the practical rule: a token never travels in a URL — URLs are logged everywhere.'));
  }
});
