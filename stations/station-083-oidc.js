// ==========================================================================
// المحطة ٨٣ — OpenID Connect: طبقة الهوية فوق OAuth
// OAuth بيقول "التطبيق عنده إذن"، مش "مين المستخدم". OIDC بيضيف id_token
// بيقول مين، وendpoint اكتشاف بيعرّف كل حاجة من غير توثيق خارجي.
// ==========================================================================
LAB.define({
  num: 83, id: 'oidc', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="8" r="3"/><path d="M6 20c0-3.3 2.7-6 6-6s6 2.7 6 6"/></svg>',
  title: { ar: 'OIDC: مين المستخدم فعلًا', en: 'OIDC: who the user actually is' },
  subtitle: { ar: 'OpenID Connect · الهوية', en: 'OpenID Connect · identity' },
  card: {
    ar: 'OAuth بيقول «عنده إذن»، وOIDC بيضيف id_token بيقول «ده فلان» — والاتنين على نفس المسار.',
    en: 'OAuth says “it has permission”, and OIDC adds an id_token saying “this is who” — on the same flow.'
  },
  fact: {
    ar: 'OpenID Connect 1.0 بيبني على OAuth 2.0 وبيضيف: (١) scope باسم openid — من غيره مفيش OIDC خالص. (٢) id_token: JWT بيتوقّع من مزوّد الهوية، وفيه iss (المزوّد)، sub (معرّف المستخدم عنده — ثابت وما بيتغيّرش)، aud (client_id التطبيق)، exp، iat، nonce (قيمة من التطبيق لمنع إعادة الإرسال)، وat_hash (نصف هاش الـ access_token). (٣) endpoint الـ userinfo بيرجّع claims إضافية (name، email، picture) لو الـ scope طلبها. (٤) الاكتشاف: /.well-known/openid-configuration بيرجّع JSON فيه authorization_endpoint وtoken_endpoint وjwks_uri وissuer وscopes_supported — فالتطبيق ما بيحتاجش أي إعداد يدوي. (٥) الـ JWKS: مفاتيح عامة بتتغيّر، والتطبيق بيقراها من jwks_uri ويختار المفتاح بـ kid. الفرق الجوهري عن OAuth: الـ access_token مش معرّف مستخدم — هو تصريح للـ API، وممكن يكون opaque. الـ id_token هو اللي بيقول مين، ولازم التطبيق يتحقق من توقيعه وiss وaud وexp وnonce. والـ sub هو المفتاح اللي تتخزنه — مش الإيميل، لأن الإيميل ممكن يتغيّر.',
    en: 'OpenID Connect 1.0 builds on OAuth 2.0 and adds: (1) a scope named openid — without it there is no OIDC at all. (2) An id_token: a JWT signed by the identity provider, holding iss (the provider), sub (the user’s identifier there — stable and unchanging), aud (the app’s client_id), exp, iat, nonce (a value from the app against replay), and at_hash (half the hash of the access token). (3) A userinfo endpoint returning more claims (name, email, picture) when the scope asked for them. (4) Discovery: /.well-known/openid-configuration returns JSON with authorization_endpoint, token_endpoint, jwks_uri, issuer and scopes_supported — so the app needs no manual configuration. (5) JWKS: rotating public keys that the app reads from jwks_uri and selects by kid. The essential difference from OAuth: an access_token is not a user identity — it is a grant to an API and may be opaque. The id_token is what says who, and the app must verify its signature plus iss, aud, exp and nonce. And the sub is what you store — not the email, which can change.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الـ discovery document وid_token وشوف الفرق: الأول إعدادات، والتاني هوية موقّعة. وبص على sub: معرّف ثابت — تخزّنه هو مش الإيميل.',
    en: '<b>Try this:</b> switch between the discovery document and the id_token and see the difference: the first is configuration, the second is a signed identity. And look at sub: a stable identifier — store that, not the email.'
  },
  rfcLabel: 'OIDC Core §2',
  sourceLabel: 'OpenID Connect Core 1.0 §2 (id_token), §3 (code flow), §5.1 (standard claims), OIDC Discovery 1.0 §3',
  sourceUrl: 'https://openid.net/specs/openid-connect-core-1_0.html#IDToken',

  init: function (api) {
    var st = { view: 'discovery' };

    var wireBody = api.card('wire', { ar: 'الرد على السلك', en: 'The response on the wire' }, 'OIDC Core §2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'claims الـ id_token', en: 'id_token claims' }, 'OIDC Core §2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'Claim', en: 'Claim' }, { ar: 'المعنى', en: 'Meaning' }, { ar: 'مثال', en: 'Example' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mView = api.metric({ label: { ar: 'المعروض', en: 'Showing' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mAlg = api.metric({ label: { ar: 'alg', en: 'alg' } });
    var mSub = api.metric({ label: { ar: 'sub', en: 'sub' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'اللي تشوفه', en: 'What you look at' }, value: 'discovery',
      options: [{ value: 'discovery', label: { ar: 'الاكتشاف', en: 'Discovery' } },
                { value: 'idtoken', label: { ar: 'id_token', en: 'id_token' } },
                { value: 'userinfo', label: { ar: 'userinfo', en: 'userinfo' } }],
      onchange: function (v) { st.view = v; build(); }
    });

    function build() {
      var text;
      if (st.view === 'discovery') {
        text = JSON.stringify({
          issuer: 'https://auth.example.com',
          authorization_endpoint: 'https://auth.example.com/authorize',
          token_endpoint: 'https://auth.example.com/token',
          userinfo_endpoint: 'https://auth.example.com/userinfo',
          jwks_uri: 'https://auth.example.com/.well-known/jwks.json',
          scopes_supported: ['openid', 'profile', 'email'],
          id_token_signing_alg_values_supported: ['RS256', 'ES256']
        });
        mView.set('discovery');
        mAlg.set('RS256');
        mSub.set('—');
        tbl.set([
          { cells: ['issuer', api.t('مين المزوّد — لازم يطابق iss في التوكين', 'who the provider is — must match iss in the token'), 'https://auth.example.com'], on: true },
          { cells: ['jwks_uri', api.t('مكان المفاتيح العامة', 'where the public keys are'), '/.well-known/jwks.json'] },
          { cells: ['scopes', api.t('الصلاحيات المتاحة', 'available scopes'), 'openid profile email'] }
        ]);
      } else if (st.view === 'idtoken') {
        var payload = JSON.stringify({
          iss: 'https://auth.example.com', sub: '248289761001', aud: 'app-42',
          exp: 1766700900, iat: 1766700000, nonce: 'n-0S6_WzA2Mj',
          name: 'Ahmed Salem', email: 'ahmed@example.com', email_verified: true
        });
        var b = btoa(unescape(encodeURIComponent(payload))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        var h = btoa(JSON.stringify({ alg: 'RS256', kid: 'k-2024', typ: 'JWT' })).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        var sig = '';
        for (var i = 0; i < 342; i++) sig += 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.charAt((i * 11 + 5) % 64);
        text = h + '.' + b + '.' + sig;
        mView.set('id_token');
        mAlg.set('RS256');
        mSub.set('248289761001');
        tbl.set([
          { cells: ['iss', api.t('المزوّد', 'the provider'), 'https://auth.example.com'] },
          { cells: ['sub', api.t('معرّف المستخدم — ثابت، وده اللي تتخزنه', 'the user id — stable, and the thing you store'), '248289761001'], on: true },
          { cells: ['aud', api.t('التطبيق المقصود — لازم يطابق client_id', 'the intended app — must equal client_id'), 'app-42'] },
          { cells: ['nonce', api.t('اللي بعتناه في الطلب — ضد إعادة الإرسال', 'what we sent in the request — against replay'), 'n-0S6_WzA2Mj'] },
          { cells: ['at_hash', api.t('نصف هاش الـ access_token', 'half the hash of the access token'), '…'] }
        ]);
      } else {
        text = JSON.stringify({ sub: '248289761001', name: 'Ahmed Salem', given_name: 'Ahmed', email: 'ahmed@example.com', email_verified: true, locale: 'ar-EG' });
        mView.set('userinfo');
        mAlg.set('—');
        mSub.set('248289761001');
        tbl.set([
          { cells: ['sub', api.t('لازم يطابق sub في الـ id_token', 'must equal sub in the id_token'), '248289761001'], on: true },
          { cells: ['email', api.t('إيميل — ممكن يتغيّر، فما تعتمدش عليه كمفتاح', 'an email — it can change, so never use it as a key'), 'ahmed@example.com'] },
          { cells: ['email_verified', api.t('هل اتأكد؟', 'was it verified?'), 'true'] }
        ]);
      }
      var bytes = [];
      for (var k = 0; k < text.length; k++) bytes.push(text.charCodeAt(k) & 127);
      wire.set({ bytes: bytes, fields: [
        { key: 'json', name: { ar: 'المحتوى', en: 'The content' }, bit: 0, bits: bytes.length * 8,
          meaning: {
            ar: st.view === 'discovery' ? 'JSON إعدادات: كل endpoints والمفاتيح — التطبيق بيقراه مرة ويتظبط لوحده.'
              : st.view === 'idtoken' ? 'JWT موقّع: الترويسة والحمولة مكشوفين، والتوقيع بيقول إنهم ما اتغيّروش.'
              : 'JSON claims: لازم يتحقق من sub، ويستخدمه كمفتاح.',
            en: st.view === 'discovery' ? 'Configuration JSON: every endpoint and the keys — the app reads it once and configures itself.'
              : st.view === 'idtoken' ? 'A signed JWT: header and payload readable, and the signature proves they were not altered.'
              : 'Claims JSON: it must verify sub and use it as the key.'
          }, rfc: 'OIDC Core §2' }
      ], bitWords: 4,
        title: { ar: st.view + ' — ' + bytes.length + ' بايت', en: st.view + ' — ' + bytes.length + ' bytes' } });

      mSize.set(String(bytes.length));
      log.clear();
      log.add(api.t('OIDC · ' + st.view + ' · ' + bytes.length + ' بايت', 'OIDC · ' + st.view + ' · ' + bytes.length + ' bytes'), 'send');
      if (st.view === 'idtoken') log.add(api.t('التحقق المطلوب: التوقيع بمفتاح من jwks_uri، ثم iss وaud وexp وnonce.', 'Required checks: the signature with a key from jwks_uri, then iss, aud, exp and nonce.'), 'ok');
      if (st.view === 'userinfo') log.add(api.t('الـ userinfo محمي بالـ access_token — ومش بديل عن التحقق من id_token.', 'The userinfo endpoint is protected by the access token — and is no substitute for verifying the id_token.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> OAuth بيقول «إيه المسموح»، وOIDC بيقول «مين». والاكتشاف بيلغي الإعداد اليدوي، والـ JWKS بيلغي توزيع المفاتيح. والقاعدة العملية: خزّن sub، وتحقق من nonce، وما تعتمدش على الإيميل كهوية.',
      '<b>Takeaway:</b> OAuth says “what is allowed” and OIDC says “who”. Discovery removes manual configuration and JWKS removes key distribution. The practical rules: store sub, verify nonce, and never treat an email as an identity.'));
  }
});
