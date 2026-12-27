// ==========================================================================
// المحطة ٨٢ — JWT: التوكين اللي بيفسّر نفسه (RFC 7519)
// JWT مش تشفير: هو توقيع. الحمولة مكشوفة لأي حد يقدر يفك base64url —
// والتوقيع بيقول إن المحتوى ما اتغيّرش، مش إنه سرّي.
// ==========================================================================
LAB.define({
  num: 82, id: 'jwt', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 4h6v16H5zM13 4h6v16h-6z"/><circle cx="9" cy="12" r="1.5"/><circle cx="17" cy="12" r="1.5"/></svg>',
  title: { ar: 'JWT: ثلاث أجزاء ونقطة', en: 'JWT: three parts and two dots' },
  subtitle: { ar: 'JWT · الترويسة والحمولة والتوقيع', en: 'JWT · header, payload, signature' },
  card: {
    ar: 'ترويسة وحمولة وتوقيع، مفصولين بنقطتين، وكل جزء base64url — والحشو بيتشال عشان الرابط يبقى آمن.',
    en: 'Header, payload and signature separated by dots, each base64url — padding stripped so the value is URL safe.'
  },
  fact: {
    ar: 'JWT (RFC 7519) سلسلة من ثلاثة أجزاء مفصولة بنقاط: base64url(Header) . base64url(Payload) . base64url(Signature). الترويسة JSON فيه alg (HS256 = HMAC-SHA256، RS256 = RSA، ES256 = ECDSA، و"none" اللي ممنوع) وtyp ("JWT"). الحمولة مجموعة claims: iss (المُصدِر)، sub (الموضوع — مين)، aud (الجمهور — لمين)، exp (انتهاء الصلاحية بثواني Unix)، nbf (مش قبل)، iat (اتعمل إمتى)، jti (معرّف فريد)، وأي claims خاصة. التوقيع: للـ HS256 = HMAC-SHA256(base64url(header) + "." + base64url(payload), secret)؛ للـ RS256 = RSA-SHA256 بنفس المدخل. base64url (RFC 4648 §5) بيستخدم - و_ بدل + و/، وبيشيل علامات = — عشان السلسلة تبقى صالحة في الروابط والترويسات. القواعد الحرجة: (١) ما تحطّش أي سرّ في الحمولة — أي حد بيفك base64url. (٢) لازم تتحقق من alg بالاسم المسموح، مش تثق في ترويسة الرسالة (هجوم alg=none وconfusion). (٣) تحقق من exp وaud وiss. (٤) مفيش إلغاء: JWT صالح لحد exp حتى لو المستخدم خرج — عشان كده المدد قصيرة (٥–١٥ دقيقة) مع refresh token.',
    en: 'A JWT (RFC 7519) is three dot-separated parts: base64url(Header) . base64url(Payload) . base64url(Signature). The header is JSON holding alg (HS256 = HMAC-SHA256, RS256 = RSA, ES256 = ECDSA, and “none”, which must be refused) and typ (“JWT”). The payload holds claims: iss (issuer), sub (subject — who), aud (audience — for whom), exp (expiry in Unix seconds), nbf (not before), iat (issued at), jti (unique id), plus private claims. The signature: for HS256 it is HMAC-SHA256(base64url(header) + "." + base64url(payload), secret); for RS256 it is RSA-SHA256 over the same input. base64url (RFC 4648 §5) uses - and _ instead of + and / and drops the = padding — so the string stays safe in URLs and headers. The rules that matter: (1) never put a secret in the payload — anyone can decode base64url. (2) Verify the algorithm against an allow-list rather than trusting the header (the alg=none and key-confusion attacks). (3) Check exp, aud and iss. (4) There is no revocation: a JWT is valid until exp even after the user logs out — which is why lifetimes are short (5–15 minutes) with a refresh token.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين HS256 وRS256 وشوف طول التوقيع بيتغيّر (٣٢ مقابل ٢٥٦ بايت). وبص على الحمولة: مكشوفة بالكامل — أي حد يقرا sub وaud، والتوقيع بس هو اللي بيمنع التعديل.',
    en: '<b>Try this:</b> switch between HS256 and RS256 and watch the signature length change (32 versus 256 bytes). And look at the payload: fully readable — anyone can see sub and aud, and only the signature prevents edits.'
  },
  rfcLabel: 'RFC 7519 §3',
  sourceLabel: 'RFC 7519 §3 (JWT), §4 (claims), RFC 7515 (JWS), RFC 4648 §5 (base64url), RFC 8725 (best practice)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7519.html#section-3',

  init: function (api) {
    var st = { alg: 'HS256', expired: false };

    var wireBody = api.card('wire', { ar: 'التوكين على السلك', en: 'The token on the wire' }, 'RFC 7519 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الـ claims', en: 'The claims' }, 'RFC 7519 §4.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'Claim', en: 'Claim' }, { ar: 'المعنى', en: 'Meaning' }, { ar: 'القيمة', en: 'Value' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mSig = api.metric({ label: { ar: 'التوقيع', en: 'Signature' }, unit: 'B' });
    var mAlg = api.metric({ label: { ar: 'alg', en: 'alg' } });
    var mExp = api.metric({ label: { ar: 'exp', en: 'exp' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الخوارزمية', en: 'Algorithm' }, value: 'HS256',
      options: [{ value: 'HS256', label: { ar: 'HS256', en: 'HS256' } },
                { value: 'RS256', label: { ar: 'RS256', en: 'RS256' } },
                { value: 'none', label: { ar: 'none (!)', en: 'none (!)' } }],
      onchange: function (v) { st.alg = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'منتهي الصلاحية', en: 'Expired' }, value: false,
      onLabel: { ar: 'منتهي', en: 'expired' }, offLabel: { ar: 'سليم', en: 'valid' },
      onchange: function (v) { st.expired = v; build(); }
    });

    function b64url(s) {
      // تمثيل مبسّط: بنعرض النص base64url مع إزالة الحشو
      var b = btoa(unescape(encodeURIComponent(s)));
      return b.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function build() {
      var header = JSON.stringify({ alg: st.alg, typ: 'JWT' });
      var now = 1766700000;
      var payload = JSON.stringify({
        iss: 'https://auth.example.com',
        sub: 'user-1042',
        aud: 'app-42',
        exp: st.expired ? now - 60 : now + 900,
        iat: now,
        scope: 'openid email'
      });
      var h = b64url(header), p = b64url(payload);
      var sigLen = st.alg === 'HS256' ? 43 : st.alg === 'RS256' ? 342 : 0;
      var sig = '';
      for (var i = 0; i < sigLen; i++) sig += 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.charAt((i * 7 + 3) % 64);
      var token = h + '.' + p + '.' + sig;
      var bytes = [];
      for (var k = 0; k < token.length; k++) bytes.push(token.charCodeAt(k) & 127);
      var offP = h.length + 1, offS = h.length + 1 + p.length + 1;
      wire.set({ bytes: bytes, fields: [
        { key: 'h', name: { ar: 'الترويسة', en: 'Header' }, bit: 0, bits: h.length * 8,
          meaning: { ar: '{"alg":"' + st.alg + '","typ":"JWT"} — والـ alg ده هو اللي لازم يتحقق منه بالسيف، مش اللي الرسالة بتقوله.', en: '{"alg":"' + st.alg + '","typ":"JWT"} — and that alg is what must be checked server side, not what the message claims.' }, rfc: 'RFC 7515 §4.1' },
        { key: 'p', name: { ar: 'الحمولة', en: 'Payload' }, bit: offP * 8, bits: p.length * 8,
          meaning: { ar: 'claims مكشوفة: iss وsub وaud وexp وiat — أي حد بيفك base64url بيقراها.', en: 'Readable claims: iss, sub, aud, exp, iat — anyone decoding base64url sees them.' }, rfc: 'RFC 7519 §4' },
        { key: 's', name: { ar: 'التوقيع', en: 'Signature' }, bit: offS * 8, bits: sig.length * 8,
          meaning: {
            ar: st.alg === 'HS256' ? 'HMAC-SHA256 على "header.payload" بمفتاح مشترك — ٣٢ بايت = ٤٣ حرف base64url.'
              : st.alg === 'RS256' ? 'RSA-SHA256 بمفتاح خاص — ٢٥٦ بايت = ٣٤٢ حرف.'
              : 'مفيش توقيع خالص: أي حد يقدر يزوّر أي claim — ولازم السيرفر يرفض alg=none دايمًا.',
            en: st.alg === 'HS256' ? 'HMAC-SHA256 over “header.payload” with a shared key — 32 bytes = 43 base64url characters.'
              : st.alg === 'RS256' ? 'RSA-SHA256 with a private key — 256 bytes = 342 characters.'
              : 'No signature at all: anyone can forge any claim — and a server must always refuse alg=none.'
          }, rfc: 'RFC 7515 §4.1.1' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'JWT — ' + token.length + ' حرف', en: 'JWT — ' + token.length + ' characters' } });

      tbl.set([
        { cells: ['iss', api.t('مين أصدره', 'who issued it'), 'https://auth.example.com'] },
        { cells: ['sub', api.t('مين المستخدم', 'who the user is'), 'user-1042'], on: true },
        { cells: ['aud', api.t('لمين التوكين', 'who it is for'), 'app-42'] },
        { cells: ['exp', api.t('انتهاء الصلاحية', 'expiry'), String(st.expired ? now - 60 : now + 900)] },
        { cells: ['iat', api.t('اتعمل إمتى', 'issued at'), String(now)] },
        { cells: ['scope', api.t('الصلاحيات', 'permissions'), 'openid email'] }
      ]);
      mSize.set(String(token.length));
      mSig.set(String(sigLen));
      mAlg.set(st.alg);
      mExp.set(st.expired ? api.t('منتهي', 'expired') : api.t('+٩٠٠ ثانية', '+900 s'));
      log.clear();
      log.add(api.t('JWT · ' + st.alg + ' · ' + token.length + ' حرف', 'JWT · ' + st.alg + ' · ' + token.length + ' characters'), 'send');
      if (st.alg === 'none') log.add(api.t('alg=none: كارثة لو السيرفر بياخد الـ alg من الترويسة — لازم قائمة مسموحة.', 'alg=none: a disaster if the server takes alg from the header — an allow-list is required.'), 'err');
      if (st.expired) log.add(api.t('منتهي: لازم يترفض عند التحقق (exp < الآن) — مفيش تجديد إلا بـ refresh token.', 'Expired: must be rejected on validation (exp < now) — renewal only via a refresh token.'), 'warn');
      if (st.alg === 'HS256') log.add(api.t('HS256: مفتاح واحد للتحقق والتوقيع — يعني كل من بيتحقق عنده السرّ، وممكن يزوّر توكين.', 'HS256: one key signs and verifies — everyone who validates holds the secret and could forge a token.'), 'warn');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> JWT مش تشفير — ده توقيع على بيانات مكشوفة. تحقّق من alg بقائمة مسموحة، وافحص exp وaud وiss، وما تحطّش سرّ في الحمولة. ومدته قصيرة لأن مفيش إلغاء: التوكين بيفضل صالح لحد ما يخلص.',
      '<b>Takeaway:</b> A JWT is not encryption — it is a signature over readable data. Verify alg against an allow-list, check exp, aud and iss, and never put a secret in the payload. Keep lifetimes short because there is no revocation: a token stays valid until it expires.'));
  }
});
