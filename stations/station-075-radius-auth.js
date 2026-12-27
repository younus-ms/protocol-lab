// ==========================================================================
// المحطة ٧٥ — RADIUS: مصادقة جهاز على الشبكة (RFC 2865)
// RADIUS هو اللي بيقرر: الجهاز ده يدخل ولا لأ. كل رسالة: كود ومعرّف وطول
// و١٦ بايت authenticator، ثم خصائص بنوع وطول وقيمة.
// ==========================================================================
LAB.define({
  num: 75, id: 'radius-auth', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 12l5-5"/><circle cx="12" cy="12" r="2"/></svg>',
  title: { ar: 'RADIUS: مين يدخل الشبكة', en: 'RADIUS: who gets on the network' },
  subtitle: { ar: 'RADIUS · Access-Request', en: 'RADIUS · Access-Request' },
  card: {
    ar: 'رسالة واحدة فيها اسم المستخدم وكلمة سر مشفّرة بـ MD5 متسلسل، والرد كود واحد: ٢ مقبول أو ٣ مرفوض.',
    en: 'One message carrying the user name and a password encrypted with chained MD5, and a reply that is one code: 2 accept or 3 reject.'
  },
  fact: {
    ar: 'RADIUS (RFC 2865) بيشتغل على UDP ١٨١٢ (المصادقة) و١٨١٣ (المحاسبة). كل رسالة: Code (٨ بت: ١ Access-Request، ٢ Access-Accept، ٣ Access-Reject، ٤ Accounting-Request، ٥ Accounting-Response، ١١ Access-Challenge)، Identifier (٨ بت — يطابق الرد بالطلب)، Length (١٦ بت — ٢٠ على الأقل، ٤٠٩٦ كأقصى)، Authenticator (١٦ بايت)، ثم خصائص: Type (٨ بت)، Length (٨ بت — شامل النوع والطول)، Value. الخصائص الأساسية: ١ User-Name، ٢ User-Password، ٤ NAS-IP-Address، ٥ NAS-Port، ٦ Service-Type، ٧ Framed-Protocol، ٨ Framed-IP-Address، ١٨ Reply-Message، ٢٦ Vendor-Specific، ٧٩ EAP-Message، ٨٠ Message-Authenticator. كلمة السر (الخاصية ٢) مش واضحة: بتتقسم لأجزاء ١٦ بايت، وكل جزء بيتعمله XOR مع MD5(secret + previous) — الأول مع الـ Request Authenticator والباقي مع ناتج الجزء اللي قبله. والـ Response Authenticator = MD5(Code + ID + Length + Request Authenticator + Attributes + Secret). الحماية ضعيفة بالمقاييس الحديثة (MD5)، عشان كده RADIUS بيتبعت جوّه IPSec أو DTLS أو RadSec (TLS)، وEAP-TLS/PEAP بيتحطوا جوّه EAP-Message عشان المصادقة تبقى أقوى.',
    en: 'RADIUS (RFC 2865) runs on UDP 1812 (authentication) and 1813 (accounting). Every message: Code (8 bits: 1 Access-Request, 2 Access-Accept, 3 Access-Reject, 4 Accounting-Request, 5 Accounting-Response, 11 Access-Challenge), Identifier (8 bits — matches a reply to its request), Length (16 bits — at least 20, at most 4096), Authenticator (16 bytes), then attributes: Type (8 bits), Length (8 bits — including type and length), Value. Core attributes: 1 User-Name, 2 User-Password, 4 NAS-IP-Address, 5 NAS-Port, 6 Service-Type, 7 Framed-Protocol, 8 Framed-IP-Address, 18 Reply-Message, 26 Vendor-Specific, 79 EAP-Message, 80 Message-Authenticator. The password (attribute 2) is not cleartext: it is split into 16-byte chunks, each XORed with MD5(secret + previous) — the first with the Request Authenticator and the rest with the previous chunk’s output. The Response Authenticator is MD5(Code + ID + Length + Request Authenticator + Attributes + Secret). The protection is weak by modern standards (MD5), which is why RADIUS travels inside IPSec, DTLS or RadSec (TLS), and why EAP-TLS/PEAP ride inside EAP-Message for stronger authentication.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل النتيجة بين مقبول ومرفوض وشوف الكود بيتغيّر من ٢ لـ ٣. وبص على الخاصية ٢: ١٦ بايت مشفّرة — مش كلمة السر، ولا حتى بطولها الحقيقي (بيتحشى لأجزاء ١٦).',
    en: '<b>Try this:</b> switch the outcome between accept and reject and watch the code change from 2 to 3. And look at attribute 2: 16 encrypted bytes — not the password, and not even its real length (it is padded to 16-byte chunks).'
  },
  rfcLabel: 'RFC 2865 §3',
  sourceLabel: 'RFC 2865 §3 (packet format), §5.1 (attributes), §5.2 (User-Password), §3 (Response Authenticator)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2865.html#section-3',

  init: function (api) {
    var st = { accept: true, eap: false };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 2865 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'دخول الجهاز', en: 'A device joins' }, 'RFC 2865 §2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'n', label: { ar: 'NAS (الواي فاي)', en: 'NAS (the access point)' } },
              { id: 'r', label: { ar: 'سيرفر RADIUS', en: 'RADIUS server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCode = api.metric({ label: { ar: 'الكود', en: 'Code' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mAttrs = api.metric({ label: { ar: 'خصائص', en: 'Attributes' } });
    var mId = api.metric({ label: { ar: 'المعرّف', en: 'Identifier' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الرد', en: 'Reply' }, value: 'accept',
      options: [{ value: 'accept', label: { ar: 'Access-Accept', en: 'Access-Accept' } },
                { value: 'reject', label: { ar: 'Access-Reject', en: 'Access-Reject' } }],
      onchange: function (v) { st.accept = v === 'accept'; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'EAP (802.1X)', en: 'EAP (802.1X)' }, value: false,
      onLabel: { ar: 'مستخدم', en: 'in use' }, offLabel: { ar: 'كلمة سر', en: 'password' },
      onchange: function (v) { st.eap = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'اعمل المصادقة', en: 'Authenticate' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    function attr(type, value) {
      return [type, value.length + 2].concat(value);
    }
    function text(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return b;
    }

    function build() {
      var attrs = [];
      attrs = attrs.concat(attr(1, text('ahmed')));                     // User-Name
      if (!st.eap) attrs = attrs.concat(attr(2, (function () {          // User-Password (16 بايت مشفّرة)
        var b = []; for (var i = 0; i < 16; i++) b.push((0x3d + i * 9) & 255); return b;
      })()));
      else {
        attrs = attrs.concat(attr(79, [0x02, 0x01, 0x00, 0x15].concat((function () { var b = []; for (var i = 0; i < 8; i++) b.push((0x0d + i) & 255); return b; })()))); // EAP-Response/Identity
        attrs = attrs.concat(attr(80, (function () { var b = []; for (var i = 0; i < 16; i++) b.push((0x6a + i) & 255); return b; })()));  // Message-Authenticator
      }
      attrs = attrs.concat(attr(4, [192, 168, 1, 1]));                 // NAS-IP-Address
      attrs = attrs.concat(attr(5, [0x00, 0x00, 0x0a, 0x01]));         // NAS-Port
      attrs = attrs.concat(attr(6, [0x00, 0x00, 0x00, 0x02]));         // Service-Type = Framed
      if (st.accept) attrs = attrs.concat(attr(8, [10, 20, 30, 40]));  // Framed-IP-Address
      var total = 20 + attrs.length;
      var code = st.accept ? 2 : 3;
      var bytes = [code, 0x2a, (total >> 8) & 255, total & 255]
        .concat((function () { var b = []; for (var i = 0; i < 16; i++) b.push((0xa1 + i * 3) & 255); return b; })())
        .concat(attrs);

      var offAttrs = 20;
      var fields = [
        { key: 'code', name: { ar: 'Code', en: 'Code' }, bit: 0, bits: 8,
          meaning: { ar: code + ' = ' + (code === 2 ? 'Access-Accept' : 'Access-Reject') + '.', en: code + ' = ' + (code === 2 ? 'Access-Accept' : 'Access-Reject') + '.' }, rfc: 'RFC 2865 §3' },
        { key: 'id', name: { ar: 'Identifier', en: 'Identifier' }, bit: 8, bits: 8,
          meaning: { ar: '0x2A — الرد بيرجع بنفس الرقم، فممكن يكون فيه أكتر من طلب معلّق.', en: '0x2A — the reply returns with the same number, so several requests can be outstanding.' }, rfc: 'RFC 2865 §3' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 16, bits: 16,
          meaning: { ar: total + ' بايت — الحد الأدنى ٢٠ (رأس بس) والأقصى ٤٠٩٦.', en: total + ' bytes — the minimum is 20 (header only), the maximum 4096.' }, rfc: 'RFC 2865 §3' },
        { key: 'auth', name: { ar: 'Authenticator', en: 'Authenticator' }, bit: 32, bits: 128,
          meaning: { ar: 'في الطلب: عشوائي. في الرد: MD5(Code+ID+Length+RequestAuth+Attrs+Secret) — ومنه العميل بيتأكد إن الرد من سيرفر يعرف السرّ.', en: 'In a request: random. In a reply: MD5(Code+ID+Length+RequestAuth+Attrs+Secret) — which proves the reply came from a server that knows the secret.' }, rfc: 'RFC 2865 §3' },
        { key: 'name', name: { ar: 'User-Name (١)', en: 'User-Name (1)' }, bit: offAttrs * 8, bits: 9 * 8,
          meaning: { ar: '"ahmed" — طول الخصيصة شامل النوع والطول (٧ هنا).', en: '“ahmed” — the attribute length includes the type and length bytes (7 here).' }, rfc: 'RFC 2865 §5.1' },
        { key: 'pw', name: { ar: st.eap ? 'EAP-Message (٧٩)' : 'User-Password (٢)', en: st.eap ? 'EAP-Message (79)' : 'User-Password (2)' }, bit: (offAttrs + 9) * 8, bits: (st.eap ? 20 : 18) * 8,
          meaning: {
            ar: st.eap ? 'رسالة EAP: النوع ٢ (Response)، المعرّف ١، والطول — جوّاها مصادقة 802.1X.' : 'كلمة السر مشفّرة بـ MD5 متسلسل مع الـ Request Authenticator والسرّ المشترك — ١٦ بايت دايمًا.',
            en: st.eap ? 'An EAP message: type 2 (Response), identifier 1, and the length — 802.1X authentication inside.' : 'The password encrypted with chained MD5 over the Request Authenticator and the shared secret — always 16 bytes.'
          }, rfc: st.eap ? 'RFC 2869 §5.13' : 'RFC 2865 §5.2' },
        { key: 'nas', name: { ar: 'NAS-IP (٤)', en: 'NAS-IP (4)' }, bit: (offAttrs + 29) * 8, bits: 6 * 8,
          meaning: { ar: '192.168.1.1 — الجهاز اللي بيسأل (الواي فاي أو الـ VPN).', en: '192.168.1.1 — the device asking (the access point or the VPN).' }, rfc: 'RFC 2865 §5.4' }
      ].filter(function (f) { return f.bit < bytes.length * 8; });
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: (code === 2 ? 'Access-Accept' : 'Access-Reject') + ' — ' + bytes.length + ' بايت', en: (code === 2 ? 'Access-Accept' : 'Access-Reject') + ' — ' + bytes.length + ' bytes' } });

      mCode.set(String(code));
      mSize.set(String(bytes.length));
      mAttrs.set(String(st.eap ? 7 : 6));
      mId.set('42');
      log.clear();
      log.add(api.t('RADIUS ' + (code === 2 ? 'Access-Accept' : 'Access-Reject') + ' · id 42 · ' + bytes.length + ' بايت', 'RADIUS ' + (code === 2 ? 'Access-Accept' : 'Access-Reject') + ' · id 42 · ' + bytes.length + ' bytes'), code === 2 ? 'ok' : 'err');
      log.add(api.t('كلمة السر مشفّرة بـ MD5 متسلسل — وده ضعيف بالمقاييس الحديثة، فـ RADIUS بيتغطّى بـ IPsec أو TLS (RadSec).', 'The password is encrypted with chained MD5 — weak by modern standards, which is why RADIUS is wrapped in IPsec or TLS (RadSec).'), 'warn');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'n', to: 'r', label: { ar: 'Access-Request (id 42، User-Name + كلمة سر مشفّرة)', en: 'Access-Request (id 42, User-Name + encrypted password)' } });
      seq.add({ from: 'r', to: 'n', label: { ar: (st.accept ? 'Access-Accept (Framed-IP)' : 'Access-Reject'), en: (st.accept ? 'Access-Accept (Framed-IP)' : 'Access-Reject') }, dashed: true });
      if (st.accept) log.add(api.t('NAS بيدّي الجهاز عنوان IP ويسمح له بالمرور — قرار الشبكة كله من رسالة واحدة.', 'The NAS gives the device an IP and lets it through — the whole network decision from one message.'), 'ok');
      else log.add(api.t('الرفض بيرجع بكود ٣، وممكن Reply-Message يشرح السبب.', 'A rejection comes back as code 3, optionally with a Reply-Message explaining why.'), 'err');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RADIUS بيفصل القرار عن التنفيذ: الـ NAS بينفّذ، والسيرفر بيقرر. ورسالته بسيطة عمدًا (UDP، رسالة واحدة) عشان تبقى سريعة — والثمن أمان ضعيف (MD5) بيتغطّى بـ IPsec أو TLS، وقدرة محدودة على حمل بيانات كبيرة.',
      '<b>Takeaway:</b> RADIUS separates the decision from the enforcement: the NAS enforces, the server decides. Its message is deliberately simple (UDP, one round) to stay fast — the price is weak crypto (MD5), covered by IPsec or TLS, and limited room for large payloads.'));
  }
});
