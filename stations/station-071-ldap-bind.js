// ==========================================================================
// المحطة ٧١ — LDAP: المصادقة ورسائل BER (RFC 4511)
// LDAP بروتوكول ثنائي بالكامل: كل رسالة ASN.1 مبرمَزة (BER)، وفيه message ID
// بيربط الطلب بالرد — فتقدر تعمل عشر عمليات على نفس الاتصال.
// ==========================================================================
LAB.define({
  num: 71, id: 'ldap-bind', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><ellipse cx="12" cy="6" rx="7" ry="2.5"/><path d="M5 6v12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5V6"/><path d="M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5"/></svg>',
  title: { ar: 'LDAP Bind: مصادقة جوّه BER', en: 'LDAP Bind: authentication inside BER' },
  subtitle: { ar: 'LDAP · BER والربط', en: 'LDAP · BER and binding' },
  card: {
    ar: 'مفيش نص: كل حاجة ترميز BER — ونوع المصادقة في بايت واحد: 0x80 لكلمة سر واضحة.',
    en: 'No text anywhere: everything is BER — and the auth type is one byte, 0x80 for a simple password.'
  },
  fact: {
    ar: 'LDAP (RFC 4511) بيشتغل على TCP ٣٨٩ (أو ٦٣٦ مع TLS). كل رسالة LDAPMessage: SEQUENCE (0x30) فيه messageID (INTEGER، و٠ محجوز للرسائل غير المطلوبة زي الإشعارات)، ثم protocolOp — وهو اللي بيحدد نوع العملية: 0x60 BindRequest، 0x61 BindResponse، 0x63 SearchRequest، 0x64 SearchResultEntry، 0x65 SearchResultDone، 0x42 UnbindRequest، 0x50 AbandonRequest، 0x77 ExtendedRequest. الـ BindRequest (0x60) فيه: version (INTEGER = ٣)، name (OCTET STRING — الـ DN زي "cn=admin,dc=example,dc=com"، وممكن يكون فاضي لمصادقة مجهولة)، ثم authentication CHOICE: 0x80 simple (كلمة سر واضحة — لازم TLS!)، 0xA3 sasl (فيه آلية وبيانات)، 0x81 krbv4. الرد BindResponse (0x61): resultCode (INTEGER: ٠ نجاح، ٤٩ بيانات اعتماد غلط، ٥٣ unwilling to perform)، matchedDN، diagnosticMessage. ملاحظة أمنية: simple bind بلا TLS معناه كلمة السر واضحة على الشبكة — ولذلك RFC 4513 بيطلب TLS قبل أي مصادقة، والأنظمة الحديثة بترفض simple bind بلا تشفير خالص.',
    en: 'LDAP (RFC 4511) runs on TCP 389 (or 636 with TLS). Every LDAPMessage is a SEQUENCE (0x30) holding a messageID (INTEGER, with 0 reserved for unsolicited notifications) and then the protocolOp — the byte that names the operation: 0x60 BindRequest, 0x61 BindResponse, 0x63 SearchRequest, 0x64 SearchResultEntry, 0x65 SearchResultDone, 0x42 UnbindRequest, 0x50 AbandonRequest, 0x77 ExtendedRequest. A BindRequest (0x60) holds: version (INTEGER = 3), name (OCTET STRING — the DN such as “cn=admin,dc=example,dc=com”, which may be empty for anonymous bind), then the authentication CHOICE: 0x80 simple (a cleartext password — TLS is mandatory in practice), 0xA3 sasl (mechanism plus credentials), 0x81 krbv4. The BindResponse (0x61): resultCode (INTEGER: 0 success, 49 invalid credentials, 53 unwilling to perform), matchedDN, diagnosticMessage. The security note: a simple bind without TLS puts the password on the wire in the clear — which is why RFC 4513 requires TLS before authentication and modern systems reject cleartext simple binds outright.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين «simple» و«anonymous» وشوف حقل الاسم بيتفضّى ونوع المصادقة بيتغيّر. وبص على أول بايت في الرسالة: 0x30 = SEQUENCE، وبعده الطول — كل حاجة متداخلة، فالقارئ محتاج محلل BER مش بحث عن نص.',
    en: '<b>Try this:</b> switch between “simple” and “anonymous” and watch the name field empty out and the auth type change. And look at the first byte: 0x30 = SEQUENCE, then the length — everything nests, so a reader needs a BER parser, not a text search.'
  },
  rfcLabel: 'RFC 4511 §4.2',
  sourceLabel: 'RFC 4511 §4.2 (Bind), §4.1.1 (message envelope), §4.4.1 (result codes), RFC 4513 (auth methods)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4511.html#section-4.2',

  init: function (api) {
    var st = { mode: 'simple' };

    var wireBody = api.card('wire', { ar: 'BindRequest على السلك', en: 'The BindRequest on the wire' }, 'RFC 4511 §4.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'الربط', en: 'The bind' }, 'RFC 4511 §4.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'سيرفر LDAP', en: 'LDAP server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mOp = api.metric({ label: { ar: 'العملية', en: 'Operation' } });
    var mCode = api.metric({ label: { ar: 'النتيجة', en: 'Result' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mAuth = api.metric({ label: { ar: 'نوع المصادقة', en: 'Auth type' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'طريقة الربط', en: 'Bind method' }, value: 'simple',
      options: [{ value: 'simple', label: { ar: 'simple', en: 'simple' } },
                { value: 'anon', label: { ar: 'anonymous', en: 'anonymous' } },
                { value: 'sasl', label: { ar: 'SASL', en: 'SASL' } }],
      onchange: function (v) { st.mode = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت Bind', en: 'Send Bind' }, kind: 'primary', wide: true,
      onclick: function () { send(); }
    });

    function tlv(tag, body) {
      var len = body.length;
      var lenBytes = len < 128 ? [len] : [0x81, len];
      return [tag].concat(lenBytes, body);
    }
    function str(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return tlv(0x04, b);
    }
    function integer(v) {
      var b = [];
      if (v === 0) b = [0];
      else { while (v > 0) { b.unshift(v & 255); v = v >> 8; } if (b[0] & 0x80) b.unshift(0); }
      return tlv(0x02, b);
    }

    function build() {
      var name = st.mode === 'anon' ? '' : 'cn=admin,dc=example,dc=com';
      var auth;
      if (st.mode === 'simple') auth = tlv(0x80, (function () { var b = []; 's3cr3t'.split('').forEach(function (c) { b.push(c.charCodeAt(0)); }); return b; })());
      else if (st.mode === 'anon') auth = tlv(0x80, []);
      else auth = tlv(0xa3, str('EXTERNAL').concat(str(''))); // SASL: الآلية + بيانات فاضية
      var bindBody = integer(3).concat(str(name), auth);
      var op = tlv(0x60, bindBody);
      var msg = tlv(0x30, integer(1).concat(op));

      var offId = 2, offOp = offId + 3, offVer = offOp + 2, offName = offVer + 3;
      wire.set({ bytes: msg, fields: [
        { key: 'seq', name: { ar: 'LDAPMessage', en: 'LDAPMessage' }, bit: 0, bits: 16,
          meaning: { ar: '0x30 = SEQUENCE — الرسالة كلها ملفوفة.', en: '0x30 = SEQUENCE — the whole message wrapped.' }, rfc: 'RFC 4511 §4.1.1' },
        { key: 'mid', name: { ar: 'messageID', en: 'messageID' }, bit: offId * 8, bits: 24,
          meaning: { ar: '١ — بيربط الرد بالطلب، وبيسمح بعمليات متوازية على نفس الاتصال.', en: '1 — ties the reply to the request and allows parallel operations on one connection.' }, rfc: 'RFC 4511 §4.1.1' },
        { key: 'op', name: { ar: 'protocolOp', en: 'protocolOp' }, bit: offOp * 8, bits: 16,
          meaning: { ar: '0x60 = BindRequest.', en: '0x60 = BindRequest.' }, rfc: 'RFC 4511 §4.1.1' },
        { key: 'ver', name: { ar: 'version', en: 'version' }, bit: offVer * 8, bits: 24,
          meaning: { ar: '٣ — LDAPv3 (النسخة ٢ قديمة ومهملة).', en: '3 — LDAPv3 (version 2 is old and deprecated).' }, rfc: 'RFC 4511 §4.2' },
        { key: 'name', name: { ar: 'name (DN)', en: 'name (DN)' }, bit: offName * 8, bits: (name.length + 2) * 8,
          meaning: { ar: name ? 'cn=admin,dc=example,dc=com — الـ DN اللي بتحاول تربط بيه.' : 'فاضي = ربط مجهول (anonymous) — بيسمح بالقراءة العامة بس.', en: name ? 'cn=admin,dc=example,dc=com — the DN you are binding as.' : 'Empty = an anonymous bind, which allows only public reads.' }, rfc: 'RFC 4511 §4.2' },
        { key: 'auth', name: { ar: 'authentication', en: 'authentication' }, bit: (offName + name.length + 2) * 8, bits: (msg.length - offName - name.length - 2) * 8,
          meaning: {
            ar: st.mode === 'simple' ? '0x80 simple: كلمة السر واضحة — لازم TLS قبلها.' : st.mode === 'anon' ? '0x80 simple بطول صفر.' : '0xA3 SASL: آلية EXTERNAL — الهوية بتيجي من TLS client certificate.',
            en: st.mode === 'simple' ? '0x80 simple: a cleartext password — TLS must come first.' : st.mode === 'anon' ? '0x80 simple with zero length.' : '0xA3 SASL: the EXTERNAL mechanism — identity comes from a TLS client certificate.'
          }, rfc: 'RFC 4511 §4.2' }
      ], bitWords: 4,
        title: { ar: 'BindRequest — ' + msg.length + ' بايت', en: 'BindRequest — ' + msg.length + ' bytes' } });

      mOp.set('0x60 Bind');
      mSize.set(String(msg.length));
      mAuth.set(st.mode === 'simple' ? 'simple' : st.mode === 'anon' ? 'anonymous' : 'SASL');
      mCode.set('—');
      log.clear();
      log.add(api.t('BindRequest · messageID 1 · ' + msg.length + ' بايت', 'BindRequest · messageID 1 · ' + msg.length + ' bytes'), 'send');
      if (st.mode === 'simple') log.add(api.t('تحذير: simple bind بلا TLS = كلمة السر على السلك.', 'Warning: a simple bind without TLS puts the password on the wire.'), 'warn');
    }
    build();

    function send() {
      seq.clear();
      seq.add({ from: 'c', to: 's', label: { ar: 'BindRequest (messageID 1)', en: 'BindRequest (messageID 1)' } });
      seq.add({ from: 's', to: 'c', label: { ar: 'BindResponse · resultCode 0 (success)', en: 'BindResponse · resultCode 0 (success)' }, dashed: true });
      mCode.set('0');
      log.add(api.t('الرد: 0x61 BindResponse بـ resultCode 0 — الاتصال بقى في حالة مصادقة.', 'Reply: 0x61 BindResponse with resultCode 0 — the connection is now authenticated.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> LDAP كله BER: SEQUENCE وINTEGER وOCTET STRING، ونوع العملية بايت واحد. والـ messageID هو اللي بيخلي الاتصال الواحد يشيل عمليات متعددة. وأمنيًا: simple bind بلا TLS هو تسريب كلمة سر مقصود — ممنوع في أي نظام جدّي.',
      '<b>Takeaway:</b> LDAP is all BER: SEQUENCE, INTEGER, OCTET STRING, with the operation named by a single byte. The messageID is what lets one connection carry many operations. And on security: a simple bind without TLS is a deliberate password leak — banned in any serious deployment.'));
  }
});
