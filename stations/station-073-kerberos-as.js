// ==========================================================================
// المحطة ٧٣ — Kerberos: طلب التذكرة الأولى (RFC 4120 §3.1)
// Kerberos مابيبعتش كلمة السر: بيبعت طلب، والسيرفر بيرد بتذكرة مشفّرة
// بمفتاح مشتق من كلمة السر — لو العميل فكّها يبقى هو هو.
// ==========================================================================
LAB.define({
  num: 73, id: 'kerberos-as', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 9h16v6H4z"/><path d="M8 9V7a4 4 0 0 1 8 0v2"/><circle cx="12" cy="12" r="1.4"/></svg>',
  title: { ar: 'Kerberos AS: أول تذكرة بدون كلمة سر', en: 'Kerberos AS: the first ticket, without a password' },
  subtitle: { ar: 'Kerberos · AS-REQ وAS-REP', en: 'Kerberos · AS-REQ and AS-REP' },
  card: {
    ar: 'كلمة السر عمرها ما بتتبعت: التشفير نفسه هو الإثبات — لو العميل فكّ التذكرة يبقى يعرف السرّ.',
    en: 'The password is never sent: the encryption is the proof — if the client can decrypt the ticket, it knows the secret.'
  },
  fact: {
    ar: 'Kerberos (RFC 4120) بيشتغل على UDP/TCP ٨٨. المصادقة بتبدأ بـ AS-REQ (msg-type ١٠): pvno (٥)، msg-type، padata (بيانات مسبقة — أهمها PA-ENC-TIMESTAMP: الوقت الحالي مشفّر بمفتاح العميل، وده اللي بيثبت إنه يعرف كلمة السر من غير ما يبعتها)، وreq-body: kdc-options، cname (اسم العميل)، realm (النطاق)، sname (الخدمة المطلوبة — عادة krbtgt/REALM)، till (نهاية الصلاحية)، nonce (رقم عشوائي)، etype (أنواع التشفير المقبولة زي aes256-cts). السيرفر بيرد بـ AS-REP (msg-type ١١): ticket (تذكرة الـ TGT، مشفّرة بمفتاح سري خاص بـ KDC — العميل ما يقدرش يقراها) وenc-part (مشفّر بمفتاح العميل المشتق من كلمة السر: فيه مفتاح الجلسة session key). العميل بيفك الـ enc-part بمفتاحه — ولو فك، يبقى السيرفر عرفه. من هنا بقى عنده TGT ومفتاح جلسة، ومش محتاج كلمة السر تاني. الفكرة العبقرية: TGT مشفّرة بمفتاح KDC، فالعميل بياخدها زي ما هي ويوريها لـ KDC في الطلب اللي بعده — من غير ما يقدر يعدّلها.',
    en: 'Kerberos (RFC 4120) runs on UDP/TCP 88. Authentication starts with AS-REQ (msg-type 10): pvno (5), msg-type, padata (pre-authentication data — most importantly PA-ENC-TIMESTAMP: the current time encrypted under the client key, which proves knowledge of the password without sending it), and req-body: kdc-options, cname (the client name), realm, sname (the service wanted — usually krbtgt/REALM), till (expiry), nonce (a random number), etype (accepted encryption types such as aes256-cts). The server answers with AS-REP (msg-type 11): a ticket (the TGT, encrypted under a secret key only the KDC knows — the client cannot read it) and enc-part (encrypted under the client key derived from the password, holding the session key). The client decrypts enc-part with its own key — if it succeeds, the server has recognised it. From then on it holds a TGT and a session key and never needs the password again. The clever part: the TGT is encrypted under a KDC key, so the client carries it around unreadable and unmodifiable.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين AS-REQ وAS-REP وشوف الفرق: الطلب واضح، والرد فيه تذكرة مشفّرة ومفتاح جلسة مشفّر. ولاحظ إن كلمة السر مش موجودة في أي حزمة — الإثبات هو إن العميل فك التشفير.',
    en: '<b>Try this:</b> switch between AS-REQ and AS-REP and see the difference: the request is readable, the reply holds an encrypted ticket and an encrypted session key. And note the password appears in no packet — the proof is that the client decrypted.'
  },
  rfcLabel: 'RFC 4120 §3.1',
  sourceLabel: 'RFC 4120 §3.1 (AS exchange), §5.2 (KDC-REQ), §5.3 (KDC-REP), §5.4.1 (tickets), RFC 3961 (crypto)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4120.html#section-3.1',

  init: function (api) {
    var st = { rep: false };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 4120 §5.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'تبادل AS', en: 'The AS exchange' }, 'RFC 4120 §3.1');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 'k', label: { ar: 'KDC', en: 'KDC' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'msg-type', en: 'msg-type' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mEtype = api.metric({ label: { ar: 'التشفير', en: 'Encryption' } });
    var mTicket = api.metric({ label: { ar: 'التذكرة', en: 'Ticket' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الرسالة', en: 'Message' }, value: 'req',
      options: [{ value: 'req', label: { ar: 'AS-REQ', en: 'AS-REQ' } },
                { value: 'rep', label: { ar: 'AS-REP', en: 'AS-REP' } }],
      onchange: function (v) { st.rep = v === 'rep'; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'نفّذ التبادل', en: 'Run the exchange' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    function tlv(tag, body) {
      var len = body.length;
      var lenBytes = len < 128 ? [len] : len < 256 ? [0x81, len] : [0x82, (len >> 8) & 255, len & 255];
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
      var bytes, fields;
      if (!st.rep) {
        // AS-REQ: [APPLICATION 10] { pvno, msg-type, padata [3], req-body [4] }
        var encTs = [0xa1, 0x08].concat(str('ahmed'));
        var padata = tlv(0xa3, tlv(0x30, integer(2).concat(tlv(0xa2, encTs))));
        var body = integer(5).concat(integer(10)).concat(padata)
          .concat(tlv(0xa4,
            tlv(0x30, integer(0x40810010).concat(str('ahmed')).concat(str('EXAMPLE.COM')).concat(str('krbtgt/EXAMPLE.COM')).concat(str('20251226000000Z')).concat(integer(0x7f3a2b1c)).concat(tlv(0x30, integer(18)))
          )));
        bytes = tlv(0x6a, body); // [APPLICATION 10] = 0x6a
        var offPvno = 2;
        fields = [
          { key: 'app', name: { ar: 'التطبيق', en: 'Application tag' }, bit: 0, bits: 16,
            meaning: { ar: '0x6A = [APPLICATION 10] = AS-REQ.', en: '0x6A = [APPLICATION 10] = AS-REQ.' }, rfc: 'RFC 4120 §5.2' },
          { key: 'pvno', name: { ar: 'pvno', en: 'pvno' }, bit: offPvno * 8, bits: 24,
            meaning: { ar: '٥ = نسخة بروتوكول Kerberos.', en: '5 = the Kerberos protocol version.' }, rfc: 'RFC 4120 §5.2' },
          { key: 'mtype', name: { ar: 'msg-type', en: 'msg-type' }, bit: (offPvno + 3) * 8, bits: 24,
            meaning: { ar: '١٠ = AS-REQ.', en: '10 = AS-REQ.' }, rfc: 'RFC 4120 §5.2' },
          { key: 'padata', name: { ar: 'padata', en: 'padata' }, bit: (offPvno + 6) * 8, bits: (padata.length) * 8,
            meaning: { ar: 'PA-ENC-TIMESTAMP: الوقت الحالي مشفّر بمفتاح العميل — ده الإثبات، مش كلمة السر.', en: 'PA-ENC-TIMESTAMP: the current time encrypted under the client key — that is the proof, not the password.' }, rfc: 'RFC 4120 §5.2.7' },
          { key: 'reqbody', name: { ar: 'req-body', en: 'req-body' }, bit: (offPvno + 6 + padata.length) * 8, bits: (bytes.length - offPvno - 6 - padata.length) * 8,
            meaning: { ar: 'اسم العميل والنطاق والخدمة المطلوبة (krbtgt) ونوع التشفير aes256-cts (18).', en: 'Client name, realm, the service wanted (krbtgt) and the etype aes256-cts (18).' }, rfc: 'RFC 4120 §5.4.1' }
        ];
        mType.set('10 (AS-REQ)');
        mTicket.set(api.t('مفيش بعد', 'none yet'));
      } else {
        // AS-REP: [APPLICATION 11] { pvno, msg-type, ticket [1], enc-part [6] }
        var ticket = tlv(0xa1, tlv(0x30,
          tlv(0xa0, integer(5)).concat(str('EXAMPLE.COM')).concat(tlv(0xa2, tlv(0x30, str('krbtgt')).concat(str('EXAMPLE.COM'))))
            .concat((function () { var b = []; for (var i = 0; i < 40; i++) b.push((0x5a + i) & 255); return tlv(0x04, b); })())
        ));
        var encPart = tlv(0xa6, tlv(0x30, integer(18).concat(integer(3)).concat((function () { var b = [0x80]; for (var i = 0; i < 40; i++) b.push((0x2c + i * 3) & 255); return tlv(0x04, b); })())));
        var body2 = integer(5).concat(integer(11)).concat(ticket).concat(encPart);
        bytes = tlv(0x6b, body2);
        var offTicket = 2 + 3 + 3;
        fields = [
          { key: 'app', name: { ar: 'التطبيق', en: 'Application tag' }, bit: 0, bits: 16,
            meaning: { ar: '0x6B = [APPLICATION 11] = AS-REP.', en: '0x6B = [APPLICATION 11] = AS-REP.' }, rfc: 'RFC 4120 §5.3' },
          { key: 'mtype', name: { ar: 'msg-type', en: 'msg-type' }, bit: (2 + 3) * 8, bits: 24,
            meaning: { ar: '١١ = AS-REP.', en: '11 = AS-REP.' }, rfc: 'RFC 4120 §5.3' },
          { key: 'ticket', name: { ar: 'ticket (TGT)', en: 'ticket (TGT)' }, bit: offTicket * 8, bits: (ticket.length) * 8,
            meaning: { ar: 'مشفّرة بمفتاح KDC: العميل بيشيلها زي ما هي وما يقدرش يقراها ولا يعدّلها.', en: 'Encrypted under a KDC key: the client carries it as is, unable to read or alter it.' }, rfc: 'RFC 4120 §5.3' },
          { key: 'enc', name: { ar: 'enc-part', en: 'enc-part' }, bit: (offTicket + ticket.length) * 8, bits: (bytes.length - offTicket - ticket.length) * 8,
            meaning: { ar: 'مشفّر بمفتاح العميل (من كلمة السر): فيه مفتاح الجلسة — لو فكّه يبقى السيرفر عرفه.', en: 'Encrypted under the client key (from the password): it holds the session key — decrypting it proves the server knew the client.' }, rfc: 'RFC 4120 §5.3' }
        ];
        mType.set('11 (AS-REP)');
        mTicket.set('TGT');
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: (st.rep ? 'AS-REP' : 'AS-REQ') + ' — ' + bytes.length + ' بايت', en: (st.rep ? 'AS-REP' : 'AS-REQ') + ' — ' + bytes.length + ' bytes' } });
      mSize.set(String(bytes.length));
      mEtype.set('aes256-cts (18)');
      log.clear();
      log.add(api.t(st.rep ? 'AS-REP: تذكرة مشفّرة + مفتاح جلسة مشفّر بمفتاح العميل.' : 'AS-REQ: الوقت المشفّر هو الإثبات — كلمة السر مش موجودة.', st.rep ? 'AS-REP: an encrypted ticket plus a session key encrypted under the client key.' : 'AS-REQ: the encrypted time is the proof — the password is not present.'), 'send');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'c', to: 'k', label: { ar: 'AS-REQ (padata: وقت مشفّر)', en: 'AS-REQ (padata: encrypted time)' } });
      seq.add({ from: 'k', to: 'c', label: { ar: 'AS-REP (TGT + مفتاح جلسة)', en: 'AS-REP (TGT + session key)' }, dashed: true });
      log.add(api.t('العميل فكّ enc-part بمفتاحه → عرف مفتاح الجلسة → بقى عنده TGT. من هنا كلمة السر مش محتاجة تاني.', 'The client decrypted enc-part with its key → learned the session key → now holds a TGT. The password is not needed again.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> Kerberos بيقلب فكرة المصادقة: بدل ما تبعت سرّ، السيرفر بيبعتلك حاجة مشفّرة بالسرّ — ولو فكّيتها يبقى أنت مين بتقول. والتذكرة نفسها مشفّرة بمفتاح السيرفر، فمحدش يقدر يعدّلها. وده أساس single sign-on من سنة ١٩٨٨.',
      '<b>Takeaway:</b> Kerberos inverts authentication: instead of sending a secret, the server sends you something encrypted with it — and if you can decrypt it, you are who you claim. The ticket itself is encrypted under the server key, so nobody can edit it. That is the basis of single sign-on since 1988.'));
  }
});
