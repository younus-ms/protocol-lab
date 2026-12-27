// ==========================================================================
// المحطة ٧٤ — Kerberos: TGS وAP (RFC 4120 §3.2, §3.3)
// التذكرة الأولى (TGT) بتشتري تذاكر خدمة، وتذكرة الخدمة بتفتح الخدمة —
// وكل مرة بمفتاح مختلف، وكلمة السر ما بتتحركش أبدًا.
// ==========================================================================
LAB.define({
  num: 74, id: 'kerberos-tgs', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h10v8H4z"/><path d="M14 12h6M17 9l3 3-3 3"/><circle cx="8" cy="12" r="1.5"/></svg>',
  title: { ar: 'TGS وAP: تذكرة تفتح خدمة', en: 'TGS and AP: a ticket opens a service' },
  subtitle: { ar: 'Kerberos · من TGT لتذكرة خدمة', en: 'Kerberos · from TGT to service ticket' },
  card: {
    ar: 'الـ TGT مش بتفتح الخدمة: بتشتري تذكرة خدمة، والمصادقة نفسها بتتبعت في authenticator مشفّر بمفتاح الجلسة.',
    en: 'The TGT does not open the service: it buys a service ticket, and the proof itself travels in an authenticator encrypted under the session key.'
  },
  fact: {
    ar: 'بعد ما العميل عنده TGT ومفتاح جلسة، بيبعت TGS-REQ (msg-type ١٢): pvno، msg-type، padata (AP-REQ جوّاه: TGT + authenticator مشفّر بمفتاح الجلسة)، وreq-body فيه sname (الخدمة المطلوبة، زي HTTP/server.example.com). الـ KDC بيفك الـ TGT (لأنه هو اللي مشفّرها) ويتأكد إن الـ authenticator سليم، وبيرد بـ TGS-REP (msg-type ١٣): تذكرة خدمة (مشفّرة بمفتاح الخدمة نفسها — العميل ما يقدرش يقراها) وenc-part مشفّر بمفتاح الجلسة فيه مفتاح جلسة جديد للخدمة. بعد كده العميل بيبعت للخدمة AP-REQ (msg-type ١٤): التذكرة + authenticator (اسم العميل ووقت مشفّرين بمفتاح جلسة الخدمة). الخدمة بتفك التذكرة بمفتاحها هي، وتلاقي جوه مفتاح الجلسة، وتفك الـ authenticator بيه — فتعرف مين العميل. الميزة: كلمة السر عمرها ما تحركت، والـ KDC هو الطرف الوحيد اللي يعرف كل المفاتيح. وحماية إعادة الإرسال: الـ authenticator فيه وقت (عادة ٥ دقايق)، والخدمة بتحتفظ بالـ authenticators الأخيرة عشان ترفض التكرار.',
    en: 'Once the client holds a TGT and a session key it sends TGS-REQ (msg-type 12): pvno, msg-type, padata (an AP-REQ inside: the TGT plus an authenticator encrypted under the session key), and a req-body naming the service (sname, such as HTTP/server.example.com). The KDC decrypts the TGT (it encrypted it), checks the authenticator, and answers with TGS-REP (msg-type 13): a service ticket (encrypted under the service’s own key — the client cannot read it) and an enc-part encrypted under the session key carrying a fresh session key for the service. The client then sends AP-REQ (msg-type 14) to the service: the ticket plus an authenticator (client name and time encrypted under the service session key). The service decrypts the ticket with its own key, finds the session key inside, decrypts the authenticator with it — and so knows who the client is. The gain: the password never moves, and the KDC is the only party holding all the keys. Replay protection: the authenticator carries a time (typically five minutes) and the service keeps recent authenticators to reject repeats.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين TGS-REQ وTGS-REP وAP-REQ وشوف التذكرة بتتغيّر: تذكرة خدمة مشفّرة بمفتاح الخدمة، والـ authenticator بمفتاح الجلسة. لاحظ إن العميل ما بيشوفش مفتاح الخدمة أبدًا.',
    en: '<b>Try this:</b> switch between TGS-REQ, TGS-REP and AP-REQ and watch the ticket change: a service ticket encrypted under the service key, and the authenticator under the session key. Note the client never sees the service’s key at all.'
  },
  rfcLabel: 'RFC 4120 §3.2',
  sourceLabel: 'RFC 4120 §3.2 (TGS exchange), §3.3 (AP exchange), §5.5.1 (AP-REQ), §5.5.2 (authenticator), §5.3 (tickets)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4120.html#section-3.2',

  init: function (api) {
    var st = { step: 'tgs-req' };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 4120 §5');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المسار الكامل', en: 'The full path' }, 'RFC 4120 §3.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 'k', label: { ar: 'KDC', en: 'KDC' } },
              { id: 's', label: { ar: 'الخدمة', en: 'Service' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'msg-type', en: 'msg-type' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mEnc = api.metric({ label: { ar: 'مشفّر بمفتاح', en: 'Encrypted under' } });
    var mSvc = api.metric({ label: { ar: 'الخدمة', en: 'Service' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الرسالة', en: 'Message' }, value: 'tgs-req',
      options: [{ value: 'tgs-req', label: { ar: 'TGS-REQ', en: 'TGS-REQ' } },
                { value: 'tgs-rep', label: { ar: 'TGS-REP', en: 'TGS-REP' } },
                { value: 'ap-req', label: { ar: 'AP-REQ', en: 'AP-REQ' } }],
      onchange: function (v) { st.step = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'نفّذ المسار', en: 'Run the path' }, kind: 'primary', wide: true,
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
    function blob(n, seed) { var b = []; for (var i = 0; i < n; i++) b.push((seed + i * 7) & 255); return tlv(0x04, b); }

    function build() {
      var bytes, fields, tag, mtype;
      if (st.step === 'tgs-req') {
        var apReq = tlv(0x6e, integer(5).concat(integer(14))
          .concat(tlv(0xa1, tlv(0x30, tlv(0xa0, integer(5)).concat(str('EXAMPLE.COM')).concat(tlv(0xa2, tlv(0x30, str('krbtgt')).concat(str('EXAMPLE.COM')))).concat(blob(24, 0x31)))))
          .concat(tlv(0xa2, tlv(0x30, integer(18).concat(blob(40, 0x77)))))
        );
        var padata = tlv(0xa3, tlv(0x30, integer(1).concat(tlv(0xa2, apReq))));
        bytes = tlv(0x6c, integer(5).concat(integer(12)).concat(padata)
          .concat(tlv(0xa4, tlv(0x30, integer(0x40810010).concat(str('HTTP/server.example.com')).concat(str('20251226000000Z')).concat(integer(0x2b1c3d4e)).concat(tlv(0x30, integer(18)))))));
        tag = '0x6C'; mtype = '12 (TGS-REQ)';
        fields = [
          { key: 'app', name: { ar: 'التطبيق', en: 'Application tag' }, bit: 0, bits: 16, meaning: { ar: '0x6C = [APPLICATION 12] = TGS-REQ.', en: '0x6C = [APPLICATION 12] = TGS-REQ.' }, rfc: 'RFC 4120 §5.4.1' },
          { key: 'mtype', name: { ar: 'msg-type', en: 'msg-type' }, bit: 40, bits: 24, meaning: { ar: '١٢ = TGS-REQ.', en: '12 = TGS-REQ.' }, rfc: 'RFC 4120 §5.4.1' },
          { key: 'padata', name: { ar: 'padata (AP-REQ)', en: 'padata (AP-REQ)' }, bit: 66, bits: padata.length * 8, meaning: { ar: 'جوّاها AP-REQ: الـ TGT + authenticator مشفّر بمفتاح الجلسة — إثبات إن العميل صاحب الـ TGT.', en: 'Inside it an AP-REQ: the TGT plus an authenticator encrypted under the session key — proof the client holds the TGT.' }, rfc: 'RFC 4120 §5.5.1' },
          { key: 'sname', name: { ar: 'sname', en: 'sname' }, bit: (66 + padata.length) * 8, bits: (bytes.length - 66 - padata.length) * 8, meaning: { ar: 'HTTP/server.example.com — الخدمة المطلوبة، وممكن كمان يكون krbtgt لنطاق تاني.', en: 'HTTP/server.example.com — the service wanted, or krbtgt for another realm.' }, rfc: 'RFC 4120 §5.4.1' }
        ];
        mEnc.set(api.t('مفتاح الجلسة', 'session key'));
      } else if (st.step === 'tgs-rep') {
        var ticket = tlv(0xa1, tlv(0x30, tlv(0xa0, integer(5)).concat(str('EXAMPLE.COM')).concat(tlv(0xa2, tlv(0x30, str('HTTP')).concat(str('server.example.com')))).concat(blob(48, 0x44))));
        var encPart = tlv(0xa6, tlv(0x30, integer(18).concat(integer(2)).concat(blob(48, 0x91))));
        bytes = tlv(0x6d, integer(5).concat(integer(13)).concat(ticket).concat(encPart));
        tag = '0x6D'; mtype = '13 (TGS-REP)';
        fields = [
          { key: 'app', name: { ar: 'التطبيق', en: 'Application tag' }, bit: 0, bits: 16, meaning: { ar: '0x6D = [APPLICATION 13] = TGS-REP.', en: '0x6D = [APPLICATION 13] = TGS-REP.' }, rfc: 'RFC 4120 §5.4.2' },
          { key: 'ticket', name: { ar: 'تذكرة الخدمة', en: 'Service ticket' }, bit: 48, bits: 60 * 8, meaning: { ar: 'مشفّرة بمفتاح الخدمة — العميل بياخدها وما يقدرش يقراها.', en: 'Encrypted under the service key — the client carries it without being able to read it.' }, rfc: 'RFC 4120 §5.3' },
          { key: 'enc', name: { ar: 'enc-part', en: 'enc-part' }, bit: (48 + 60 * 8) * 8, bits: (bytes.length - 48 - 60) * 8, meaning: { ar: 'مشفّر بمفتاح الجلسة: فيه مفتاح جلسة جديد خاص بالخدمة.', en: 'Encrypted under the session key: it carries a new session key for the service.' }, rfc: 'RFC 4120 §5.4.2' }
        ];
        mEnc.set(api.t('مفتاح الخدمة', 'service key'));
      } else {
        var ticket2 = tlv(0xa1, tlv(0x30, tlv(0xa0, integer(5)).concat(str('EXAMPLE.COM')).concat(tlv(0xa2, tlv(0x30, str('HTTP')).concat(str('server.example.com')))).concat(blob(48, 0x44))));
        var auth = tlv(0xa2, tlv(0x30, integer(5)).concat(str('ahmed')).concat(str('EXAMPLE.COM')).concat(blob(16, 0x12)));
        bytes = tlv(0x6e, integer(5).concat(integer(14)).concat(ticket2).concat(auth));
        tag = '0x6E'; mtype = '14 (AP-REQ)';
        fields = [
          { key: 'app', name: { ar: 'التطبيق', en: 'Application tag' }, bit: 0, bits: 16, meaning: { ar: '0x6E = [APPLICATION 14] = AP-REQ.', en: '0x6E = [APPLICATION 14] = AP-REQ.' }, rfc: 'RFC 4120 §5.5.1' },
          { key: 'ticket', name: { ar: 'التذكرة', en: 'The ticket' }, bit: 48, bits: 60 * 8, meaning: { ar: 'نفس التذكرة اللي جت من الـ KDC — الخدمة بتفكها بمفتاحها.', en: 'The very ticket the KDC issued — the service decrypts it with its own key.' }, rfc: 'RFC 4120 §5.5.1' },
          { key: 'auth', name: { ar: 'authenticator', en: 'authenticator' }, bit: (48 + 60 * 8) * 8, bits: (bytes.length - 48 - 60) * 8, meaning: { ar: 'اسم العميل ووقت مشفّرين بمفتاح جلسة الخدمة — بيقول "أنا اللي في التذكرة، وده وقتي".', en: 'Client name and time encrypted under the service session key — “I am the one in that ticket, and here is my time.”' }, rfc: 'RFC 4120 §5.5.2' }
        ];
        mEnc.set(api.t('مفتاح جلسة الخدمة', 'service session key'));
      }
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: mtype + ' — ' + bytes.length + ' بايت', en: mtype + ' — ' + bytes.length + ' bytes' } });
      mType.set(mtype);
      mSize.set(String(bytes.length));
      mSvc.set('HTTP/server.example.com');
      log.clear();
      log.add(api.t(mtype + ' · ' + bytes.length + ' بايت', mtype + ' · ' + bytes.length + ' bytes'), 'send');
      if (st.step === 'ap-req') log.add(api.t('الخدمة بتفك التذكرة بمفتاحها، وتلاقي مفتاح الجلسة، وتفك الـ authenticator بيه — فتعرف مين العميل من غير ما تكلّم الـ KDC.', 'The service decrypts the ticket with its key, finds the session key, decrypts the authenticator with it — and knows the client without asking the KDC.'), 'ok');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'c', to: 'k', label: { ar: 'TGS-REQ (AP-REQ + TGT)', en: 'TGS-REQ (AP-REQ + TGT)' } });
      seq.add({ from: 'k', to: 'c', label: { ar: 'TGS-REP (تذكرة خدمة)', en: 'TGS-REP (service ticket)' }, dashed: true });
      seq.add({ from: 'c', to: 's', label: { ar: 'AP-REQ (تذكرة + authenticator)', en: 'AP-REQ (ticket + authenticator)' } });
      seq.add({ from: 's', to: 'c', label: { ar: 'AP-REP (اختياري)', en: 'AP-REP (optional)' }, dashed: true });
      log.add(api.t('الخدمة ما كلّمتش الـ KDC: التذكرة نفسها كفاية لأن الـ KDC هو اللي مشفّرها بمفتاح الخدمة.', 'The service never asked the KDC: the ticket is enough because the KDC encrypted it under the service key.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> Kerberos بيشتغل بمفاتيح مش بكلمات سر: TGT بتشتري تذكرة خدمة، وتذكرة الخدمة بتفتح الخدمة، وكل خطوة بمفتاح مختلف ومعاها وقت يمنع التكرار. والخدمة بتتحقق لوحدها من غير ما تسأل الـ KDC — وده اللي بيخلي النظام يتحمّل ملايين الطلبات.',
      '<b>Takeaway:</b> Kerberos runs on keys, not passwords: the TGT buys a service ticket, the service ticket opens the service, and each step uses a different key with a timestamp that blocks replay. And the service verifies on its own without asking the KDC — which is what lets the system carry millions of requests.'));
  }
});
