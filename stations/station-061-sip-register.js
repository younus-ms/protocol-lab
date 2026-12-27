// ==========================================================================
// المحطة ٦١ — تسجيل SIP (RFC 3261 §10)
// قبل ما حد يتصل بيك، لازم يكون عارف إنت فين. REGISTER بيربط عنوانك المنطقي
// (AOR) بعنوانك الحقيقي (Contact) عند السيرفر — ولمدة محددة (Expires).
// ==========================================================================
LAB.define({
  num: 61, id: 'sip-register', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 4h4l2 5-2 1a11 11 0 0 0 5 5l1-2 5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2z"/></svg>',
  title: { ar: 'SIP REGISTER: قول للسيرفر إنت فين', en: 'SIP REGISTER: tell the server where you are' },
  subtitle: { ar: 'SIP · التسجيل والانتهاء', en: 'SIP · registration and expiry' },
  card: {
    ar: 'السيرفر مش بيعرف مكانك — إنت اللي بتسجّل عنوانك الحقيقي عنده، وبتجدّده قبل ما ينتهي.',
    en: 'The server does not know where you are — you register your real address with it, and refresh before it expires.'
  },
  fact: {
    ar: 'SIP (RFC 3261) نصّي شبه HTTP: طلب بيبدأ بسطر فيه الطريقة والـ URI والنسخة، ثم ترويسات، ثم سطر فاضي. REGISTER (§10) بيربط الـ AOR (عنوان التسجيل، زي sip:ahmed@example.com) بجهاز واحد أو أكتر (Contact). الترويسات الإلزامية: Via (المسار اللي راح منه الطلب وبيرجع منه الرد، وفيه branch)، Max-Forwards (بيقل كل قفزة)، From (فيه tag)، To (من غير tag في الطلب)، Call-ID (معرّف فريد للمحادثة)، CSeq (رقم متزايد + اسم الطريقة)، Contact (العنوان الحقيقي، زي sip:ahmed@192.0.2.44:5060)، Expires (بالثواني). الرد 200 OK بيرجع نفس الـ Call-ID والـ CSeq، وفيه Contact بمعامل expires=3600، وDate. وREGISTER بيستخدم كمان لتحديث التسجيل (نفس الطلب بـ CSeq أعلى) ولإلغائه (Expires: 0). ليه To من غير tag في الطلب؟ لأن الـ tag هو اللي بيعرّف "الحوار" (dialog)، والـ REGISTER مش بيعمل حوار — هو معاملة (transaction) بس. والفرق ده أساسي: INVITE بيعمل حوار، REGISTER لأ.',
    en: 'SIP (RFC 3261) is textual like HTTP: a request starts with a line holding the method, the URI and the version, then headers, then a blank line. REGISTER (§10) binds the AOR (address of record, such as sip:ahmed@example.com) to one or more devices (Contacts). Mandatory headers: Via (the path the request took and the reply returns by, carrying a branch), Max-Forwards (decremented at each hop), From (with a tag), To (without a tag in the request), Call-ID (unique per conversation), CSeq (an increasing number plus the method name), Contact (the real address, such as sip:ahmed@192.0.2.44:5060), and Expires (in seconds). The 200 OK repeats the Call-ID and CSeq and carries a Contact with an expires=3600 parameter plus a Date. REGISTER also refreshes a registration (same request, higher CSeq) and removes one (Expires: 0). Why no tag in To on the request? Because the tag identifies a dialog, and REGISTER creates no dialog — it is only a transaction. That distinction is fundamental: an INVITE creates a dialog, a REGISTER does not.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل الـ Expires وشوف الطلب بيتغيّر. بعد كده اختار «إلغاء التسجيل» (Expires: 0) وشوف الرد بيرجع Contact بصلاحية صفر — ده إلغاء مش حذف صف من جدول.',
    en: '<b>Try this:</b> change Expires and watch the request change. Then pick “unregister” (Expires: 0) and watch the reply return a contact with zero lifetime — a cancellation, not a deleted row.'
  },
  rfcLabel: 'RFC 3261 §10.2',
  sourceLabel: 'RFC 3261 §10 (registrations), §8.1 (requests), §20 (headers), §10.3 (processing)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3261.html#section-10',

  init: function (api) {
    var st = { expires: 3600, unregister: false };

    var wireBody = api.card('wire', { ar: 'طلب REGISTER', en: 'The REGISTER request' }, 'RFC 3261 §10.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'التسجيل والتجديد', en: 'Register and refresh' }, 'RFC 3261 §10');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'u', label: { ar: 'العميل (UA)', en: 'Client (UA)' } },
              { id: 'r', label: { ar: 'سيرفر التسجيل', en: 'Registrar' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mExp = api.metric({ label: { ar: 'الصلاحية', en: 'Expires' }, unit: 's' });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mContacts = api.metric({ label: { ar: 'Contacts', en: 'Contacts' } });
    var mDialog = api.metric({ label: { ar: 'حوار؟', en: 'Dialog?' } });

    api.ui.slider(api.panel, {
      label: { ar: 'Expires (ثانية)', en: 'Expires (seconds)' }, min: 60, max: 7200, step: 60, value: 3600,
      format: function (v) { return v + ' s'; },
      oninput: function (v) { st.expires = v; st.unregister = false; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'إلغاء التسجيل', en: 'Unregister' }, value: false,
      onLabel: { ar: 'Expires: 0', en: 'Expires: 0' }, offLabel: { ar: 'تسجيل عادي', en: 'normal' },
      onchange: function (v) { st.unregister = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت REGISTER', en: 'Send REGISTER' }, kind: 'primary', wide: true,
      onclick: function () { send(); }
    });

    function line(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 127);
      return b.concat([13, 10]);
    }

    function build() {
      var exp = st.unregister ? 0 : st.expires;
      var req = [
        'REGISTER sip:example.com SIP/2.0',
        'Via: SIP/2.0/UDP 192.0.2.44:5060;branch=z9hG4bK776asdhds',
        'Max-Forwards: 70',
        'From: "Ahmed" <sip:ahmed@example.com>;tag=1928301774',
        'To: "Ahmed" <sip:ahmed@example.com>',
        'Call-ID: a84b4c76e66710@192.0.2.44',
        'CSeq: 314159 REGISTER',
        'Contact: <sip:ahmed@192.0.2.44:5060>;expires=' + exp,
        'Expires: ' + exp,
        'Content-Length: 0'
      ];
      var bytes = [];
      req.forEach(function (l) { bytes = bytes.concat(line(l)); });
      bytes = bytes.concat([13, 10]); // سطر فاضي ينتهي بالترويسات
      // مواضع: نسجّل بداية كل سطر
      var offs = [], pos = 0;
      req.forEach(function (l) { offs.push(pos); pos += l.length + 2; });
      var reqLineLen = req[0].length + 2;
      wire.set({ bytes: bytes, fields: [
        { key: 'line', name: { ar: 'سطر الطلب', en: 'Request line' }, bit: 0, bits: reqLineLen * 8,
          meaning: { ar: 'REGISTER + الـ URI + النسخة 2.0.', en: 'REGISTER, the URI, and version 2.0.' }, rfc: 'RFC 3261 §7.1' },
        { key: 'via', name: { ar: 'Via', en: 'Via' }, bit: offs[1] * 8, bits: (req[1].length + 2) * 8,
          meaning: { ar: 'المسار اللي بيرجع منه الرد، وفيه branch=z9hG4bK… اللي بيميّز المعاملة.', en: 'The path the reply returns by, with branch=z9hG4bK… identifying the transaction.' }, rfc: 'RFC 3261 §8.1.1.7' },
        { key: 'from', name: { ar: 'From (فيه tag)', en: 'From (with a tag)' }, bit: offs[3] * 8, bits: (req[3].length + 2) * 8,
          meaning: { ar: 'tag=1928301774 — بيعرّف الطرف في الحوار.', en: 'tag=1928301774 — identifies the party in a dialog.' }, rfc: 'RFC 3261 §20.20' },
        { key: 'to', name: { ar: 'To (من غير tag)', en: 'To (no tag)' }, bit: offs[4] * 8, bits: (req[4].length + 2) * 8,
          meaning: { ar: 'مفيش tag: REGISTER مش بيعمل حوار — لو فيه tag يبقى في حوار.', en: 'No tag: REGISTER creates no dialog — a tag here would mean one exists.' }, rfc: 'RFC 3261 §20.39' },
        { key: 'callid', name: { ar: 'Call-ID', en: 'Call-ID' }, bit: offs[5] * 8, bits: (req[5].length + 2) * 8,
          meaning: { ar: 'a84b4c76e66710@192.0.2.44 — فريد لكل محادثة، وبيترجع زي ما هو.', en: 'a84b4c76e66710@192.0.2.44 — unique per conversation and echoed back.' }, rfc: 'RFC 3261 §20.8' },
        { key: 'cseq', name: { ar: 'CSeq', en: 'CSeq' }, bit: offs[6] * 8, bits: (req[6].length + 2) * 8,
          meaning: { ar: '314159 + اسم الطريقة — الترتيب بيحدد الجديد من القديم.', en: '314159 plus the method name — the order tells new from old.' }, rfc: 'RFC 3261 §20.16' },
        { key: 'contact', name: { ar: 'Contact', en: 'Contact' }, bit: offs[7] * 8, bits: (req[7].length + 2) * 8,
          meaning: { ar: 'العنوان الحقيقي: sip:ahmed@192.0.2.44:5060 — هنا بيتسجّل المكان.', en: 'The real address: sip:ahmed@192.0.2.44:5060 — this is where the location is stored.' }, rfc: 'RFC 3261 §10.2' },
        { key: 'expires', name: { ar: 'Expires', en: 'Expires' }, bit: offs[8] * 8, bits: (req[8].length + 2) * 8,
          meaning: { ar: exp + ' ثانية' + (exp === 0 ? ' — إلغاء التسجيل.' : ' — لازم يتجدّد قبل ما يخلص.'), en: exp + ' seconds' + (exp === 0 ? ' — unregister.' : ' — it must be refreshed before it runs out.') }, rfc: 'RFC 3261 §20.19' },
        { key: 'end', name: { ar: 'سطر فاضي', en: 'Blank line' }, bit: (bytes.length - 2) * 8, bits: 16,
          meaning: { ar: 'CRLF فاضي: نهاية الترويسات (زي HTTP بالظبط).', en: 'An empty CRLF: the end of the headers (exactly like HTTP).' }, rfc: 'RFC 3261 §7.5' }
      ], bitWords: 4,
        title: { ar: 'REGISTER — ' + bytes.length + ' بايت', en: 'REGISTER — ' + bytes.length + ' bytes' } });

      mExp.set(String(exp));
      mSize.set(String(bytes.length));
      mContacts.set('1');
      mDialog.set(api.t('لأ — معاملة بس', 'no — a transaction only'));
      log.clear();
      log.add(api.t('REGISTER → sip:example.com · Contact · Expires ' + exp, 'REGISTER → sip:example.com · Contact · expires ' + exp), 'send');
      log.add(api.t('الرد: 200 OK بنفس Call-ID وCSeq', 'Reply: 200 OK with the same Call-ID and CSeq'), 'recv');
    }
    build();

    function send() {
      seq.clear();
      seq.add({ from: 'u', to: 'r', label: { ar: 'REGISTER (CSeq 314159)', en: 'REGISTER (CSeq 314159)' } });
      seq.add({ from: 'r', to: 'u', label: { ar: '200 OK · Contact;expires=' + (st.unregister ? 0 : st.expires), en: '200 OK · Contact;expires=' + (st.unregister ? 0 : st.expires) }, dashed: true });
      if (!st.unregister) {
        seq.add({ from: 'u', to: 'r', label: { ar: 'REGISTER تجديد (CSeq 314160)', en: 'REGISTER refresh (CSeq 314160)' } });
        seq.add({ from: 'r', to: 'u', label: { ar: '200 OK', en: '200 OK' }, dashed: true });
        log.add(api.t('التجديد بيتبعت قبل انتهاء الصلاحية بنص المدة عادة — لو اتأخر، المكالمات بتفشل.', 'The refresh normally goes out at half the lifetime — delay it and calls start failing.'), 'ok');
      } else {
        log.add(api.t('Expires: 0 ألغى التسجيل — السيرفر مش هيلاقي مكانك بعد كده.', 'Expires: 0 removed the registration — the server will not find you after that.'), 'warn');
      }
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SIP بيفصل بين «مين» (AOR) و«فين» (Contact)، والتسجيل هو الرابط بينهم — ومحدود بوقت عشان الجهاز اللي اختفى ما يفضلش معلّق للأبد. وغياب الـ tag من To مش سهو: معناه إن ده معاملة مش حوار.',
      '<b>Takeaway:</b> SIP separates “who” (the AOR) from “where” (the Contact), and registration is the link — time-limited so a device that vanishes does not stay dangling forever. And the missing tag in To is not an oversight: it means this is a transaction, not a dialog.'));
  }
});
