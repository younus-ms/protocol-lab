// ==========================================================================
// المحطة ٤٤ — IMAP: FETCH والأرقام (RFC 3501 §6.4.5, §7.4.2)
// FETCH هو قلب IMAP: بتطلب حاجة معيّنة من رسالة معيّنة. والمفتاح إن في
// رقمين: sequence number بيتغيّر لما رسالة تتمسح، وUID ثابت ما بيتغيّرش.
// ==========================================================================
LAB.define({
  num: 44, id: 'imap-fetch', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16v12H4z"/><path d="M8 10h8M8 14h5"/><path d="M16 17l3 3"/></svg>',
  title: { ar: 'FETCH: تطلب جزء مش الرسالة كلها', en: 'FETCH: ask for a part, not the whole message' },
  subtitle: { ar: 'IMAP · FETCH وUID', en: 'IMAP · FETCH and UIDs' },
  card: {
    ar: 'مش لازم تنزّل الرسالة عشان تعرف مين بعتها — FETCH بياخد اللي طلبته بالظبط، وUID بيفضل ثابت.',
    en: 'You do not need the whole message to know who sent it — FETCH returns exactly what you asked for, and the UID never moves.'
  },
  fact: {
    ar: 'FETCH (RFC 3501 §6.4.5) بياخد مجموعة رسائل وتعبير عن البيانات: "FETCH 1:3 (FLAGS UID)"، "FETCH 1 BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]"، "FETCH 1 BODY[TEXT]<0.1024>" (جزء جزئي — ١٠٢٤ بايت من أول النص). عناصر البيانات: FLAGS (\\Seen و\\Answered و\\Flagged و\\Deleted و\\Draft)، INTERNALDATE، RFC822.SIZE، ENVELOPE (ترويسات مُحلَّلة: التاريخ والموضوع ومن/إلى)، BODYSTRUCTURE (شجرة الأجزاء والأنواع والترميزات)، BODY[...] لجزء معيّن، وUID. الفرق بين BODY وBODY.PEEK: BODY بيحط علامة \\Seen على الرسالة، وPEEK بيقرا من غير ما يغيّر العلامات — وده اللي أي عميل محترم بيستخدمه. الـ sequence number (١، ٢، ٣…) هو ترتيب الرسائل في الصندوق وبيتغيّر لما رسالة تتمسح — فمينفعش تخزّنه. الـ UID (رقم ٣٢ بت) ثابت طول عمر الرسالة في الصندوق، والـ UIDVALIDITY بيقول إمتى الـ UIDs اتغيّرت كلها (لو رجع رقم مختلف يبقى الكاش كله بايظ). UID FETCH بيشتغل بالـ UIDs، وUIDNEXT وUIDVALIDITY بيرجعوا في رد SELECT. الرد: "* 1 FETCH (UID 1042 FLAGS (\\Seen) RFC822.SIZE 4211)" — والوسم في الآخر.',
    en: 'FETCH (RFC 3501 §6.4.5) takes a message set and a data item list: “FETCH 1:3 (FLAGS UID)”, “FETCH 1 BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]”, “FETCH 1 BODY[TEXT]<0.1024>” (a partial — 1024 bytes of the start of the text). Data items: FLAGS (\\Seen, \\Answered, \\Flagged, \\Deleted, \\Draft), INTERNALDATE, RFC822.SIZE, ENVELOPE (parsed headers: date, subject, from, to), BODYSTRUCTURE (the tree of parts, types and encodings), BODY[...] for a specific part, and UID. The difference between BODY and BODY.PEEK: BODY sets \\Seen, PEEK reads without touching the flags — which is what any decent client uses. The sequence number (1, 2, 3…) is the order of messages in the mailbox and shifts when one is expunged, so it must never be stored. The UID (32 bits) is stable for the life of the message in that mailbox, and UIDVALIDITY says when the UIDs all changed (a different value means the cache is void). UID FETCH works in UIDs, and UIDNEXT and UIDVALIDITY come back in the SELECT reply. The reply: “* 1 FETCH (UID 1042 FLAGS (\\Seen) RFC822.SIZE 4211)” — with the tag at the end.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين BODY وBODY.PEEK وشوف علامة \\Seen بتظهر ولا لأ. بعد كده اختار «جزء جزئي» وشوف الرد بياخد أول ١٠٢٤ بايت بس — ده اللي بيخلي معاينة الرسالة في الموبايل رخيصة. وأخيرًا امسح رسالة وشوف الـ sequence numbers بتتحرك والـ UIDs ثابتة.',
    en: '<b>Try this:</b> switch between BODY and BODY.PEEK and see whether \\Seen appears. Then pick “partial” and watch the reply take only the first 1024 bytes — that is what makes a phone preview cheap. Finally expunge a message and watch the sequence numbers shift while the UIDs stay put.'
  },
  rfcLabel: 'RFC 3501 §6.4.5',
  sourceLabel: 'RFC 3501 §6.4.5 (FETCH), §7.4.2 (FETCH response), §2.3.1.1 (sequence vs UID), §9 (UIDVALIDITY)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3501.html#section-6.4.5',

  init: function (api) {
    var st = { item: 'envelope', peek: true, expunged: false };

    var wireBody = api.card('wire', { ar: 'الرد على السلك', en: 'The reply on the wire' }, 'RFC 3501 §7.4.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الصندوق والأرقام', en: 'The mailbox and its numbers' }, 'RFC 3501 §2.3.1.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'seq', en: 'seq' }, { ar: 'UID', en: 'UID' }, { ar: 'من', en: 'From' }, { ar: 'الموضوع', en: 'Subject' }, { ar: 'حجم', en: 'Size' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mBytes = api.metric({ label: { ar: 'بايت راجعة', en: 'Bytes returned' }, unit: 'B' });
    var mSeen = api.metric({ label: { ar: '\\Seen', en: '\\Seen' } });
    var mSeq = api.metric({ label: { ar: 'seq', en: 'seq' } });
    var mUid = api.metric({ label: { ar: 'UID', en: 'UID' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'اللي بتطلبه', en: 'What you ask for' }, value: 'envelope',
      options: [{ value: 'envelope', label: { ar: 'ENVELOPE', en: 'ENVELOPE' } },
                { value: 'flags', label: { ar: 'FLAGS', en: 'FLAGS' } },
                { value: 'size', label: { ar: 'RFC822.SIZE', en: 'RFC822.SIZE' } },
                { value: 'part', label: { ar: 'جزء ١٠٢٤ بايت', en: '1024-byte part' } }],
      onchange: function (v) { st.item = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'استخدم BODY.PEEK', en: 'Use BODY.PEEK' }, value: true,
      onLabel: { ar: 'PEEK', en: 'PEEK' }, offLabel: { ar: 'BODY', en: 'BODY' },
      onchange: function (v) { st.peek = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'امسح الرسالة ٢', en: 'Expunge message 2' }, wide: true,
      onclick: function () { st.expunged = true; build(); log.add(api.t('اتمسحت الرسالة ٢: الأرقام التسلسلية اتحركت، والـ UIDs ما اتغيّرتش.', 'Message 2 expunged: the sequence numbers shifted, the UIDs did not.'), 'warn'); }
    });

    var MAIL = [
      { seq: 1, uid: 1042, from: 'ahmed@example.net', subj: 'Re: invoice', size: 4211 },
      { seq: 2, uid: 1043, from: 'sara@example.org', subj: 'Meeting notes', size: 1880 },
      { seq: 3, uid: 1045, from: 'billing@example.com', subj: 'Your receipt', size: 9314 }
    ];

    function rows() {
      var list = st.expunged ? MAIL.filter(function (m) { return m.uid !== 1043; }) : MAIL;
      return list.map(function (m, i) { return { seq: i + 1, uid: m.uid, from: m.from, subj: m.subj, size: m.size }; });
    }

    function build() {
      var r = rows()[0];
      var text, fields, bytes;
      if (st.item === 'envelope') {
        text = '* 1 FETCH (UID ' + r.uid + ' ENVELOPE ("Mon, 22 Dec 2025 10:14:03 +0200" "' + r.subj + '" (("Ahmed" NIL "ahmed" "example.net")) (("Ahmed" NIL "ahmed" "example.net")) (("Ahmed" NIL "ahmed" "example.net")) (("Sara" NIL "sara" "example.org")) NIL NIL NIL "<abc123@example.net>"))\r\n';
      } else if (st.item === 'flags') {
        text = '* 1 FETCH (UID ' + r.uid + ' FLAGS (' + (st.peek ? '' : '\\Seen ') + '\\Answered))\r\n';
      } else if (st.item === 'size') {
        text = '* 1 FETCH (UID ' + r.uid + ' RFC822.SIZE ' + r.size + ')\r\n';
      } else {
        text = '* 1 FETCH (UID ' + r.uid + ' BODY[TEXT]<0> {1024}\r\n' + 'Lorem ipsum dolor sit amet, consectetur adipiscing elit. '.repeat(18).slice(0, 1024) + ')\r\n';
      }
      bytes = [];
      for (var i = 0; i < text.length; i++) bytes.push(text.charCodeAt(i) & 127);
      var offUid = text.indexOf('UID');
      var offItem = text.indexOf(st.item === 'part' ? 'BODY' : st.item.toUpperCase().replace('PART', 'BODY'));
      fields = [
        { key: 'untagged', name: { ar: 'رد غير موسوم', en: 'Untagged reply' }, bit: 0, bits: 16,
          meaning: { ar: '"* " — رد مش مرتبط بأمر، بيوصل في أي وقت.', en: '“* ” — a reply not tied to a command; it may arrive at any time.' }, rfc: 'RFC 3501 §7' },
        { key: 'seq', name: { ar: 'رقم الرسالة', en: 'Message number' }, bit: 16, bits: 8,
          meaning: { ar: '١ — ترتيب في الصندوق، بيتغيّر بعد الحذف.', en: '1 — position in the mailbox, and it shifts after an expunge.' }, rfc: 'RFC 3501 §2.3.1.1' },
        { key: 'uid', name: { ar: 'UID', en: 'UID' }, bit: offUid * 8, bits: 8 * 8,
          meaning: { ar: String(r.uid) + ' — ثابت طول عمر الرسالة. ده اللي بيتخزّن في العميل.', en: String(r.uid) + ' — stable for the life of the message. This is what a client stores.' }, rfc: 'RFC 3501 §2.3.1.1' },
        { key: 'item', name: { ar: 'العنصر المطلوب', en: 'Requested item' }, bit: (offItem >= 0 ? offItem : offUid + 8) * 8, bits: Math.min(80, (bytes.length - (offItem >= 0 ? offItem : offUid + 8)) * 8),
          meaning: { ar: st.item === 'envelope' ? 'ENVELOPE: ترويسات مُحلَّلة (تاريخ، موضوع، من، إلى) بدون الجسم — صغيرة ورخيصة.' : st.item === 'flags' ? 'FLAGS: العلامات فقط — ده اللي بيخلي قائمة الرسائل تتحدّث بسرعة.' : st.item === 'size' ? 'RFC822.SIZE: الحجم بالبايت بدون تنزيل.' : 'BODY[TEXT]<0>: أول ١٠٢٤ بايت من النص — معاينة بدون تنزيل الرسالة.', en: st.item === 'envelope' ? 'ENVELOPE: parsed headers (date, subject, from, to) without the body — small and cheap.' : st.item === 'flags' ? 'FLAGS: the flags only — which is what makes a message list update fast.' : st.item === 'size' ? 'RFC822.SIZE: the size in bytes without downloading.' : 'BODY[TEXT]<0>: the first 1024 bytes of the text — a preview without the download.' }, rfc: 'RFC 3501 §7.4.2' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: 'رد FETCH — ' + bytes.length + ' بايت', en: 'FETCH reply — ' + bytes.length + ' bytes' } });

      mBytes.set(String(bytes.length));
      mSeen.set(st.peek ? api.t('بدون تغيير', 'unchanged') : api.t('اتحطت', 'set'));
      mSeq.set('1');
      mUid.set(String(r.uid));
      tbl.set(rows().map(function (x, i) {
        return { cells: [String(x.seq), String(x.uid), x.from, x.subj, String(x.size)], on: i === 0 };
      }));
      log.add('a4 FETCH ' + (st.item === 'part' ? '1 BODY.PEEK[TEXT]<0.1024>' : '1 (' + st.item.toUpperCase() + ')'), 'send');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> IMAP بيسمح تطلب الجزء اللي محتاجه بس: ترويسات بدون جسم، حجم بدون تنزيل، وأول كيلوبايت للمعاينة. والقاعدة اللي لو اتكسرت بيبوظ العميل: خزّن UID مش sequence number — الأول ثابت، والتاني بيتحرك مع أي حذف.',
      '<b>Takeaway:</b> IMAP lets you ask for just the part you need: headers without the body, a size without a download, the first kilobyte for a preview. And the rule that breaks clients when ignored: store the UID, not the sequence number — the first is stable, the second shifts with any expunge.'));
  }
});
