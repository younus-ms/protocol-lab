// ==========================================================================
// المحطة ٤٣ — حالات IMAP (RFC 3501)
// IMAP مش أوامر حرة: للاتصال أربع حالات، وكل أمر مسموح في حالة معيّنة بس.
// عشان كده لازم تعرف إنت فين قبل ما تبعت أي أمر.
// ==========================================================================
LAB.define({
  num: 43, id: 'imap', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16v4H4zM4 14h16v4H4z"/><path d="M7 8h.01M7 16h.01"/></svg>',
  title: { ar: 'IMAP: أربع حالات لكل أمر', en: 'IMAP: four states, and every command has its place' },
  subtitle: { ar: 'IMAP · الحالات والأوامر', en: 'IMAP · states and commands' },
  card: {
    ar: 'مش كل أمر ينفع في أي وقت: LOGIN قبل المصادقة بس، وFETCH بعد اختيار صندوق بس — الحالة هي اللي بتحدد.',
    en: 'Not every command works any time: LOGIN only before authentication, FETCH only after selecting a mailbox — the state decides.'
  },
  fact: {
    ar: 'IMAP4rev1 (RFC 3501) اتصال بحالة واضحة: (١) Not Authenticated — الاتصال قام ومستني LOGIN أو STARTTLS/AUTHENTICATE. (٢) Authenticated — المصادقة نجحت، والأوامر المتاحة: SELECT وEXAMINE وCREATE وDELETE وRENAME وSUBSCRIBE وLIST وAPPEND. (٣) Selected — بعد SELECT أو EXAMINE، وهنا بس بيشتغل FETCH وSTORE وCOPY وEXPUNGE وSEARCH. (٤) Logout — بعد LOGOUT. كل أمر بيبدأ بوسم (tag) اختياري من العميل زي "a1"، وكل رد بينتهي بنفس الوسم: "a1 OK …" أو "a1 NO …" أو "a1 BAD …". الردود غير المطلوبة بتبدأ بـ "* ": "* OK"، "* 3 EXISTS" (عدد الرسائل)، "* 1 FETCH (…)"، "* BYE". وده اللي بيخلي IMAP غير متزامن: السيرفر يقدر يبعت تحديثات في أي وقت. EXAMINE بيفتح الصندوق للقراءة فقط، وSELECT للقراءة والكتابة. وأهم فرق عن POP3: الرسائل بتفضل على السيرفر، والعميل بيشتغل عليها بأرقام (sequence numbers تتغيّر، أو UIDs ثابتة).',
    en: 'IMAP4rev1 (RFC 3501) is a connection with explicit state: (1) Not Authenticated — connected, waiting for LOGIN or STARTTLS/AUTHENTICATE. (2) Authenticated — authentication succeeded, and the available commands are SELECT, EXAMINE, CREATE, DELETE, RENAME, SUBSCRIBE, LIST and APPEND. (3) Selected — after SELECT or EXAMINE, and only here do FETCH, STORE, COPY, EXPUNGE and SEARCH work. (4) Logout — after LOGOUT. Every command starts with a client-chosen tag such as “a1”, and every reply ends with that same tag: “a1 OK …”, “a1 NO …” or “a1 BAD …”. Untagged replies start with “* ”: “* OK”, “* 3 EXISTS” (message count), “* 1 FETCH (…)”, “* BYE”. That is what makes IMAP asynchronous: the server may send updates at any time. EXAMINE opens a mailbox read-only, SELECT read-write. The big difference from POP3: messages stay on the server and the client works with numbers (sequence numbers that shift, or stable UIDs).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> جرّب تبعت FETCH وإنت لسه ما عملتش SELECT — هتلاقي الرد BAD. بعد كده اختار صندوق وشوف الحالة بتتغيّر وFETCH بيشتغل. وبص على الوسم في كل رد: هو اللي بيربط الرد بالأمر.',
    en: '<b>Try this:</b> try FETCH before any SELECT — the reply is BAD. Then select a mailbox, watch the state change and FETCH work. And watch the tag in every reply: it is what ties a reply to its command.'
  },
  rfcLabel: 'RFC 3501 §3',
  sourceLabel: 'RFC 3501 §3 (states), §6.3 (authenticated), §6.4 (selected), §7.1 (tagged/untagged responses)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3501.html#section-3',

  init: function (api) {
    var st = { cur: 'NOTAUTH' };

    var fsmBody = api.card('stage', { ar: 'الحالات', en: 'The states' }, 'RFC 3501 §3');
    var states = [
      { id: 'NOTAUTH', x: 0.18, y: 0.22, label: { ar: 'Not Authenticated', en: 'Not Authenticated' }, note: { ar: 'مستني LOGIN أو STARTTLS.', en: 'Waiting for LOGIN or STARTTLS.' } },
      { id: 'AUTH', x: 0.55, y: 0.22, label: { ar: 'Authenticated', en: 'Authenticated' }, note: { ar: 'دخلت — لكن مفيش صندوق مختار.', en: 'In — but no mailbox selected.' } },
      { id: 'SELECTED', x: 0.55, y: 0.68, label: { ar: 'Selected', en: 'Selected' }, note: { ar: 'صندوق مفتوح: FETCH وSTORE شغالين.', en: 'A mailbox is open: FETCH and STORE work.' } },
      { id: 'LOGOUT', x: 0.85, y: 0.68, label: { ar: 'Logout', en: 'Logout' }, note: { ar: 'الاتصال بيقفل.', en: 'The connection closes.' } }
    ];
    var edges = [
      { from: 'NOTAUTH', to: 'AUTH', label: { ar: 'LOGIN ناجح', en: 'LOGIN ok' } },
      { from: 'NOTAUTH', to: 'LOGOUT', label: { ar: 'LOGOUT', en: 'LOGOUT' }, dashed: true },
      { from: 'AUTH', to: 'SELECTED', label: { ar: 'SELECT / EXAMINE', en: 'SELECT / EXAMINE' } },
      { from: 'SELECTED', to: 'AUTH', label: { ar: 'CLOSE', en: 'CLOSE' }, dashed: true },
      { from: 'AUTH', to: 'LOGOUT', label: { ar: 'LOGOUT', en: 'LOGOUT' }, dashed: true },
      { from: 'SELECTED', to: 'LOGOUT', label: { ar: 'LOGOUT', en: 'LOGOUT' }, dashed: true }
    ];
    var fsm = LAB.fsm(fsmBody, { states: states, edges: edges, current: 'NOTAUTH', height: 330 });

    var wireBody = api.card('wire', { ar: 'الرسالة الأخيرة على السلك', en: 'The last line on the wire' }, 'RFC 3501 §7.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var logBody = api.card('log', { ar: 'المحادثة', en: 'The conversation' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });
    var mCmd = api.metric({ label: { ar: 'الأمر', en: 'Command' } });
    var mResp = api.metric({ label: { ar: 'الرد', en: 'Reply' } });
    var mUntagged = api.metric({ label: { ar: 'ردود غير موسومة', en: 'Untagged' } });

    var untagged = 0;
    api.ui.actions(api.panel, [
      { label: { ar: 'LOGIN', en: 'LOGIN' }, onclick: function () { doCmd('LOGIN', 'a1'); } },
      { label: { ar: 'SELECT INBOX', en: 'SELECT INBOX' }, onclick: function () { doCmd('SELECT', 'a2'); } },
      { label: { ar: 'FETCH 1 (FLAGS)', en: 'FETCH 1 (FLAGS)' }, onclick: function () { doCmd('FETCH', 'a3'); } },
      { label: { ar: 'CLOSE', en: 'CLOSE' }, onclick: function () { doCmd('CLOSE', 'a4'); } },
      { label: { ar: 'LOGOUT', en: 'LOGOUT' }, onclick: function () { doCmd('LOGOUT', 'a5'); }, wide: true }
    ]);

    function setState(s, cmd, ok) {
      st.cur = s;
      fsm.set(s);
      mState.set(s);
      mCmd.set(cmd);
      mResp.set(ok);
      mUntagged.set(String(untagged));
    }

    function wire2(text, tag, verb) {
      var b = [];
      for (var i = 0; i < text.length; i++) b.push(text.charCodeAt(i) & 127);
      b.push(13, 10);
      var tagLen = tag.length;
      var verbStart = text.indexOf(verb);
      wire.set({ bytes: b, fields: [
        { key: 'tag', name: { ar: 'الوسم', en: 'Tag' }, bit: 0, bits: tagLen * 8,
          meaning: { ar: tag + ' — اختياره العميل، وكل رد بيرجع بنفس الوسم.', en: tag + ' — chosen by the client; the reply comes back with the same tag.' }, rfc: 'RFC 3501 §9' },
        { key: 'verb', name: { ar: 'الأمر', en: 'Command' }, bit: verbStart * 8, bits: verb.length * 8,
          meaning: { ar: verb + ' — لازم يكون مسموح في الحالة الحالية.', en: verb + ' — must be allowed in the current state.' }, rfc: 'RFC 3501 §6' },
        { key: 'rest', name: { ar: 'المعاملات', en: 'Arguments' }, bit: (verbStart + verb.length) * 8, bits: (text.length - verbStart - verb.length) * 8,
          meaning: { ar: 'حسب الأمر: اسم صندوق أو رقم رسالة أو قائمة.', en: 'Command specific: a mailbox name, a message number or a list.' }, rfc: 'RFC 3501 §6' },
        { key: 'crlf', name: { ar: 'CRLF', en: 'CRLF' }, bit: text.length * 8, bits: 16, meaning: { ar: '0D 0A.', en: '0D 0A.' }, rfc: 'RFC 3501 §2.2' }
      ], bitWords: 4, title: { ar: 'سطر IMAP — ' + b.length + ' بايت', en: 'An IMAP line — ' + b.length + ' bytes' } });
    }

    function doCmd(cmd, tag) {
      var line, reply, ok = 'OK';
      if (cmd === 'LOGIN') {
        line = tag + ' LOGIN ahmed@example.com secret';
        if (st.cur !== 'NOTAUTH') { reply = tag + ' BAD Command not allowed in this state'; ok = 'BAD'; }
        else { reply = tag + ' OK LOGIN completed'; setState('AUTH', 'LOGIN', 'OK'); }
      } else if (cmd === 'SELECT') {
        line = tag + ' SELECT INBOX';
        if (st.cur !== 'AUTH') { reply = tag + ' BAD SELECT not allowed here'; ok = 'BAD'; }
        else {
          reply = '* 3 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 1] UIDs valid\r\n' + tag + ' OK [READ-WRITE] SELECT completed';
          untagged += 2; setState('SELECTED', 'SELECT', 'OK');
        }
      } else if (cmd === 'FETCH') {
        line = tag + ' FETCH 1 (FLAGS)';
        if (st.cur !== 'SELECTED') { reply = tag + ' BAD FETCH needs a selected mailbox'; ok = 'BAD'; }
        else { reply = '* 1 FETCH (FLAGS (\\Seen))\r\n' + tag + ' OK FETCH completed'; untagged += 1; setState('SELECTED', 'FETCH', 'OK'); }
      } else if (cmd === 'CLOSE') {
        line = tag + ' CLOSE';
        if (st.cur !== 'SELECTED') { reply = tag + ' BAD CLOSE needs a selected mailbox'; ok = 'BAD'; }
        else { reply = tag + ' OK CLOSE completed'; setState('AUTH', 'CLOSE', 'OK'); }
      } else {
        line = tag + ' LOGOUT';
        reply = '* BYE Logging out\r\n' + tag + ' OK LOGOUT completed';
        untagged += 1; setState('LOGOUT', 'LOGOUT', 'OK');
      }
      wire2(line, tag, cmd);
      log.add('C: ' + line, 'send');
      reply.split('\r\n').forEach(function (l) {
        log.add('S: ' + l, l.charAt(0) === '*' ? 'warn' : (l.indexOf('BAD') >= 0 ? 'err' : 'recv'));
      });
      if (ok === 'BAD') { mResp.set('BAD'); mState.set(st.cur); }
      else mUntagged.set(String(untagged));
    }

    // البداية: تحية السيرفر
    log.add('S: * OK IMAP4rev1 ready', 'recv');
    wire2('a1 LOGIN ahmed@example.com secret', 'a1', 'LOGIN');
    mState.set('NOTAUTH'); mCmd.set('—'); mResp.set('—'); mUntagged.set('1');

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> IMAP بيحمي نفسه بقاعدة واحدة: الأمر مسموح في حالة معيّنة بس. والوسم هو اللي بيخلي الاتصال غير متزامن — السيرفر يقدر يبعت تحديثات في أي وقت من غير ما يلخبط الردود، وده الفرق الجوهري عن POP3.',
      '<b>Takeaway:</b> IMAP protects itself with one rule: a command is allowed only in a particular state. And the tag is what makes the connection asynchronous — the server can send updates at any time without confusing replies, which is the essential difference from POP3.'));
  }
});
