// ==========================================================================
// المحطة ٤١ — SMTP: الظرف والرسالة (RFC 5321)
// SMTP بروتوكول نصّي: أوامر سطر بسطر وردود بأرقام. والفرق المهم إن اللي
// بيتبعت في الأوامر هو «الظرف» (مين بيبعت لمين)، والرسالة نفسها جوّه DATA.
// ==========================================================================
LAB.define({
  num: 41, id: 'smtp', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="18" height="12" rx="2"/><path d="M3 8l9 6 9-6"/></svg>',
  title: { ar: 'SMTP: الظرف جوّه الرسالة', en: 'SMTP: the envelope inside the message' },
  subtitle: { ar: 'SMTP · أوامر وأرقام رد', en: 'SMTP · commands and reply codes' },
  card: {
    ar: 'الظرف (MAIL FROM وRCPT TO) هو اللي بيحدد التسليم، وترويسات الرسالة مجرد نص جوّه — وممكن تختلف تمامًا.',
    en: 'The envelope (MAIL FROM and RCPT TO) decides delivery, while the message headers are just text inside — and may say something else entirely.'
  },
  fact: {
    ar: 'SMTP (RFC 5321) بيشتغل على TCP بورت ٢٥ (أو ٥٨٧ للإرسال الموثّق). المحادثة نصّية: كل أمر سطر بينتهي بـ CRLF، وكل رد بيبدأ بثلاثة أرقام: ٢xx نجاح، ٣xx محتاج بيانات إضافية، ٤xx فشل مؤقت (يعيد المحاولة)، ٥xx فشل دائم. التسلسل: EHLO (أو HELO) ثم MAIL FROM:<sender> ثم RCPT TO:<rcpt> (ممكن يتكرر لعشرات المستلمين) ثم DATA ثم المحتوى ثم سطر فيه نقطة واحدة. ده «الظرف» — وهو اللي بيتحاسب عليه التسليم، ومش لازم يطابق ترويسة From. الظرف الفاضي <> معناه رسالة نظام (bounce) وممنوع يترد عليها. جوّه DATA: ترويسات (RFC 5322) زي From وTo وSubject وDate وMessage-ID، سطر فاضي، ثم الجسم. المشكلة الشهيرة: النقطة وحدها بتنتهي الرسالة، فأي سطر في الجسم بيبدأ بنقطة لازم تتضاعف (dot-stuffing) — «.hello» تتبعت «..hello» والمستلم يشيل نقطة. الأوامر: RSET بيصفّر المعاملة، NOOP، VRFY، QUIT. الامتدادات بتبدأ من EHLO وبتتعلن في رده (SIZE وSTARTTLS وPIPELINING و8BITMIME).',
    en: 'SMTP (RFC 5321) runs over TCP on port 25 (or 587 for authenticated submission). The conversation is text: every command is a line ending in CRLF, and every reply starts with three digits: 2xx success, 3xx need more data, 4xx temporary failure (retry), 5xx permanent failure. The sequence: EHLO (or HELO), MAIL FROM:<sender>, RCPT TO:<rcpt> (repeatable for many recipients), DATA, the content, then a line with a single dot. That is the envelope — it is what delivery is accountable to, and it need not match the From header. An empty reverse path <> marks a system message (a bounce) and must not be answered. Inside DATA: headers (RFC 5322) such as From, To, Subject, Date, Message-ID, a blank line, then the body. The famous catch: a lone dot ends the message, so any body line starting with a dot must be doubled (dot-stuffing) — “.hello” goes out as “..hello” and the receiver strips one dot. Commands: RSET resets the transaction, plus NOOP, VRFY, QUIT. Extensions start with EHLO and are announced in its reply (SIZE, STARTTLS, PIPELINING, 8BITMIME).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الأوامر وشوف البايتات: كل حرف ASCII، وكل سطر بينتهي بـ 0D 0A. بعد كده فعّل «سطر يبدأ بنقطة» في الجسم وشوف النقطة بتتضاعف — ده dot-stuffing اللي بيمنع الرسالة إنها تتقطع بدري.',
    en: '<b>Try this:</b> step through the commands and read the bytes: plain ASCII, every line ending 0D 0A. Then turn on “a body line starts with a dot” and watch the dot double — dot-stuffing, which stops the message being cut short.'
  },
  rfcLabel: 'RFC 5321 §4.1',
  sourceLabel: 'RFC 5321 §4.1.1 (commands), §4.5.2 (transparency), §4.2 (replies), RFC 5322 §3 (message format)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1',

  init: function (api) {
    var st = { step: 'ehlo', dotted: false };

    var wireBody = api.card('wire', { ar: 'البايتات على السلك', en: 'The bytes on the wire' }, 'RFC 5321 §4.1.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المعاملة', en: 'The transaction' }, 'RFC 5321 §3.3');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'المحادثة', en: 'The conversation' }, '');
    var log = LAB.log(logBody);

    var mCode = api.metric({ label: { ar: 'كود الرد', en: 'Reply code' } });
    var mSize = api.metric({ label: { ar: 'حجم السطر', en: 'Line size' }, unit: 'B' });
    var mRcpt = api.metric({ label: { ar: 'مستلمون', en: 'Recipients' } });
    var mEnvelope = api.metric({ label: { ar: 'الظرف', en: 'Envelope' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الأمر', en: 'Command' }, value: 'ehlo',
      options: [{ value: 'ehlo', label: { ar: 'EHLO', en: 'EHLO' } },
                { value: 'mail', label: { ar: 'MAIL FROM', en: 'MAIL FROM' } },
                { value: 'rcpt', label: { ar: 'RCPT TO', en: 'RCPT TO' } },
                { value: 'data', label: { ar: 'DATA + الجسم', en: 'DATA + body' } }],
      onchange: function (v) { st.step = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'سطر في الجسم يبدأ بنقطة', en: 'A body line starts with a dot' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { st.dotted = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت الأمر', en: 'Send the command' }, kind: 'primary', wide: true,
      onclick: function () { send(); }
    });

    // كل حرف في SMTP هو ASCII، ونهاية السطر CRLF (0D 0A).
    function line(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 127);
      return b.concat([13, 10]);
    }

    function build() {
      var text, bytes, fields, code, to = 's', from = 'c';
      if (st.step === 'ehlo') {
        text = 'EHLO mail.example.com';
        bytes = line(text);
        fields = [
          { key: 'verb', name: { ar: 'الفعل', en: 'Verb' }, bit: 0, bits: 32, meaning: { ar: 'EHLO — بيبدأ جلسة ويطلب قائمة الامتدادات.', en: 'EHLO — opens the session and asks for the extension list.' }, rfc: 'RFC 5321 §4.1.1.1' },
          { key: 'arg', name: { ar: 'المعامل', en: 'Argument' }, bit: 32, bits: (text.length - 4) * 8, meaning: { ar: 'اسم نطاق العميل (يُستخدم في التتبّع).', en: 'The client’s domain, used for tracing.' }, rfc: 'RFC 5321 §4.1.1.1' },
          { key: 'crlf', name: { ar: 'CRLF', en: 'CRLF' }, bit: text.length * 8, bits: 16, meaning: { ar: '0D 0A — كل أمر سطر، ومفيش أي طول مقدّم.', en: '0D 0A — a command is a line, with no length prefix at all.' }, rfc: 'RFC 5321 §2.3.8' }
        ];
        code = '250';
        mEnvelope.set('—');
      } else if (st.step === 'mail') {
        text = 'MAIL FROM:<sender@example.com> SIZE=1024';
        bytes = line(text);
        var mFrom = 11;
        fields = [
          { key: 'verb', name: { ar: 'MAIL FROM', en: 'MAIL FROM' }, bit: 0, bits: 88, meaning: { ar: 'بيبدأ المعاملة ويحدد المُرسِل في الظرف.', en: 'Starts the transaction and sets the envelope sender.' }, rfc: 'RFC 5321 §4.1.1.2' },
          { key: 'path', name: { ar: 'المسار', en: 'Reverse path' }, bit: 88, bits: 184, meaning: { ar: 'المُرسِل في الظرف — ده اللي بيروح له الـ bounce، وممكن يختلف عن ترويسة From.', en: 'The envelope sender — bounces go here, and it may differ from the From header.' }, rfc: 'RFC 5321 §4.1.1.2' },
          { key: 'param', name: { ar: 'معاملات', en: 'Parameters' }, bit: 272, bits: 72, meaning: { ar: 'SIZE=1024 — إعلان الحجم (امتداد SIZE).', en: 'SIZE=1024 — the declared size (the SIZE extension).' }, rfc: 'RFC 1870' }
        ];
        code = '250';
        mEnvelope.set('sender@example.com');
      } else if (st.step === 'rcpt') {
        text = 'RCPT TO:<ahmed@example.net>';
        bytes = line(text);
        fields = [
          { key: 'verb', name: { ar: 'RCPT TO', en: 'RCPT TO' }, bit: 0, bits: 56, meaning: { ar: 'مستلم واحد — الأمر بيتكرر لكل مستلم.', en: 'One recipient — the command repeats per recipient.' }, rfc: 'RFC 5321 §4.1.1.3' },
          { key: 'path', name: { ar: 'المسار', en: 'Forward path' }, bit: 56, bits: 152, meaning: { ar: 'المستلم في الظرف — هو اللي بيتسلّم له.', en: 'The envelope recipient — this is who receives it.' }, rfc: 'RFC 5321 §4.1.1.3' },
          { key: 'crlf', name: { ar: 'CRLF', en: 'CRLF' }, bit: (text.length) * 8, bits: 16, meaning: { ar: '0D 0A.', en: '0D 0A.' }, rfc: 'RFC 5321 §2.3.8' }
        ];
        code = '250';
        mEnvelope.set('ahmed@example.net');
      } else {
        // DATA: الأمر، ثم ترويسات، سطر فاضي، جسم (مع dot-stuffing لو مفعّل)، ثم سطر النقطة.
        var body1 = 'Hello,';
        var body2 = st.dotted ? '..this line starts with a dot' : 'this line is ordinary';
        var data = line('DATA')
          .concat(line('From: Sender <sender@example.com>'))
          .concat(line('To: Ahmed <ahmed@example.net>'))
          .concat(line('Subject: Test'))
          .concat(line('Message-ID: <abc123@example.com>'))
          .concat(line(''))
          .concat(line(body1))
          .concat(line(body2))
          .concat([46, 13, 10]); // سطر النقطة الواحدة
        bytes = data;
        var offBody = line('DATA').length + line('From: Sender <sender@example.com>').length + line('To: Ahmed <ahmed@example.net>').length + line('Subject: Test').length + line('Message-ID: <abc123@example.com>').length + 2;
        fields = [
          { key: 'data', name: { ar: 'DATA', en: 'DATA' }, bit: 0, bits: 48, meaning: { ar: 'بيقول للسيرفر: اللي جاي هو الرسالة، وبيخلص بسطر فيه نقطة.', en: 'Tells the server the message follows, and ends at a line with a single dot.' }, rfc: 'RFC 5321 §4.1.1.4' },
          { key: 'hdr', name: { ar: 'الترويسات', en: 'Headers' }, bit: 48, bits: (offBody - 6) * 8, meaning: { ar: 'ترويسات RFC 5322 — نص عادي، والسيرفر مش ملزم يتحقق منها.', en: 'RFC 5322 headers — plain text, and the server is not obliged to check them.' }, rfc: 'RFC 5322 §3.6' },
          { key: 'body', name: { ar: 'الجسم', en: 'Body' }, bit: offBody * 8, bits: (data.length - offBody - 5) * 8, meaning: { ar: st.dotted ? 'سطر بيبدأ بنقطة اتضاعفت: ..this — والمستلم بيشيل نقطة.' : 'سطر عادي — لو بدأ بنقطة كان لازم يتضاعف.', en: st.dotted ? 'A dot line doubled: ..this — the receiver strips one dot.' : 'An ordinary line — had it begun with a dot it would have to be doubled.' }, rfc: 'RFC 5321 §4.5.2' },
          { key: 'end', name: { ar: 'سطر النهاية', en: 'End of data' }, bit: (data.length - 5) * 8, bits: 40, meaning: { ar: '2E 0D 0A — نقطة وحدها. أي نقطة في أول سطر لازم تتضاعف عشان ما تتلخبطش مع دي.', en: '2E 0D 0A — a lone dot. Any leading dot in the body must be doubled so it cannot be confused with this.' }, rfc: 'RFC 5321 §4.1.1.4' }
        ];
        code = '250';
      }
      var size = bytes.length;
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: 'SMTP — ' + size + ' بايت', en: 'SMTP — ' + size + ' bytes' } });
      mCode.set(code);
      mSize.set(String(size));
      mRcpt.set(st.step === 'rcpt' ? '1' : (st.step === 'data' ? '1' : '0'));
    }
    build();

    function send() {
      var label = st.step === 'ehlo' ? 'EHLO mail.example.com'
        : st.step === 'mail' ? 'MAIL FROM:<sender@example.com>'
        : st.step === 'rcpt' ? 'RCPT TO:<ahmed@example.net>' : 'DATA … .';
      seq.add({ from: 'c', to: 's', label: { ar: label, en: label } });
      log.add('C: ' + label, 'send');
      var reply = st.step === 'ehlo' ? '250-mail.example.com\r\n250-SIZE 35882577\r\n250-STARTTLS\r\n250 PIPELINING'
        : st.step === 'data' ? '354 End data with <CR><LF>.<CR><LF>' : '250 2.1.0 Ok';
      setTimeout(function () {
        seq.add({ from: 's', to: 'c', label: { ar: reply.split('\r\n')[0] + '…', en: reply.split('\r\n')[0] + '…' }, dashed: true });
        log.add('S: ' + reply.split('\r\n')[0], 'recv');
      }, 380);
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SMTP بيفرّق بين الظرف والمحتوى: التسليم بيتحدد بـ MAIL FROM وRCPT TO، وترويسات From وTo نص جوه الرسالة ممكن يقول أي حاجة. والنقطة الواحدة بتنتهي الرسالة، فكل نقطة في أول سطر لازم تتضاعف — قاعدة صغيرة لو اتنسيت بتبوّظ الرسالة.',
      '<b>Takeaway:</b> SMTP separates the envelope from the content: delivery is decided by MAIL FROM and RCPT TO, while the From and To headers are text inside the message that may say anything. A single dot ends the message, so every leading dot must be doubled — one small rule that ruins the mail when it is missed.'));
  }
});
