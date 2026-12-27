// ==========================================================================
// المحطة ٦٢ — SIP INVITE (RFC 3261 §13)
// INVITE بيعمل حوار: بيبعت العرض، والسيرفر بيرنّ (180)، وبعد ما الطرف
// يرد (200) لازم ACK — وإلا السيرفر بيفضل يعيد الـ 200 لحد ما يستسلم.
// ==========================================================================
LAB.define({
  num: 62, id: 'sip-invite', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12a8 8 0 0 1 16 0"/><rect x="3" y="12" width="4" height="7" rx="1"/><rect x="17" y="12" width="4" height="7" rx="1"/></svg>',
  title: { ar: 'INVITE: العرض والرد والـ ACK', en: 'INVITE: offer, answer, and the ACK' },
  subtitle: { ar: 'SIP · الحوار الثلاثي', en: 'SIP · the three-way dialog' },
  card: {
    ar: 'INVITE يعمل حوار، والحوار بيقفل بـ BYE. وACK مش زيادة: من غيره السيرفر بيعيد الـ 200 OK لحد ما يزهق.',
    en: 'INVITE creates a dialog and BYE ends it. The ACK is not decoration: without it the server keeps retransmitting the 200 OK until it gives up.'
  },
  fact: {
    ar: 'INVITE (RFC 3261 §13) بيعمل حوار (dialog) — والحوار هو اللي بيخلّي الطرفين يعرفوا بعض بعد كده. التسلسل: INVITE (فيه SDP offer)، ثم 100 Trying (مؤقت)، ثم 180 Ringing، ثم 200 OK (فيه SDP answer وContact)، ثم ACK من المتصل. بعد كده أي طرف يقدر يبعت BYE. تفاصيل مهمة: (١) الـ 200 OK بيتبعت أكتر من مرة لو الـ ACK ما وصلش (retransmission بـ T1 مضااعف)، وده مش خطأ — ده تصميم UDP. (٢) الـ ACK للـ 200 OK هو معاملة لوحده (مش جزء من معاملة INVITE) — عشان كده بيروح لنفس الوجهة مباشرة. (٣) الـ tag: From فيه tag في الطلب، والـ To بياخد tag في الردود (100/180/200) — والاتنين مع بعض بيعرّفوا الحوار (dialog ID). (٤) الـ Record-Route بيخلي البروكسيات تفضل في المسار للأوامر اللي بعد كده. (٥) لو الطرف رفض: 486 Busy Here أو 603 Decline، والـ ACK بيتبعت برضه لكن بيمشي مع معاملة الـ INVITE. (٦) CANCEL بيلغي الطلب قبل ما يتم الرد — وده مش BYE.',
    en: 'INVITE (RFC 3261 §13) creates a dialog — the dialog is what lets both sides recognise each other afterwards. The sequence: INVITE (carrying an SDP offer), then 100 Trying, then 180 Ringing, then 200 OK (with the SDP answer and a Contact), then an ACK from the caller. After that either side may send BYE. Details that matter: (1) The 200 OK is retransmitted if the ACK does not arrive (T1 doubling), which is not a bug — it is UDP design. (2) The ACK for a 200 OK is a transaction of its own (not part of the INVITE transaction), which is why it goes straight to the destination. (3) Tags: From carries one in the request, To gains one in the responses (100/180/200) — together they identify the dialog. (4) Record-Route keeps proxies in the path for later requests. (5) If the callee refuses: 486 Busy Here or 603 Decline, and an ACK is still sent but rides the INVITE transaction. (6) CANCEL aborts a request before it is answered — and is not a BYE.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «الخطوة اللي بعدها» لحد ما الحوار يقوم، وبص على الـ To tag وهو بيظهر في أول رد. بعد كده جرّب «ارفض» وشوف الـ 486 والـ ACK بتاعه — لاحظ إنه مش بيعمل حوار.',
    en: '<b>Try this:</b> step until the dialog is up and watch the To tag appear in the first response. Then try “refuse” and watch the 486 with its ACK — note that no dialog forms.'
  },
  rfcLabel: 'RFC 3261 §13.2',
  sourceLabel: 'RFC 3261 §13 (INVITE), §12 (dialogs), §17 (transactions), §15 (terminating)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc3261.html#section-13',

  init: function (api) {
    var st = { step: 0, refuse: false };

    var wireBody = api.card('wire', { ar: 'الرسالة الحالية', en: 'The current message' }, 'RFC 3261 §13.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المكالمة', en: 'The call' }, 'RFC 3261 §13');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'a', label: { ar: 'المتصل', en: 'Caller' } },
              { id: 'b', label: { ar: 'المتصل به', en: 'Callee' } }]
    });

    var logBody = api.card('log', { ar: 'سجل الرسائل', en: 'Message log' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'حالة الحوار', en: 'Dialog state' } });
    var mCode = api.metric({ label: { ar: 'آخر كود', en: 'Last code' } });
    var mTag = api.metric({ label: { ar: 'To tag', en: 'To tag' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });

    api.ui.toggle(api.panel, {
      label: { ar: 'الطرف بيرفض', en: 'The callee refuses' }, value: false,
      onLabel: { ar: '486 Busy', en: '486 Busy' }, offLabel: { ar: 'بيرد', en: 'answers' },
      onchange: function (v) { st.refuse = v; reset(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'الخطوة اللي بعدها', en: 'Next step' }, kind: 'primary', wide: true,
      onclick: function () { step(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'من الأول', en: 'Reset' }, wide: true,
      onclick: function () { reset(); }
    });

    function line(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 127);
      return b.concat([13, 10]);
    }
    function sdp() {
      return ['v=0', 'o=ahmed 2890844526 2890844526 IN IP4 192.0.2.44', 's=-',
              'c=IN IP4 192.0.2.44', 't=0 0', 'm=audio 49170 RTP/AVP 0 8 101',
              'a=rtpmap:0 PCMU/8000', 'a=rtpmap:101 telephone-event/8000'];
    }

    var STEPS = ['invite', '100', '180', '200', 'ack', 'bye'];

    function msgFor(kind) {
      if (kind === 'invite') {
        var lines = [
          'INVITE sip:ahmed@example.com SIP/2.0',
          'Via: SIP/2.0/UDP 192.0.2.44:5060;branch=z9hG4bKnashds8',
          'Max-Forwards: 70',
          'From: "Sara" <sip:sara@example.com>;tag=a6c85cf',
          'To: "Ahmed" <sip:ahmed@example.com>',
          'Call-ID: a84b4c76e66710',
          'CSeq: 314159 INVITE',
          'Contact: <sip:sara@192.0.2.44:5060>',
          'Content-Type: application/sdp',
          'Content-Length: 156'
        ];
        var body = sdp();
        return { lines: lines, body: body, code: '—' };
      }
      if (kind === '100' || kind === '180') {
        var c = kind === '100' ? '100 Trying' : '180 Ringing';
        return { lines: ['SIP/2.0 ' + c,
          'Via: SIP/2.0/UDP 192.0.2.44:5060;branch=z9hG4bKnashds8',
          'From: "Sara" <sip:sara@example.com>;tag=a6c85cf',
          'To: "Ahmed" <sip:ahmed@example.com>' + (kind === '180' ? ';tag=1928301774' : ''),
          'Call-ID: a84b4c76e66710',
          'CSeq: 314159 INVITE',
          'Content-Length: 0'], body: [], code: kind };
      }
      if (kind === '200') {
        return { lines: ['SIP/2.0 200 OK',
          'Via: SIP/2.0/UDP 192.0.2.44:5060;branch=z9hG4bKnashds8',
          'From: "Sara" <sip:sara@example.com>;tag=a6c85cf',
          'To: "Ahmed" <sip:ahmed@example.com>;tag=1928301774',
          'Call-ID: a84b4c76e66710',
          'CSeq: 314159 INVITE',
          'Contact: <sip:ahmed@192.0.2.77:5060>',
          'Content-Type: application/sdp',
          'Content-Length: 140'], body: sdp(), code: '200' };
      }
      if (kind === 'invite') mState.set(api.t('معلّق', 'pending'));
      else if (kind === '100') mState.set(api.t('بيحاول', 'trying'));
      else if (kind === '180') mState.set(api.t('بيرن', 'ringing'));
      if (kind === '486') {
        return { lines: ['SIP/2.0 486 Busy Here',
          'Via: SIP/2.0/UDP 192.0.2.44:5060;branch=z9hG4bKnashds8',
          'From: "Sara" <sip:sara@example.com>;tag=a6c85cf',
          'To: "Ahmed" <sip:ahmed@example.com>;tag=1928301774',
          'Call-ID: a84b4c76e66710',
          'CSeq: 314159 INVITE',
          'Content-Length: 0'], body: [], code: '486' };
      }
      if (kind === 'ack') {
        return { lines: ['ACK sip:ahmed@192.0.2.77:5060 SIP/2.0',
          'Via: SIP/2.0/UDP 192.0.2.44:5060;branch=z9hG4bKnashds8',
          'From: "Sara" <sip:sara@example.com>;tag=a6c85cf',
          'To: "Ahmed" <sip:ahmed@example.com>;tag=1928301774',
          'Call-ID: a84b4c76e66710',
          'CSeq: 314159 ACK',
          'Content-Length: 0'], body: [], code: 'ACK' };
      }
      return { lines: ['BYE sip:ahmed@192.0.2.77:5060 SIP/2.0',
        'Via: SIP/2.0/UDP 192.0.2.44:5060;branch=z9hG4bK776',
        'From: "Sara" <sip:sara@example.com>;tag=a6c85cf',
        'To: "Ahmed" <sip:ahmed@example.com>;tag=1928301774',
        'Call-ID: a84b4c76e66710',
        'CSeq: 314160 BYE',
        'Content-Length: 0'], body: [], code: 'BYE' };
    }

    function render(kind) {
      var m = msgFor(kind);
      var bytes = [];
      m.lines.forEach(function (l) { bytes = bytes.concat(line(l)); });
      bytes = bytes.concat([13, 10]);
      var offBody = bytes.length;
      m.body.forEach(function (l) { bytes = bytes.concat(line(l)); });
      var firstLen = m.lines[0].length + 2;
      var toIdx = -1, fromIdx = -1;
      m.lines.forEach(function (l, i) { if (l.indexOf('To:') === 0) toIdx = i; if (l.indexOf('From:') === 0) fromIdx = i; });
      var offs = [], p = 0;
      m.lines.forEach(function (l) { offs.push(p); p += l.length + 2; });
      wire.set({ bytes: bytes, fields: [
        { key: 'start', name: { ar: 'السطر الأول', en: 'Start line' }, bit: 0, bits: firstLen * 8,
          meaning: { ar: kind === 'invite' ? 'INVITE + الـ URI + النسخة.' : 'كود الرد وسببه (زي HTTP).', en: kind === 'invite' ? 'INVITE, the URI and the version.' : 'The reply code and reason (just like HTTP).' }, rfc: 'RFC 3261 §7.1' },
        { key: 'from', name: { ar: 'From', en: 'From' }, bit: offs[fromIdx] * 8, bits: (m.lines[fromIdx].length + 2) * 8,
          meaning: { ar: 'tag=a6c85cf — ثابت طول الحوار.', en: 'tag=a6c85cf — fixed for the life of the dialog.' }, rfc: 'RFC 3261 §12' },
        { key: 'to', name: { ar: 'To', en: 'To' }, bit: offs[toIdx] * 8, bits: (m.lines[toIdx].length + 2) * 8,
          meaning: { ar: m.lines[toIdx].indexOf('tag=') >= 0 ? 'tag=1928301774 — الـ tag اللي بيعمل الحوار.' : 'من غير tag: الحوار لسه ما اتعملش (أو مش هيتعمل في حالة الرفض).', en: m.lines[toIdx].indexOf('tag=') >= 0 ? 'tag=1928301774 — the tag that makes the dialog.' : 'No tag: no dialog yet (and none at all on a refusal).' }, rfc: 'RFC 3261 §12.1' },
        { key: 'cseq', name: { ar: 'CSeq', en: 'CSeq' }, bit: offs[m.lines.length - 3] * 8, bits: 20 * 8,
          meaning: { ar: 'رقم + الطريقة — ACK للـ 200 OK بيشيل نفس رقم الـ INVITE.', en: 'A number plus the method — the ACK for a 200 OK reuses the INVITE’s number.' }, rfc: 'RFC 3261 §13.2.2.4' },
        { key: 'body', name: { ar: 'الجسم (SDP)', en: 'Body (SDP)' }, bit: offBody * 8, bits: (bytes.length - offBody) * 8,
          meaning: { ar: m.body.length ? 'عرض SDP: كوديك PCMU على بورت 49170 — العرض والرد بيحددوا المكالمة.' : 'مفيش جسم.', en: m.body.length ? 'An SDP offer: PCMU on port 49170 — offer and answer define the call.' : 'No body.' }, rfc: 'RFC 3264' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: (kind === 'invite' ? 'INVITE' : kind === 'ack' ? 'ACK' : kind === 'bye' ? 'BYE' : 'SIP/2.0 ' + kind) + ' — ' + bytes.length + ' بايت', en: (kind === 'invite' ? 'INVITE' : kind === 'ack' ? 'ACK' : kind === 'bye' ? 'BYE' : 'SIP/2.0 ' + kind) + ' — ' + bytes.length + ' bytes' } });
      mSize.set(String(bytes.length));
      mCode.set(m.code);
    }

    function reset() {
      st.step = 0;
      seq.clear();
      log.clear();
      mState.set(api.t('مفيش', 'none'));
      mTag.set('—');
      render('invite');
      log.add(api.t('INVITE جاهز — اضغط «الخطوة اللي بعدها».', 'INVITE is ready — press “next step”.'), 'recv');
    }

    function step() {
      if (st.step >= STEPS.length) return;
      var kind = STEPS[st.step];
      if (kind === 'ack' && st.refuse) kind = '486';
      if (kind === '200' && st.refuse) { kind = '486'; }
      var m = msgFor(kind);
      var label = { ar: m.lines[0], en: m.lines[0] };
      seq.add({ from: (kind === 'invite' || kind === 'ack' || kind === 'bye') ? 'a' : 'b',
                to: (kind === 'invite' || kind === 'ack' || kind === 'bye') ? 'b' : 'a',
                label: label, dashed: kind !== 'invite' && kind !== 'ack' && kind !== 'bye' });
      log.add(m.lines[0], kind === '486' ? 'err' : 'send');
      render(kind);
      if (m.lines[1] && m.lines[3] && m.lines[3].indexOf('tag=') >= 0) mTag.set('1928301774');
      st.step++;
      if (kind === '486') {
        mState.set(api.t('اترفض', 'refused'));
        st.step = STEPS.length;
        seq.add({ from: 'a', to: 'b', label: { ar: 'ACK (على 486)', en: 'ACK (to the 486)' } });
        log.add(api.t('الـ ACK على الرفض بيمشي مع معاملة الـ INVITE — ومفيش حوار.', 'The ACK to a refusal rides the INVITE transaction — and no dialog exists.'), 'warn');
      } else if (kind === '200') {
        mState.set(api.t('اتعمل، مستني ACK', 'established, waiting for ACK'));
      } else if (kind === 'ack') {
        mState.set(api.t('حوار قائم', 'dialog up'));
        log.add(api.t('الـ ACK وصل — من غير كده السيرفر كان هيعيد الـ 200 OK بـ T1 مضاعف.', 'The ACK arrived — without it the server would retransmit the 200 OK with doubling T1.'), 'ok');
      } else if (kind === 'bye') {
        mState.set(api.t('اتقفل', 'terminated'));
        log.add(api.t('BYE بيقفل الحوار — ومفيش رسالة تانية بعده في نفس الحوار.', 'BYE ends the dialog — no further message belongs to it.'), 'ok');
      }
    }
    reset();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SIP بيشتغل على UDP، فكل رسالة ليها دورة حياة معاملة: إعادة إرسال، ثم ACK. والحوار (dialog) حاجة تانية خالص: بيبدأ بـ tag في To وبيقفل بـ BYE. والـ SDP هو اللي بيحدد المكالمة الحقيقية — الصوت مش بيمشي في SIP خالص.',
      '<b>Takeaway:</b> SIP runs on UDP, so every message has a transaction lifecycle: retransmission, then an ACK. The dialog is something else entirely: it starts with a tag in To and ends with BYE. And SDP is what actually defines the call — the audio never travels in SIP at all.'));
  }
});
