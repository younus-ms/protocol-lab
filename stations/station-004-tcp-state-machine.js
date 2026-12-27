// ==========================================================================
// المحطة ٤ — آلة حالة TCP (RFC 9293 §3.3.2)
// إحدى عشرة حالة وستاشر انتقال. المحطة بتخلي المستخدم يضغط الحدث ويشوف
// الحالة بتتحرك على الرسم — والحدث اللي مش مسموح من الحالة الحالية بيترفض،
// وده أهم درس: مش كل رسالة ليها معنى في كل وقت.
// ==========================================================================
LAB.define({
  num: 4, id: 'tcp-fsm', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="7" r="2.5"/><circle cx="18" cy="7" r="2.5"/><circle cx="12" cy="17" r="2.5"/><path d="M8.5 7h7M7.5 9l3 5.5M16.5 9l-3 5.5"/></svg>',
  title: { ar: 'آلة حالة TCP: إحدى عشرة حالة وستاشر انتقال', en: 'The TCP state machine: eleven states, sixteen transitions' },
  subtitle: { ar: 'TCP · الحالات', en: 'TCP · states' },
  card: {
    ar: 'الاتصال بيمشي على خطوات محددة. اضغط الحدث وشوف الحالة بتنتقل — أو تترفض لأنها مش مسموحة من هنا.',
    en: 'A connection moves through fixed steps. Fire an event and watch the state move, or get refused because that event is not allowed from here.'
  },
  fact: {
    ar: 'RFC 9293 بيرسم آلة حالة TCP في ١١ حالة: CLOSED، LISTEN، SYN_SENT، SYN_RCVD، ESTABLISHED، FIN_WAIT_1، FIN_WAIT_2، CLOSE_WAIT، CLOSING، LAST_ACK، TIME_WAIT. الطرف اللي بيفتح الاتصال بيمشي CLOSED ← SYN_SENT ← ESTABLISHED؛ والطرف اللي بيستقبل بيمشي CLOSED ← LISTEN ← SYN_RCVD ← ESTABLISHED. عند الإغلاق: اللي بيقفل الأول بيدخل FIN_WAIT_1، ولو الطرف التاني قفل في نفس الوقت بندخل CLOSING. TIME_WAIT مش حالة عبثية: هي اللي بتخلي الطرف يقعد ٢×MSL عشان أي رسالة قديمة تموت قبل ما نفس المنفذين يتفتحوا من جديد. الحالة اللي بننساها دايمًا: CLOSE_WAIT — معناها الطرف التاني قفل وإحنا لسه مقفلناش، وأي تراكم فيها معناها تسريب في التطبيق.',
    en: 'RFC 9293 draws TCP as eleven states: CLOSED, LISTEN, SYN_SENT, SYN_RCVD, ESTABLISHED, FIN_WAIT_1, FIN_WAIT_2, CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT. The side that opens moves CLOSED → SYN_SENT → ESTABLISHED; the side that accepts moves CLOSED → LISTEN → SYN_RCVD → ESTABLISHED. On close, the side that closes first enters FIN_WAIT_1, and if both close at once you land in CLOSING. TIME_WAIT is not decorative: it keeps the endpoint around for 2×MSL so stale segments die before the same port pair is reused. The state everyone forgets is CLOSE_WAIT: the peer closed and we have not, so a pile-up there is an application leak.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> من CLOSED اضغط «استلم ACK» — مفيش انتقال، الرسالة مالهاش معنى هنا. بعدها اعمل فتح نشط ووصول لـ ESTABLISHED، وبعدها اضغط «استلم FIN» الأول: هتقع في CLOSE_WAIT وتفضل فيها لحد ما تبعت FIN انت كمان.',
    en: '<b>Try this:</b> from CLOSED fire “receive ACK”: no transition, the message means nothing here. Then do an active open to ESTABLISHED and fire “receive FIN” first: you land in CLOSE_WAIT and stay there until you send your own FIN.'
  },
  rfcLabel: 'RFC 9293 §3.3.2',
  sourceLabel: 'RFC 9293 §3.3.2 (TCP state machine)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9293.html#section-3.3.2',

  init: function (api) {
    var states = [
      { id: 'CLOSED', x: 0.10, y: 0.14, label: { ar: 'CLOSED', en: 'CLOSED' }, note: { ar: 'مفيش اتصال. مفيش أي معلومات محفوظة.', en: 'No connection. No state kept.' } },
      { id: 'LISTEN', x: 0.32, y: 0.14, label: { ar: 'LISTEN', en: 'LISTEN' }, note: { ar: 'مستني SYN. الحالة اللي بيفضل فيها السيرفر.', en: 'Waiting for a SYN. Where a server sits.' } },
      { id: 'SYN_SENT', x: 0.57, y: 0.14, label: { ar: 'SYN_SENT', en: 'SYN_SENT' }, note: { ar: 'بعتناه SYN ومستنيين SYN-ACK.', en: 'Our SYN is out, waiting for the SYN-ACK.' } },
      { id: 'SYN_RCVD', x: 0.82, y: 0.14, label: { ar: 'SYN_RCVD', en: 'SYN_RCVD' }, note: { ar: 'استلمنا SYN وبعتنا SYN-ACK، مستنيين ACK.', en: 'Got a SYN, sent the SYN-ACK, waiting for the ACK.' } },
      { id: 'ESTABLISHED', x: 0.30, y: 0.47, label: { ar: 'ESTABLISHED', en: 'ESTABLISHED' }, note: { ar: 'الاتصال مفتوح والبيانات بتتبادل.', en: 'Open, data flows both ways.' } },
      { id: 'CLOSE_WAIT', x: 0.08, y: 0.47, label: { ar: 'CLOSE_WAIT', en: 'CLOSE_WAIT' }, note: { ar: 'الطرف التاني قفل، والتطبيق عندنا لسه ما قفلش. تراكمها = تسريب.', en: 'The peer closed; our application has not. A pile-up here is a leak.' } },
      { id: 'FIN_WAIT_1', x: 0.55, y: 0.47, label: { ar: 'FIN_WAIT_1', en: 'FIN_WAIT_1' }, note: { ar: 'بعتنا FIN ومستنيين ACK أو FIN.', en: 'Our FIN is out, waiting for an ACK or a FIN.' } },
      { id: 'CLOSING', x: 0.80, y: 0.47, label: { ar: 'CLOSING', en: 'CLOSING' }, note: { ar: 'قفلنا وقفل هو في نفس الوقت، مستنيين ACK على FIN بتاعنا.', en: 'Both sides closed at once; waiting for the ACK of our FIN.' } },
      { id: 'FIN_WAIT_2', x: 0.30, y: 0.82, label: { ar: 'FIN_WAIT_2', en: 'FIN_WAIT_2' }, note: { ar: 'FIN بتاعنا اتأكد، مستنيين FIN بتاعه.', en: 'Our FIN was acknowledged, waiting for theirs.' } },
      { id: 'TIME_WAIT', x: 0.55, y: 0.82, label: { ar: 'TIME_WAIT', en: 'TIME_WAIT' }, note: { ar: 'قعدة ٢×MSL عشان الرسايل القديمة تموت — RFC 9293 §3.5.2.', en: 'A 2×MSL wait so stale segments die — RFC 9293 §3.5.2.' } },
      { id: 'LAST_ACK', x: 0.80, y: 0.82, label: { ar: 'LAST_ACK', en: 'LAST_ACK' }, note: { ar: 'بعتنا FIN بعد CLOSE_WAIT، مستنيين آخر ACK.', en: 'We sent our FIN from CLOSE_WAIT, waiting for the last ACK.' } }
    ];
    var edges = [
      { from: 'CLOSED', to: 'SYN_SENT', label: { ar: 'فتح نشط / SEND', en: 'active open' } },
      { from: 'CLOSED', to: 'LISTEN', label: { ar: 'فتح سلبي', en: 'passive open' } },
      { from: 'LISTEN', to: 'SYN_RCVD', label: { ar: 'استلم SYN', en: 'rcv SYN' } },
      { from: 'SYN_SENT', to: 'ESTABLISHED', label: { ar: 'استلم SYN+ACK', en: 'rcv SYN+ACK' } },
      { from: 'SYN_RCVD', to: 'ESTABLISHED', label: { ar: 'استلم ACK', en: 'rcv ACK' } },
      { from: 'SYN_SENT', to: 'CLOSED', label: { ar: 'استلم RST', en: 'rcv RST' }, dashed: true },
      { from: 'SYN_RCVD', to: 'LISTEN', label: { ar: 'استلم RST', en: 'rcv RST' }, dashed: true },
      { from: 'ESTABLISHED', to: 'FIN_WAIT_1', label: { ar: 'إغلاق / بعت FIN', en: 'close / send FIN' } },
      { from: 'ESTABLISHED', to: 'CLOSE_WAIT', label: { ar: 'استلم FIN', en: 'rcv FIN' } },
      { from: 'CLOSE_WAIT', to: 'LAST_ACK', label: { ar: 'إغلاق / بعت FIN', en: 'close / send FIN' } },
      { from: 'LAST_ACK', to: 'CLOSED', label: { ar: 'استلم ACK', en: 'rcv ACK' } },
      { from: 'FIN_WAIT_1', to: 'FIN_WAIT_2', label: { ar: 'استلم ACK', en: 'rcv ACK' } },
      { from: 'FIN_WAIT_1', to: 'CLOSING', label: { ar: 'استلم FIN', en: 'rcv FIN' } },
      { from: 'FIN_WAIT_1', to: 'TIME_WAIT', label: { ar: 'استلم FIN+ACK', en: 'rcv FIN+ACK' } },
      { from: 'CLOSING', to: 'TIME_WAIT', label: { ar: 'استلم ACK', en: 'rcv ACK' } },
      { from: 'FIN_WAIT_2', to: 'TIME_WAIT', label: { ar: 'استلم FIN', en: 'rcv FIN' } },
      { from: 'TIME_WAIT', to: 'CLOSED', label: { ar: '٢×MSL', en: '2×MSL' }, dashed: true }
    ];

    var fsmBody = api.card('stage', { ar: 'آلة الحالة', en: 'The state machine' }, 'RFC 9293 §3.3.2');
    var fsm = LAB.fsm(fsmBody, { states: states, edges: edges, current: 'CLOSED', height: 340 });

    var logBody = api.card('log', { ar: 'سجل الانتقالات', en: 'Transition log' }, '');
    var log = LAB.log(logBody);

    var extraBody = api.card('extra', { ar: 'الحدث اللي جاي', en: 'What the next event does' }, '');
    var noteEl = api.el('div', 'small muted');
    extraBody.appendChild(noteEl);

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });
    var mCount = api.metric({ label: { ar: 'عدد الانتقالات', en: 'Transitions' } });
    var mValid = api.metric({ label: { ar: 'أحداث متاحة', en: 'Events available' } });

    // الأحداث: نفس الأسماء اللي في RFC 9293 §3.3.2 (OPEN، SEND، CLOSE، RCV…).
    var events = [
      { id: 'open_a', label: { ar: 'فتح نشط (OPEN)', en: 'active open' }, edge: ['CLOSED', 'SYN_SENT'] },
      { id: 'open_p', label: { ar: 'فتح سلبي (LISTEN)', en: 'passive open' }, edge: ['CLOSED', 'LISTEN'] },
      { id: 'rcv_syn', label: { ar: 'استلم SYN', en: 'rcv SYN' }, edge: ['LISTEN', 'SYN_RCVD'] },
      { id: 'rcv_synack', label: { ar: 'استلم SYN+ACK', en: 'rcv SYN+ACK' }, edge: ['SYN_SENT', 'ESTABLISHED'] },
      { id: 'rcv_ack', label: { ar: 'استلم ACK', en: 'rcv ACK' }, edge: ['SYN_RCVD', 'ESTABLISHED'] },
      { id: 'send_fin', label: { ar: 'إغلاق / بعت FIN', en: 'close / send FIN' }, edge: ['ESTABLISHED', 'FIN_WAIT_1'] },
      { id: 'rcv_fin', label: { ar: 'استلم FIN', en: 'rcv FIN' }, edge: ['ESTABLISHED', 'CLOSE_WAIT'] },
      { id: 'close_wait_fin', label: { ar: 'بعت FIN من CLOSE_WAIT', en: 'send FIN from CLOSE_WAIT' }, edge: ['CLOSE_WAIT', 'LAST_ACK'] },
      { id: 'last_ack', label: { ar: 'استلم آخر ACK', en: 'rcv last ACK' }, edge: ['LAST_ACK', 'CLOSED'] },
      { id: 'fw1_ack', label: { ar: 'استلم ACK (FIN_WAIT_1)', en: 'rcv ACK in FIN_WAIT_1' }, edge: ['FIN_WAIT_1', 'FIN_WAIT_2'] },
      { id: 'fw1_fin', label: { ar: 'استلم FIN (FIN_WAIT_1)', en: 'rcv FIN in FIN_WAIT_1' }, edge: ['FIN_WAIT_1', 'CLOSING'] },
      { id: 'fw1_finack', label: { ar: 'استلم FIN+ACK', en: 'rcv FIN+ACK' }, edge: ['FIN_WAIT_1', 'TIME_WAIT'] },
      { id: 'closing_ack', label: { ar: 'استلم ACK (CLOSING)', en: 'rcv ACK in CLOSING' }, edge: ['CLOSING', 'TIME_WAIT'] },
      { id: 'fw2_fin', label: { ar: 'استلم FIN (FIN_WAIT_2)', en: 'rcv FIN in FIN_WAIT_2' }, edge: ['FIN_WAIT_2', 'TIME_WAIT'] },
      { id: 'tw_timeout', label: { ar: 'خلص ٢×MSL', en: '2×MSL expired' }, edge: ['TIME_WAIT', 'CLOSED'] },
      { id: 'rst', label: { ar: 'استلم RST', en: 'rcv RST' }, edge: ['SYN_SENT', 'CLOSED'] }
    ];

    var current = 'CLOSED', count = 0;
    var btns = events.map(function (ev) {
      return api.ui.button(api.panel, {
        label: ev.label, kind: 'ghost',
        onclick: function () { fire(ev); }
      });
    });

    api.ui.button(api.panel, {
      label: { ar: 'إعادة إلى CLOSED', en: 'Reset to CLOSED' }, kind: 'alt',
      onclick: function () { current = 'CLOSED'; count = 0; log.clear(); fsm.set('CLOSED'); paint(); }
    });

    function fire(ev) {
      // الانتقال مسموح فقط لو الحالة الحالية هي مصدر الحافة.
      if (current === ev.edge[0]) {
        var from = current;
        current = ev.edge[1];
        count++;
        fsm.set(current, from);
        log.add(from + ' → ' + current + '  [' + api.pick(ev.label) + ']', 'state', '#' + count);
        paint();
      } else {
        log.add('ignored: ' + api.pick(ev.label) + ' has no transition from ' + current, 'warn', '#' + count);
      }
    }

    function paint() {
      mState.set(current);
      mCount.set(String(count));
      var n = events.filter(function (e) { return e.edge[0] === current; }).length;
      mValid.set(String(n));
      var s = null;
      states.forEach(function (x) { if (x.id === current) s = x; });
      noteEl.textContent = s ? api.pick(s.note) : '';
      btns.forEach(function (b, i) { b.el.style.opacity = events[i].edge[0] === current ? '1' : '.42'; });
    }
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الرسالة نفسها مش معناها واحد في كل وقت: ACK في SYN_RCVD بينقل الاتصال لـ ESTABLISHED، ونفس ACK في CLOSED بيترفض. آلة الحالة هي اللي بتحدد إيه المسموح الآن — وكل ثغرة في تنفيذها بتتحول لثغرة أمنية حقيقية (SYN flood، RST injection، TIME_WAIT exhaustion).',
      '<b>Takeaway:</b> The same message does not mean the same thing at every moment: an ACK in SYN_RCVD opens the connection, the same ACK in CLOSED is ignored. The state machine decides what is legal right now, and every implementation gap in it becomes a real security bug (SYN floods, RST injection, TIME_WAIT exhaustion).'));
  }
});
