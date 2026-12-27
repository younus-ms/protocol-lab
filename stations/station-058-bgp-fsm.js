// ==========================================================================
// المحطة ٥٨ — حالات جلسة BGP (RFC 4271 §8)
// جلسة BGP مش "شغالة أو واقفة": فيه ست حالات، وكل واحدة ليها معنى مختلف.
// والفرق بين Connect وActive هو أشهر لبس في BGP.
// ==========================================================================
LAB.define({
  num: 58, id: 'bgp-fsm', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="6" r="2"/><circle cx="18" cy="6" r="2"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="18" r="2"/><path d="M8 6h8M6 8v8M18 8v8M8 18h8"/></svg>',
  title: { ar: 'حالات BGP: Active مش "شغّال"', en: 'BGP states: Active does not mean working' },
  subtitle: { ar: 'BGP · آلة الحالات', en: 'BGP · the state machine' },
  card: {
    ar: 'ست حالات، و«Active» فيها معناها إن BGP بيحاول يتصل ومش قادر — عكس اللي الاسم بيوحي.',
    en: 'Six states, and “Active” means BGP is trying to connect and failing — the opposite of what the name suggests.'
  },
  fact: {
    ar: 'آلة حالات BGP (RFC 4271 §8): (١) Idle — البداية، ومفيش موارد مخصصة؛ بيفضل هنا لو فيه خطأ إعداد أو لو الـ peer مش موجود. (٢) Connect — بيستنى يكمل اتصال TCP (أو يعيد المحاولة بعد ConnectRetryTimer). (٣) Active — بيحاول يفتح اتصال TCP وبيتصلش: «Active» هنا معناه الفشل مش النجاح. (٤) OpenSent — اتبعت OPEN ومستني OPEN من الطرف التاني. (٥) OpenConfirm — استلم OPEN ورد بـ KEEPALIVE ومستني KEEPALIVE. (٦) Established — الجلسة شغالة وبيتبادل UPDATEs. الأخطاء: أي رسالة NOTIFICATION بتقفل الاتصال وبترجع لـ Idle. وأشهر أعطال BGP: الجلسة عالقة في Active (غالبًا مسار أو جدار ناري على بورت ١٧٩، أو عنوان مش قابل للوصول)، أو عالقة في OpenSent (رقم AS غلط أو Router ID مكرر)، أو Established وبتقع كل شوية (Hold Timer بيفوت أو MTU كبير على المسار). والـ ConnectRetryTimer بيدبل مع كل فشل لحد حد أقصى، فالجلسة اللي بتقع بتاخد وقت أطول في كل محاولة.',
    en: 'The BGP state machine (RFC 4271 §8): (1) Idle — the start, with no resources allocated; it stays here on a configuration error or a peer that does not exist. (2) Connect — waiting for the TCP connection to complete (or retrying when ConnectRetryTimer expires). (3) Active — trying to open the TCP connection and failing: “Active” here means failure, not success. (4) OpenSent — the OPEN is out, waiting for the peer’s OPEN. (5) OpenConfirm — the peer’s OPEN arrived, a KEEPALIVE was sent, waiting for theirs. (6) Established — the session is up and UPDATEs flow. Errors: any NOTIFICATION closes the connection and returns to Idle. The classic faults: a session stuck in Active (usually no route or a firewall on port 179, or an unreachable address), stuck in OpenSent (wrong AS number or a duplicate Router ID), or Established but flapping (hold timer expiry, or an MTU too large on the path). ConnectRetryTimer doubles on each failure up to a ceiling, so a flapping session waits longer every time.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «خطوة» لحد Established، بعدين اعمل خطأ (AS غلط أو بورت مقفول) وشوف الحالة بترجع فين. وبص على الفرق: Connect يعني «بحاول وأنا اللي ببدأ»، وActive يعني «بحاول وبفشل».',
    en: '<b>Try this:</b> step to Established, then inject a fault (wrong AS or a closed port) and watch where the state returns. Note the difference: Connect means “I am trying and I am the one initiating”, Active means “I am trying and failing”.'
  },
  rfcLabel: 'RFC 4271 §8.2.2',
  sourceLabel: 'RFC 4271 §8 (FSM), §8.2.2 (states), §6.7 (hold timer), §4.5 (NOTIFICATION)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4271.html#section-8',

  init: function (api) {
    var st = { cur: 'Idle' };

    var fsmBody = api.card('stage', { ar: 'آلة الحالات', en: 'The state machine' }, 'RFC 4271 §8.2.2');
    var states = [
      { id: 'Idle', x: 0.12, y: 0.22, label: { ar: 'Idle', en: 'Idle' }, note: { ar: 'مفيش موارد. خطأ إعداد أو peer مش موجود.', en: 'No resources. A config error or a missing peer.' } },
      { id: 'Connect', x: 0.45, y: 0.22, label: { ar: 'Connect', en: 'Connect' }, note: { ar: 'بيستنى TCP يكمل، أو يعيد المحاولة.', en: 'Waiting for TCP to complete, or retrying.' } },
      { id: 'Active', x: 0.45, y: 0.75, label: { ar: 'Active', en: 'Active' }, note: { ar: 'بيحاول يتصل وبيفشل — الاسم مضلّل.', en: 'Trying to connect and failing — a misleading name.' } },
      { id: 'OpenSent', x: 0.75, y: 0.22, label: { ar: 'OpenSent', en: 'OpenSent' }, note: { ar: 'OPEN اتبعت، مستني OPEN.', en: 'OPEN sent, waiting for theirs.' } },
      { id: 'OpenConfirm', x: 0.75, y: 0.75, label: { ar: 'OpenConfirm', en: 'OpenConfirm' }, note: { ar: 'KEEPALIVE اتبعت، مستني KEEPALIVE.', en: 'KEEPALIVE sent, waiting for theirs.' } },
      { id: 'Established', x: 0.93, y: 0.48, label: { ar: 'Established', en: 'Established' }, note: { ar: 'الجلسة شغالة وUPDATEs بتتبادل.', en: 'The session is up and UPDATEs flow.' } }
    ];
    var edges = [
      { from: 'Idle', to: 'Connect', label: { ar: 'بدء', en: 'start' } },
      { from: 'Connect', to: 'Active', label: { ar: 'فشل TCP', en: 'TCP fails' }, dashed: true },
      { from: 'Active', to: 'Connect', label: { ar: 'إعادة محاولة', en: 'retry' }, dashed: true },
      { from: 'Connect', to: 'OpenSent', label: { ar: 'TCP قام', en: 'TCP up' } },
      { from: 'OpenSent', to: 'OpenConfirm', label: { ar: 'OPEN سليم', en: 'OPEN ok' } },
      { from: 'OpenConfirm', to: 'Established', label: { ar: 'KEEPALIVE', en: 'KEEPALIVE' } },
      { from: 'OpenConfirm', to: 'Idle', label: { ar: 'NOTIFICATION', en: 'NOTIFICATION' }, dashed: true },
      { from: 'Established', to: 'Idle', label: { ar: 'خطأ', en: 'error' }, dashed: true }
    ];
    var fsm = LAB.fsm(fsmBody, { states: states, edges: edges, current: 'Idle', height: 320 });

    var logBody = api.card('log', { ar: 'السجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });
    var mPeer = api.metric({ label: { ar: 'الجار', en: 'Peer' } });
    var mUp = api.metric({ label: { ar: 'مدة التشغيل', en: 'Uptime' } });
    var mTimer = api.metric({ label: { ar: 'ConnectRetry', en: 'ConnectRetry' }, unit: 's' });

    var ORDER = ['Idle', 'Connect', 'Active', 'OpenSent', 'OpenConfirm', 'Established'];
    var idx = 0;

    api.ui.actions(api.panel, [
      { label: { ar: 'خطوة', en: 'Step' }, onclick: function () { advance(); } },
      { label: { ar: 'خطأ AS', en: 'Wrong AS' }, onclick: function () { fail('AS mismatch'); } },
      { label: { ar: 'بورت ١٧٩ مقفول', en: 'Port 179 closed' }, onclick: function () { fail('port 179 closed'); } },
      { label: { ar: 'Hold Timer فات', en: 'Hold timer expired' }, onclick: function () { fail('hold timer expired'); } },
      { label: { ar: 'من الأول', en: 'Reset' }, onclick: function () { idx = 0; st.cur = 'Idle'; fsm.set('Idle'); mState.set('Idle'); mUp.set('—'); log.clear(); }, wide: true }
    ]);

    function advance() {
      if (idx >= ORDER.length - 1) return;
      idx++;
      st.cur = ORDER[idx];
      fsm.set(st.cur);
      mState.set(st.cur);
      log.add(api.t('الحالة: ' + st.cur, 'State: ' + st.cur), 'send');
      if (st.cur === 'Established') {
        mUp.set('00:00:12');
        log.add(api.t('الجلسة قامت — من هنا بيتبادل UPDATEs.', 'The session is up — UPDATEs flow from here.'), 'ok');
      }
      if (st.cur === 'Active') log.add(api.t('Active: بنحاول نتصل وبفشل — مش حالة نجاح.', 'Active: trying to connect and failing — not a success state.'), 'warn');
    }

    function fail(why) {
      idx = 0;
      st.cur = 'Idle';
      fsm.set('Idle');
      mState.set('Idle');
      mUp.set('—');
      mTimer.set('120');
      log.add(api.t('NOTIFICATION: ' + why + ' → Idle', 'NOTIFICATION: ' + why + ' → Idle'), 'err');
    }

    mPeer.set('192.0.2.1 (AS 65001)');
    mState.set('Idle');
    mTimer.set('60');
    log.add(api.t('الجلسة لسه ما بدأتش. اضغط «خطوة».', 'The session has not started. Press “step”.'), 'recv');

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الحالة بتقولك السبب مش بس النتيجة: عالق في Active يعني مشكلة في TCP أو المسار، وعالق في OpenSent يعني مشكلة في AS أو Router ID، وEstablished اللي بيقع يعني Hold Timer أو MTU. وقراءة الحالة أسرع من أي log.',
      '<b>Takeaway:</b> The state tells you the cause, not just the outcome: stuck in Active is a TCP or reachability problem, stuck in OpenSent is an AS or Router ID problem, and an Established session that drops is a hold timer or an MTU. Reading the state beats reading any log.'));
  }
});
