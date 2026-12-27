// ==========================================================================
// المحطة ٥٩ — eBGP وiBGP: نفس البروتوكول، قواعد مختلفة (RFC 4271 §5.1.2)
// الاتنين BGP، لكن الفرق في الاتنين أهم من التشابه: AS_PATH بيتصرف مختلف،
// والـ NEXT_HOP بيتصرّف مختلف، وقاعدة عدم الإعادة بتغيّر التصميم كله.
// ==========================================================================
LAB.define({
  num: 59, id: 'ebgp-ibgp', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="5" cy="12" r="2.5"/><circle cx="12" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><circle cx="19" cy="12" r="2.5"/><path d="M7 11l3-3M7 13l3 3M14 8l3 3M14 16l3-3"/></svg>',
  title: { ar: 'eBGP وiBGP: الفرق اللي بيغيّر التصميم', en: 'eBGP and iBGP: the difference that shapes the design' },
  subtitle: { ar: 'BGP · برّه وجوّه', en: 'BGP · outside and inside' },
  card: {
    ar: 'eBGP بيضيف رقم AS بتاعه في المسار، وiBGP ما بيضيفهوش — عشان كده iBGP محتاج full mesh أو route reflector.',
    en: 'eBGP prepends its AS number to the path and iBGP does not — which is exactly why iBGP needs a full mesh or a route reflector.'
  },
  fact: {
    ar: 'الاتنين BGPv4، لكن القواعد مختلفة: (١) AS_PATH — في eBGP الراوتر بيضيف رقم AS بتاعه في أول المسار، وفي iBGP ما بيضيفوش. النتيجة: في iBGP الحلقة مش هتتكشف بالـ AS_PATH، فمحتاج قاعدة تانية. (٢) NEXT_HOP — في eBGP بيتغيّر لعنوان الراوتر اللي باصص على الجار؛ وفي iBGP بيفضل زي ما هو (عنوان الجار الخارجي)، فممكن ما يكونش قابل للوصول من جوّه — وده سبب ظهور «next-hop-self». (٣) قاعدة عدم الإعادة: راوتر iBGP ما بيعيدش مسار تعلمه من iBGP لراوتر iBGP تاني — عشان يمنع الحلقات. النتيجة إن كل راوتر iBGP لازم يكون متصل بكل راوتر تاني (full mesh) أو تستخدم Route Reflector (RFC 4456) اللي بيعيد المسارات لـ clients، أو Confederation (RFC 5065). (٤) الـ TTL: eBGP بيستخدم TTL=1 افتراضيًا (الجار لازم يكون على وصلة مباشرة)، وiBGP بيستخدم ٢٥٥ — و«multihop» بترفع الـ TTL لـ eBGP غير المباشر. (٥) رقم AS: eBGP بين AS مختلفة، وiBGP جوّه نفس الـ AS — ولازم يبقى فيه IGP جوّه الـ AS يوصل لـ NEXT_HOP، وإلا الجلسة بتقوم والمسارات ما بتشتغلش.',
    en: 'Both are BGPv4, but the rules differ: (1) AS_PATH — on eBGP a router prepends its own AS number to the path, on iBGP it does not. So inside an AS a loop is not caught by AS_PATH and something else must prevent it. (2) NEXT_HOP — eBGP rewrites it to the address facing the peer; iBGP leaves it alone (the external peer’s address), which may be unreachable from inside — the reason next-hop-self exists. (3) The no-readvertise rule: an iBGP router does not pass a route learned from one iBGP peer to another — that is the loop protection. The consequence is that every iBGP router must peer with every other (a full mesh), or you use a Route Reflector (RFC 4456) that reflects routes to its clients, or a Confederation (RFC 5065). (4) TTL: eBGP defaults to 1 (the peer must be directly connected) and iBGP to 255 — multihop raises it for indirect eBGP. (5) AS numbers: eBGP is between different ASes, iBGP inside one — and an IGP inside the AS must make the NEXT_HOP reachable, or the session comes up and the routes still fail.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين eBGP وiBGP وشوف AS_PATH: في eBGP بيتضاف رقمك، وفي iBGP بيفضل زي ما هو. وبص على NEXT_HOP في iBGP: بيفضل عنوان الجار الخارجي — وده اللي بيحتاج next-hop-self أو IGP يوصّله.',
    en: '<b>Try this:</b> switch between eBGP and iBGP and watch AS_PATH: eBGP prepends your AS, iBGP leaves it untouched. And watch NEXT_HOP on iBGP: it stays the external peer’s address — the thing that needs next-hop-self or a working IGP.'
  },
  rfcLabel: 'RFC 4271 §5.1.2',
  sourceLabel: 'RFC 4271 §5.1.2 (AS_PATH), §5.1.3 (NEXT_HOP), §9.2 (iBGP rules), RFC 4456 (route reflection), RFC 5065 (confederations)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4271.html#section-9.2',

  init: function (api) {
    var st = { ibgp: false, reflect: false };

    var tblBody = api.card('wire', { ar: 'نفس المسار في الحالتين', en: 'The same route in both cases' }, 'RFC 4271 §5.1.2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'الحقل', en: 'Field' }, { ar: 'eBGP', en: 'eBGP' }, { ar: 'iBGP', en: 'iBGP' }], rows: [] });

    var seqBody = api.card('stage', { ar: 'الانتشار', en: 'Propagation' }, 'RFC 4271 §9.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'a', label: { ar: 'AS 65001 · R1', en: 'AS 65001 · R1' } },
              { id: 'b', label: { ar: 'AS 65002 · R2', en: 'AS 65002 · R2' } },
              { id: 'c', label: { ar: 'AS 65002 · R3', en: 'AS 65002 · R3' } },
              { id: 'd', label: { ar: 'AS 65002 · RR', en: 'AS 65002 · RR' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mPath = api.metric({ label: { ar: 'AS_PATH', en: 'AS_PATH' } });
    var mNext = api.metric({ label: { ar: 'NEXT_HOP', en: 'NEXT_HOP' } });
    var mTtl = api.metric({ label: { ar: 'TTL', en: 'TTL' } });
    var mSessions = api.metric({ label: { ar: 'جلسات مطلوبة', en: 'Sessions needed' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الجلسة', en: 'Session type' }, value: 'ebgp',
      options: [{ value: 'ebgp', label: { ar: 'eBGP', en: 'eBGP' } },
                { value: 'ibgp', label: { ar: 'iBGP', en: 'iBGP' } }],
      onchange: function (v) { st.ibgp = v === 'ibgp'; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Route Reflector (iBGP)', en: 'Route reflector (iBGP)' }, value: false,
      onLabel: { ar: 'مستخدم', en: 'in use' }, offLabel: { ar: 'full mesh', en: 'full mesh' },
      onchange: function (v) { st.reflect = v; build(); }
    });

    function build() {
      var asPath = st.ibgp ? '65001 65010' : '65002 65001 65010';
      var nextHop = st.ibgp ? '192.0.2.1 (الجار الخارجي)' : '192.0.2.1 (بعد إعادة الكتابة)';
      tbl.set([
        { cells: [api.t('الـ AS بتاعنا في المسار', 'Our AS in the path'), api.t('بيتضاف', 'prepended'), api.t('ما بيتضافش', 'not prepended')], on: true },
        { cells: ['AS_PATH', '65002 65001 65010', '65001 65010'] },
        { cells: ['NEXT_HOP', api.t('بيتغيّر للجار', 'rewritten to the peer'), api.t('بيفضل زي ما هو', 'left unchanged')] },
        { cells: ['TTL', '١ افتراضيًا', '٢٥٥'] },
        { cells: [api.t('إعادة الإعلان', 'Re-advertisement'), api.t('عادي', 'normal'), api.t('ممنوعة (قاعدة iBGP)', 'forbidden (the iBGP rule)')] },
        { cells: [api.t('الاحتياج', 'Requirement'), api.t('وصلة مباشرة', 'a direct link'), api.t('full mesh أو RR', 'full mesh or an RR')] }
      ]);
      mPath.set(asPath);
      mNext.set(st.ibgp ? '192.0.2.1' : '192.0.2.1');
      mTtl.set(st.ibgp ? '255' : '1');
      mSessions.set(st.ibgp ? (st.reflect ? '4' : '6') : '1');
      log.clear();
      log.add(api.t(st.ibgp ? 'iBGP: المسار بيفضل زي ما هو، وما بيتعادش لـ iBGP تاني.' : 'eBGP: رقم AS بتاعنا اتضاف، والمسار جاهز للجار.', st.ibgp ? 'iBGP: the path is unchanged, and it is not re-advertised to another iBGP peer.' : 'eBGP: our AS was prepended and the route is ready for the peer.'), 'send');
      if (st.ibgp && !st.reflect) log.add(api.t('٤ راوترات = ٦ جلسات iBGP (n×(n-1)/2). الشبكة بتكبر، والجلسات بتكبر أسرع.', 'Four routers need six iBGP sessions (n×(n-1)/2). The network grows and the sessions grow faster.'), 'warn');
      if (st.ibgp && st.reflect) log.add(api.t('Route Reflector: الراوترات بتتصل بالـ RR بس — عدد الجلسات بينزل من ٦ لـ ٤.', 'Route reflector: routers peer with the RR only — sessions drop from 6 to 4.'), 'ok');
    }
    build();

    function run() {
      seq.clear();
      if (!st.ibgp) {
        seq.add({ from: 'a', to: 'b', label: { ar: 'UPDATE: 203.0.113.0/24 · AS_PATH 65001', en: 'UPDATE: 203.0.113.0/24 · AS_PATH 65001' } });
        seq.add({ from: 'b', to: 'a', label: { ar: 'R2 بيضيف 65002 → AS_PATH 65002 65001', en: 'R2 prepends 65002 → AS_PATH 65002 65001' }, dashed: true });
        log.add(api.t('لو الرقم ده رجع لـ R2 تاني، بيرفضه — الحلقة اتقفلت بالـ AS_PATH.', 'If that path comes back to R2, it rejects it — the loop is closed by AS_PATH.'), 'ok');
      } else if (st.reflect) {
        seq.add({ from: 'b', to: 'd', label: { ar: 'UPDATE لـ RR (client)', en: 'UPDATE to the RR (client)' } });
        seq.add({ from: 'd', to: 'c', label: { ar: 'RR بيعيد المسار لـ client تاني', en: 'the RR reflects it to another client' }, dashed: true });
        log.add(api.t('الـ RR هو الوحيد اللي بيعيد — والـ clients مش محتاجين يتصلوا ببعض.', 'Only the RR reflects — the clients never peer with each other.'), 'ok');
      } else {
        seq.add({ from: 'b', to: 'c', label: { ar: 'iBGP مباشر (محتاج جلسة)', en: 'direct iBGP (a session is needed)' } });
        seq.add({ from: 'b', to: 'd', label: { ar: 'iBGP مباشر (محتاج جلسة)', en: 'direct iBGP (a session is needed)' } });
        log.add(api.t('بلا RR: كل راوتر لازم جلسة مع كل راوتر — n×(n-1)/2.', 'Without an RR every router needs a session with every other — n×(n-1)/2.'), 'warn');
      }
    }
    api.ui.button(api.panel, {
      label: { ar: 'شوف الانتشار', en: 'Show propagation' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> eBGP وiBGP نفس الرسائل لكن قواعد مختلفة: AS_PATH هو مانع الحلقات برّه، وقاعدة عدم الإعادة هي مانعها جوّه. وعشان كده iBGP محتاج full mesh أو route reflector — مش لأن البروتوكول ضعيف، لكن لأن جوّه الـ AS مفيش AS_PATH يحمي.',
      '<b>Takeaway:</b> eBGP and iBGP share messages but not rules: AS_PATH stops loops outside, and the no-readvertise rule stops them inside. That is why iBGP needs a full mesh or a route reflector — not because the protocol is weak, but because inside an AS there is no AS_PATH to protect it.'));
  }
});
