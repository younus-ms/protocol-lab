// ==========================================================================
// المحطة ٥٧ — اختيار المسار في BGP (RFC 4271 §9.1.2)
// لو عندك تلات مسارات لنفس البادئة، مين يفوز؟ مش "الأقصر" وبس — فيه
// ترتيب خطوات ثابت، وأول خطوة بتفرّق بتحدد الفايز.
// ==========================================================================
LAB.define({
  num: 57, id: 'bgp-path', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18l5-6 4 3 6-9"/><circle cx="19" cy="6" r="2"/></svg>',
  title: { ar: 'اختيار المسار: خطوة خطوة', en: 'Path selection: one step at a time' },
  subtitle: { ar: 'BGP · أفضل مسار', en: 'BGP · best path' },
  card: {
    ar: 'الخطوات بالترتيب: وزن، ثم Local Pref، ثم AS_PATH، ثم Origin، ثم MED — وأول خطوة تفرّق هي الفيصل.',
    en: 'The steps in order: weight, local preference, AS_PATH length, origin, MED — and the first step that separates them decides.'
  },
  fact: {
    ar: 'اختيار المسار (RFC 4271 §9.1.2، وCisco بيضيف Weight قبله): (١) أعلى Weight (محلي بالكامل، مش بيتبعت لحد). (٢) أعلى LOCAL_PREF — بيفضل جوّه الـ AS، والكل بيعرف اختيار واحد. (٣) الأقصر في AS_PATH — لو الأطوال متساوية، الأفضل حسب قواعد إضافية. (٤) أقل Origin (IGP < EGP < INCOMPLETE). (٥) أقل MED — بس للمسارات من نفس الـ AS الجار. (٦) eBGP قبل iBGP — المسار اللي جاي من برّه بيفضل على اللي جاي من جوّه. (٧) أقل تكلفة IGP للوصول للـ NEXT_HOP (أقرب خروج). (٨) الأقدم (أقل وقت من آخر تحديث) — عشان التذبذب ما يقلبش المسارات كل شوية. (٩) أقل Router ID، و(١٠) أقل عنوان جار. الخطوات ١–٥ هي اللي بتتحكم فيها السياسة؛ من ٦ لـ ١٠ هي كسر تعادل. ولاحظ: MED مش إلزامي — لو المسارين من نفس الـ AS ومفيش MED، بيتجاهل. وكمان "أقصر AS_PATH" مش دايماً الأسرع — المسار اللي عدّى على ٣ AS ممكن يكون أسرع من اللي عدّى على ٢، لكن BGP مش بيقيس سرعة، بيقيس عدد قفزات AS.',
    en: 'Path selection (RFC 4271 §9.1.2, with Cisco’s Weight ahead of it): (1) highest weight (local only, never advertised). (2) Highest LOCAL_PREF — preferred inside the AS, so everyone agrees. (3) Shortest AS_PATH — and when lengths tie, further rules apply. (4) Lowest origin (IGP < EGP < INCOMPLETE). (5) Lowest MED — only among routes from the same neighbouring AS. (6) eBGP over iBGP — a route learned from outside beats one learned inside. (7) Lowest IGP cost to reach the NEXT_HOP (the closest exit). (8) Oldest (least time since the last update), so flapping does not keep flipping routes. (9) Lowest Router ID, and (10) lowest peer address. Steps 1–5 are the policy levers; 6–10 are tie-breakers. Note: MED is not mandatory — with two routes from the same AS and no MED, it is ignored. And “shortest AS_PATH” is not always the fastest: a path over three ASes may be quicker than one over two, but BGP does not measure speed, it counts AS hops.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل الخطوات واحدة واحدة وشوف المرشحين بيقلّوا. بعد كده خلّي مسارين متساويين في كل حاجة وشوف الفيصل بيبقى Router ID — عشان كده الـ Router ID الفريد مهم.',
    en: '<b>Try this:</b> step through the decisions and watch the candidates drop. Then make two routes equal in everything and watch the tie-break land on Router ID — which is why a unique Router ID matters.'
  },
  rfcLabel: 'RFC 4271 §9.1.2',
  sourceLabel: 'RFC 4271 §9.1.2.2 (breaking ties), §9.1.1 (decision process), RFC 1997 (communities), RFC 4456 (route reflection)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4271.html#section-9.1.2',

  init: function (api) {
    var st = { step: 0 };

    var tblBody = api.card('stage', { ar: 'المرشحون', en: 'The candidates' }, 'RFC 4271 §9.1.2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'المسار', en: 'Path' }, { ar: 'Weight', en: 'Weight' }, { ar: 'LocalPref', en: 'LocalPref' }, { ar: 'AS_PATH', en: 'AS_PATH' }, { ar: 'Origin', en: 'Origin' }, { ar: 'MED', en: 'MED' }], rows: [] });

    var logBody = api.card('log', { ar: 'خطوات القرار', en: 'Decision steps' }, 'RFC 4271 §9.1.2');
    var log = LAB.log(logBody);

    var mWinner = api.metric({ label: { ar: 'الفايز', en: 'Winner' } });
    var mStep = api.metric({ label: { ar: 'الخطوة', en: 'Step' } });
    var mLeft = api.metric({ label: { ar: 'مرشحين', en: 'Remaining' } });
    var mWhy = api.metric({ label: { ar: 'السبب', en: 'Reason' } });

    var ROUTES = [
      { id: 'A', via: 'peer 192.0.2.1 (AS 65001)', weight: 0, lp: 100, asPath: [65001, 65010, 65020], origin: 0, med: 50 },
      { id: 'B', via: 'peer 192.0.2.5 (AS 65002)', weight: 0, lp: 200, asPath: [65002, 65020], origin: 0, med: 10 },
      { id: 'C', via: 'peer 192.0.2.9 (AS 65003)', weight: 0, lp: 100, asPath: [65003, 65020], origin: 2, med: 10 }
    ];
    var STEPS = [
      { ar: 'أعلى Weight', en: 'Highest weight', test: function (r, all) { return r.weight === Math.max.apply(null, all.map(function (x) { return x.weight; })); } },
      { ar: 'أعلى LOCAL_PREF', en: 'Highest LOCAL_PREF', test: function (r, all) { return r.lp === Math.max.apply(null, all.map(function (x) { return x.lp; })); } },
      { ar: 'أقصر AS_PATH', en: 'Shortest AS_PATH', test: function (r, all) { var m = Math.min.apply(null, all.map(function (x) { return x.asPath.length; })); return r.asPath.length === m; } },
      { ar: 'أقل Origin', en: 'Lowest origin', test: function (r, all) { return r.origin === Math.min.apply(null, all.map(function (x) { return x.origin; })); } },
      { ar: 'أقل MED', en: 'Lowest MED', test: function (r, all) { return r.med === Math.min.apply(null, all.map(function (x) { return x.med; })); } }
    ];

    function alive() {
      var list = ROUTES.slice();
      for (var i = 0; i < st.step && list.length > 1; i++) {
        var keep = list.filter(function (r) { return STEPS[i].test(r, list); });
        if (keep.length) list = keep;
      }
      return list;
    }

    api.ui.button(api.panel, {
      label: { ar: 'الخطوة اللي بعدها', en: 'Next step' }, kind: 'primary', wide: true,
      onclick: function () { step(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'من الأول', en: 'Reset' }, wide: true,
      onclick: function () { st.step = 0; log.clear(); paint(); }
    });

    function paint() {
      var list = alive();
      tbl.set(ROUTES.map(function (r) {
        var on = list.indexOf(r) >= 0;
        return {
          cells: [r.id + ' · ' + r.via, String(r.weight), String(r.lp), r.asPath.join(' '), ['IGP', 'EGP', 'INCOMPLETE'][r.origin], String(r.med)],
          on: on
        };
      }));
      mWinner.set(list.length === 1 ? list[0].id : (list.length ? '—' : '—'));
      mStep.set(String(st.step));
      mLeft.set(String(list.length));
      if (list.length === 1) mWhy.set(api.t('اتحدد', 'decided'));
      else mWhy.set(st.step === 0 ? api.t('لسه', 'not yet') : api.pick(STEPS[st.step - 1]));
    }

    function step() {
      if (st.step >= STEPS.length) return;
      var before = alive();
      st.step++;
      var after = alive();
      var dropped = before.filter(function (r) { return after.indexOf(r) < 0; }).map(function (r) { return r.id; });
      log.add(api.t('الخطوة ' + st.step + ': ' + api.pick(STEPS[st.step - 1]) + (dropped.length ? ' — خرج ' + dropped.join(' و') : ' — مفيش فرق، نكمل'), 'Step ' + st.step + ': ' + STEPS[st.step - 1].en + (dropped.length ? ' — dropped ' + dropped.join(' and ') : ' — no difference, continue')), dropped.length ? 'ok' : 'warn');
      paint();
      if (after.length === 1) {
        log.add(api.t('الفايز: ' + after[0].id + ' عبر ' + after[0].via, 'Winner: ' + after[0].id + ' via ' + after[0].via), 'recv');
      }
    }
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> BGP مش بيختار "الأسرع" ولا "الأقرب" — بيختار حسب ترتيب خطوات ثابت، وأول خطوة بتفرّق هي الفيصل. والخطوات الأولى (Weight وLocal Pref) سياسة محلية بحتة، فمهندس الشبكة بيقدر يوجّه الترافيك بقرار، مش يسيب البروتوكول يقرر.',
      '<b>Takeaway:</b> BGP does not pick “fastest” or “nearest” — it follows a fixed order of steps, and the first step that separates them decides. The early steps (weight and local preference) are pure local policy, which is how an engineer steers traffic by decision instead of leaving it to the protocol.'));
  }
});
