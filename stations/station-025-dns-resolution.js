// ==========================================================================
// المحطة ٢٥ — مسار حل الاسم: تعاودي ولا تكراري (RFC 1034 §4، RFC 1035 §4)
// الاستعلام واحد، لكن اللي بيحصل وراه اتنين: إما السيرفر بيجيب الإجابة
// نيابة عنك (recursive)، أو بيرشدك للخطوة اللي بعدها وانت تكمّل (iterative).
// ==========================================================================
LAB.define({
  num: 25, id: 'dns-resolution', category: 'naming',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="6" r="2"/><circle cx="18" cy="6" r="2"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="18" r="2"/><path d="M8 6h8M6 8v8M18 8v8M8 18h8"/></svg>',
  title: { ar: 'حل الاسم: مين بيسأل مين', en: 'Name resolution: who asks whom' },
  subtitle: { ar: 'DNS · المسار', en: 'DNS · resolution' },
  card: {
    ar: 'جهازك بيسأل مُحلِّلًا واحدًا. المُحلِّل إما يجيب الإجابة بنفسه، أو يقولك «اسأل الجذر» وانت تكمّل.',
    en: 'Your machine asks one resolver. That resolver either fetches the answer itself, or tells you “ask the root” and lets you do the walking.'
  },
  fact: {
    ar: 'فيه نوعان من الاستعلام (RFC 1034 §4.3): التعاودي (recursive) — بتطلب الإجابة النهائية والسيرفر مسؤول إنه يجيبها؛ والتكراري (iterative) — السيرفر بيرد بأفضل معلومة عنده، ولو مش عارف بيقولك مين المسؤول عن الجزء اللي بعده (referral). عمليًا: جهازك (stub resolver) بيسأل مُحلِّلًا واحدًا استعلامًا تعاوديًا، والمُحلِّل بيمشي تكراريًا: الجذر (.) → نطاق المستوى الأول (.com) → السيرفر الموثوق (example.com). كل خطوة بترجع TTL، والمُحلِّل بيكاش الإجابة لمدة الـ TTL — عشان كده أول استعلام بياخد عشرات المللي ثانية واللي بعده بيرجع من الكاش في أقل من مللي ثانية. سجل NS بيقول مين المسؤول، وسجل A/AAAA بيحوّل الاسم لعنوان، والـ glue records بتمنع الحلقة المفرغة (عنوان سيرفر الأسماء جوه نطاقه).',
    en: 'There are two query modes (RFC 1034 §4.3): recursive, where you ask for the final answer and the server is responsible for getting it, and iterative, where the server answers with its best knowledge and, if it does not know, refers you to whoever is responsible for the next part. In practice your machine (a stub resolver) sends one recursive query to a resolver, and that resolver walks iteratively: root (.) → top-level domain (.com) → authoritative server for example.com. Every step returns a TTL and the resolver caches the answer for that long, which is why the first lookup takes tens of milliseconds and the next one returns from cache in under a millisecond. NS records say who is authoritative, A/AAAA records turn names into addresses, and glue records prevent a circular dependency when a zone’s name server lives inside that zone.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل من تعاودي لتكراري: عدد الرسائل على السلك بيتغيّر تمامًا — العميل بقى هو اللي بيسأل كل سيرفر. بعدها كبّر الـ TTL: أول استعلام بيفضل غالي، لكن الاستعلامات اللي بعده بتبقى مجانية تقريبًا.',
    en: '<b>Try this:</b> switch from recursive to iterative: the number of messages on the wire changes completely, because the client now asks every server itself. Then raise the TTL: the first lookup stays expensive but every later one is nearly free.'
  },
  rfcLabel: 'RFC 1034 §4.3',
  sourceLabel: 'RFC 1034 §4.3 (resolution), §4.2 (name servers); RFC 1035 §4.1.1 (RD/RA bits)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc1034.html#section-4.3',

  init: function (api) {
    var st = { mode: 'recursive', ttl: 300, cached: false };
    var rtt = 25;

    var seqBody = api.card('stage', { ar: 'الرسائل', en: 'The messages' }, 'RFC 1034 §4.3');
    var seq = LAB.seq(seqBody, {
      peers: [
        { id: 'c', label: { ar: 'جهازك', en: 'your machine' } },
        { id: 'r', label: { ar: 'المُحلِّل', en: 'resolver' } },
        { id: 'root', label: { ar: 'الجذر (.)', en: 'root (.)' } },
        { id: 'tld', label: { ar: '.com', en: '.com' } },
        { id: 'auth', label: { ar: 'example.com', en: 'example.com' } }
      ]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mMsgs = api.metric({ label: { ar: 'رسائل', en: 'Messages' } });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' }, unit: 'ms' });
    var mWhere = api.metric({ label: { ar: 'الإجابة من', en: 'Answer from' } });
    var mTtl = api.metric({ label: { ar: 'TTL المتبقي', en: 'TTL left' }, unit: 's' });

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الاستعلام', en: 'Query mode' }, value: 'recursive',
      options: [{ value: 'recursive', label: { ar: 'تعاودي', en: 'recursive' } }, { value: 'iterative', label: { ar: 'تكراري', en: 'iterative' } }],
      onchange: function (v) { st.mode = v; run(); }
    });
    api.ui.slider(api.panel, { label: { ar: 'TTL', en: 'TTL' }, min: 0, max: 3600, step: 30, value: 300, format: function (v) { return LAB.fmt(v) + ' s'; }, oninput: function (v) { st.ttl = v; run(); } });
    api.ui.button(api.panel, { label: { ar: 'استعلام جديد', en: 'New lookup' }, onclick: function () { run(); } });
    api.ui.button(api.panel, { label: { ar: 'امسح الكاش', en: 'Clear the cache' }, kind: 'alt', onclick: function () { st.cached = false; log.add('cache cleared', 'timer'); run(); } });

    function run() {
      seq.clear();
      var msgs = 0, time = 0;
      if (st.cached && st.ttl > 0) {
        seq.add({ from: 'c', to: 'r', label: 'query www.example.com A', note: { ar: 'استعلام واحد', en: 'a single query' } });
        seq.add({ from: 'r', to: 'c', label: 'answer (from cache)', note: { ar: 'TTL لسه ما خلصش', en: 'TTL not expired' } });
        msgs = 2; time = rtt;
        mWhere.set(api.t('كاش المُحلِّل', 'resolver cache'));
        log.add('cache hit: 2 messages, ' + time + ' ms (TTL ' + st.ttl + ' s)', 'recv');
      } else if (st.mode === 'recursive') {
        seq.add({ from: 'c', to: 'r', label: 'query + RD=1', note: { ar: 'بتطلب الإجابة النهائية', en: 'asking for the final answer' } });
        seq.add({ from: 'r', to: 'root', label: 'query (iterative)' });
        seq.add({ from: 'root', to: 'r', label: 'referral → .com' });
        seq.add({ from: 'r', to: 'tld', label: 'query' });
        seq.add({ from: 'tld', to: 'r', label: 'referral → example.com' });
        seq.add({ from: 'r', to: 'auth', label: 'query' });
        seq.add({ from: 'auth', to: 'r', label: 'answer A 93.184.216.34', note: { ar: 'TTL ' + st.ttl + ' ثانية', en: 'TTL ' + st.ttl + ' s' } });
        seq.add({ from: 'r', to: 'c', label: 'answer' });
        msgs = 8; time = 4 * rtt;
        mWhere.set(api.t('المُحلِّل (نيابة عنك)', 'the resolver (on your behalf)'));
        log.add('recursive: your machine sends 1 query, the resolver sends 3 and caches the answer', 'send');
      } else {
        seq.add({ from: 'c', to: 'root', label: 'query www.example.com', note: { ar: 'RD=0', en: 'RD=0' } });
        seq.add({ from: 'root', to: 'c', label: 'referral → .com NS + glue' });
        seq.add({ from: 'c', to: 'tld', label: 'query' });
        seq.add({ from: 'tld', to: 'c', label: 'referral → example.com NS' });
        seq.add({ from: 'c', to: 'auth', label: 'query' });
        seq.add({ from: 'auth', to: 'c', label: 'answer A 93.184.216.34' });
        msgs = 6; time = 3 * rtt;
        mWhere.set(api.t('السيرفر الموثوق مباشرة', 'the authoritative server directly'));
        log.add('iterative: your machine walks root → TLD → authoritative itself', 'send');
      }
      mMsgs.set(String(msgs)); mTime.set(String(time)); mTtl.set(String(st.ttl));
      if (st.ttl > 0) st.cached = true;
    }
    run();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الفرق بين التعاودي والتكراري هو مين اللي بيمشي الشجرة: في التعاودي المُحلِّل بيشتغل عنك ويكاش، وفي التكراري انت اللي بتسأل كل مستوى. والمكسب الحقيقي مش في الرحلة الأولى — هو الكاش: TTL بيحوّل استعلامًا بـ ١٠٠ مللي ثانية لاستعلام بأقل من مللي ثانية.',
      '<b>Takeaway:</b> The difference between recursive and iterative is who walks the tree: with recursive the resolver works for you and caches, with iterative you ask every level yourself. And the real gain is not the first walk — it is the cache: a TTL turns a hundred-millisecond lookup into a sub-millisecond one.'));
  }
});
