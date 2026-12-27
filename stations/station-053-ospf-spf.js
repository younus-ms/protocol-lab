// ==========================================================================
// المحطة ٥٣ — خوارزمية SPF (Dijkstra) في OSPF (RFC 2328 §16)
// كل راوتر عنده نفس قاعدة البيانات (LSDB)، وكل واحد بيحسب الشجرة لنفسه.
// الخطوات: ابدأ بنفسك، اختار الأقرب، حدّث جيرانها، كرّر — ومفيش طريق بيتراجع.
// ==========================================================================
LAB.define({
  num: 53, id: 'ospf-spf', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><circle cx="19" cy="12" r="2"/><path d="M7 11l3-3M7 13l3 3M14 7l3 4M14 17l3-4"/></svg>',
  title: { ar: 'SPF: أقرب عقدة، بعدين اللي بعدها', en: 'SPF: nearest node first, then the next' },
  subtitle: { ar: 'OSPF · حساب الشجرة', en: 'OSPF · building the tree' },
  card: {
    ar: 'مش بيدوّر على كل الطرق ويقارن — بيكبر الشجرة من نفسه خطوة خطوة، وكل مرة ياخد أقرب عقدة لسه ما اتزارتش.',
    en: 'It does not enumerate paths — it grows the tree outward, each time taking the nearest node not yet visited.'
  },
  fact: {
    ar: 'SPF (RFC 2328 §16) بتشتغل على قاعدة بيانات الـ LSAs اللي كل الراوترات بقت شايفاها. الخوارزمية: (١) الراوتر نفسه في الشجرة بتكلفة ٠. (٢) كل جيرانه بيتحطوا في «قائمة المرشحين» بتكلفة الوصلة. (٣) تختار المرشح الأقل تكلفة، تحطه في الشجرة (بيبقى "اتزار")، وتحسب جيرانه: التكلفة الجديدة = تكلفة العقدة + تكلفة الوصلة، ولو أقل من المسجّل بتحدّثه. (٤) تكرّر لحد ما القائمة تفضى. النتيجة: شجرة أقصر مسار من الراوتر لكل عقدة، والمسارات الفعلية هي اللي بتيجي من الشجرة دي — وده اللي بيمنع الحلقات تمامًا، لأن الشجرة ملهاش دورات. التكلفة في OSPF بتتحسب من الـ bandwidth: cost = reference bandwidth / interface bandwidth، والمرجع الافتراضي 100 ميجابت/ثانية — يعني جيجابت تكلفتها ١ وأقل من ١٠ ميجا بتاخد ١٠ (والفرق بين ١ جيجا و١٠ جيجا بيختفي لو المرجع ما اتغيّرش). حساب SPF بيتشغّل لما LSA يتغيّر، وده مكلف على المعالج — عشان كده OSPF بيستخدم timers (spf-timer وhold) عشان ما يحسبش عشر مرات في الثانية.',
    en: 'SPF (RFC 2328 §16) runs over the LSA database every router now shares. The algorithm: (1) the router itself joins the tree at cost 0. (2) Its neighbours go into a candidate list with the link costs. (3) Take the cheapest candidate, put it in the tree (it is now visited), and relax its neighbours: new cost = node cost + link cost, updating the record when lower. (4) Repeat until the list is empty. The result is a shortest-path tree from this router to every node, and the actual routes come from that tree — which is why loops are impossible: a tree has no cycles. OSPF cost comes from bandwidth: cost = reference bandwidth / interface bandwidth, with a default reference of 100 Mbit/s — so a gigabit link costs 1 and anything under 10 Mbit costs 10 (which is why 1 Gb and 10 Gb look identical unless the reference is raised). SPF runs whenever an LSA changes, which is CPU-heavy — which is why OSPF uses spf-timer and hold timers so it does not recompute ten times a second.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «خطوة» وشوف قائمة المرشحين: كل مرة بياخد الأقل، والمسارات النهائية بتتكوّن من الشجرة. بعد كده غيّر تكلفة وصلة R1–R3 لـ ١ وشوف المسار بيتغيّر — من غير ما أي حزمة تتحرك.',
    en: '<b>Try this:</b> press “step” and watch the candidate list: each round takes the cheapest, and the final routes come out of the tree. Then set the R1–R3 link cost to 1 and watch the path change — with no packet moving at all.'
  },
  rfcLabel: 'RFC 2328 §16.1',
  sourceLabel: 'RFC 2328 §16.1 (calculating the shortest-path tree), §16.2 (next hops), §12.4.1 (link costs)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc2328.html#section-16.1',

  init: function (api) {
    var st = { direct: 5, step: 0 };

    var stageBody = api.card('stage', { ar: 'الشبكة', en: 'The topology' }, 'RFC 2328 §16.1');
    var host = api.el('div');
    stageBody.appendChild(host);

    var tblBody = api.card('log', { ar: 'قائمة المرشحين', en: 'Candidate list' }, 'RFC 2328 §16.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'العقدة', en: 'Node' }, { ar: 'التكلفة', en: 'Cost' }, { ar: 'عن طريق', en: 'Via' }, { ar: 'الحالة', en: 'State' }], rows: [] });

    var logBody = api.card('extra', { ar: 'سجل الخطوات', en: 'Step log' }, '');
    var log = LAB.log(logBody);

    var mCost = api.metric({ label: { ar: 'تكلفة R4', en: 'Cost to R4' } });
    var mPath = api.metric({ label: { ar: 'المسار', en: 'Path' } });
    var mNodes = api.metric({ label: { ar: 'عقد اتزارت', en: 'Visited' } });
    var mSteps = api.metric({ label: { ar: 'خطوات', en: 'Steps' } });

    api.ui.slider(api.panel, {
      label: { ar: 'تكلفة وصلة R1–R3', en: 'Cost of R1–R3' }, min: 1, max: 30, value: 5,
      oninput: function (v) { st.direct = v; reset(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'خطوة', en: 'Step' }, kind: 'primary', wide: true,
      onclick: function () { step(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'من الأول', en: 'Reset' }, wide: true,
      onclick: function () { reset(); }
    });

    var NODES = {
      R1: { x: 0.12, y: 0.5 }, R2: { x: 0.42, y: 0.2 },
      R3: { x: 0.42, y: 0.8 }, R4: { x: 0.78, y: 0.5 }
    };
    var result = {};

    function edges() {
      return [
        { a: 'R1', b: 'R2', w: 10 }, { a: 'R1', b: 'R3', w: st.direct },
        { a: 'R2', b: 'R4', w: 10 }, { a: 'R3', b: 'R4', w: 20 }
      ];
    }

    // حالة الحساب: زيارة العقد بترتيب التكلفة
    function compute() {
      var list = {};
      Object.keys(NODES).forEach(function (k) { list[k] = { cost: Infinity, via: null, done: false }; });
      list.R1 = { cost: 0, via: null, done: false };
      var order = [];
      while (true) {
        var best = null;
        Object.keys(list).forEach(function (k) {
          if (!list[k].done && list[k].cost < Infinity && (best === null || list[k].cost < list[best].cost)) best = k;
        });
        if (best === null) break;
        list[best].done = true;
        order.push(best);
        edges().forEach(function (e) {
          var other = e.a === best ? e.b : (e.b === best ? e.a : null);
          if (!other) return;
          var nc = list[best].cost + e.w;
          if (nc < list[other].cost) { list[other].cost = nc; list[other].via = best; }
        });
      }
      return { list: list, order: order };
    }

    var stage = LAB.stage(host, {
      height: 230,
      onDraw: function (ctx, W, H) {
        var cur = compute();
        ctx.font = '12px system-ui, sans-serif';
        edges().forEach(function (e) {
          var A = NODES[e.a], B = NODES[e.b];
          var used = cur.list[e.b].via === e.a || cur.list[e.a].via === e.b;
          ctx.strokeStyle = used ? 'rgba(91,217,122,.85)' : 'rgba(120,140,170,.35)';
          ctx.lineWidth = used ? 2.5 : 1;
          ctx.beginPath(); ctx.moveTo(A.x * W, A.y * H); ctx.lineTo(B.x * W, B.y * H); ctx.stroke();
          ctx.fillStyle = used ? 'rgba(91,217,122,.95)' : 'rgba(160,185,215,.65)';
          ctx.textAlign = 'center';
          ctx.fillText(String(e.w), (A.x + B.x) / 2 * W, (A.y + B.y) / 2 * H - 6);
        });
        Object.keys(NODES).forEach(function (k) {
          var N = NODES[k];
          var done = cur.order.indexOf(k) < st.step;
          ctx.fillStyle = done ? 'rgba(91,217,122,.9)' : 'rgba(70,86,110,.85)';
          ctx.beginPath(); ctx.arc(N.x * W, N.y * H, 16, 0, Math.PI * 2); ctx.fill();
          ctx.fillStyle = 'rgba(16,22,30,.95)';
          ctx.textAlign = 'center';
          ctx.font = 'bold 11px system-ui, sans-serif';
          ctx.fillText(k, N.x * W, N.y * H + 4);
          ctx.fillStyle = 'rgba(200,215,230,.9)';
          ctx.font = '11px ui-monospace, monospace';
          var c = cur.list[k].cost;
          ctx.fillText(c === Infinity ? '∞' : String(c), N.x * W, N.y * H + 32);
        });
      }
    });

    function reset() {
      st.step = 0;
      result = compute();
      paint();
      log.clear();
      log.add(api.t('البداية: R1 بتكلفة ٠، والمرشحين جيرانه.', 'Start: R1 at cost 0, with its neighbours as candidates.'), 'send');
      stage.redraw();
    }

    function paint() {
      var cur = compute();
      var rows = Object.keys(cur.list).map(function (k) {
        var done = cur.order.indexOf(k) < st.step;
        return {
          cells: [k, cur.list[k].cost === Infinity ? '∞' : String(cur.list[k].cost), cur.list[k].via || '—', done ? api.t('في الشجرة', 'in tree') : api.t('مرشح', 'candidate')],
          on: done
        };
      });
      tbl.set(rows);
      mCost.set(cur.list.R4.cost === Infinity ? '∞' : String(cur.list.R4.cost));
      var path = [], n = 'R4';
      while (n) { path.unshift(n); n = cur.list[n].via; }
      mPath.set(path.join('→'));
      mNodes.set(String(Math.min(st.step, cur.order.length)));
      mSteps.set(String(st.step));
    }

    function step() {
      var cur = compute();
      if (st.step >= cur.order.length) return;
      var node = cur.order[st.step];
      st.step++;
      log.add(api.t('اخترنا ' + node + ' بتكلفة ' + cur.list[node].cost + (cur.list[node].via ? ' عن طريق ' + cur.list[node].via : ' (نفسنا)'), 'Chose ' + node + ' at cost ' + cur.list[node].cost + (cur.list[node].via ? ' via ' + cur.list[node].via : ' (ourselves)')), 'ok');
      paint();
      stage.redraw();
      if (st.step >= cur.order.length) {
        var path = [], n = 'R4';
        while (n) { path.unshift(n); n = cur.list[n].via; }
        log.add(api.t('خلصنا: المسار لـ R4 هو ' + path.join(' → ') + ' بتكلفة ' + cur.list.R4.cost, 'Done: the path to R4 is ' + path.join(' → ') + ' at cost ' + cur.list.R4.cost), 'recv');
      }
    }

    reset();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SPF بتبني شجرة، مش بتحسب مسارات — والفرق مهم: الشجرة ملهاش دورات، فالحلقات مستحيلة بالتصميم مش بالحذر. والثمن إن كل تغيير في أي LSA بيعيد الحساب على كل الراوترات، وده اللي بيخلي تكلفة الوصلات وتهدئة المؤقتات حساسة في الشبكات الكبيرة.',
      '<b>Takeaway:</b> SPF builds a tree, not routes — and the difference matters: a tree has no cycles, so loops are impossible by construction rather than by care. The cost is that any LSA change recomputes on every router, which is why link costs and timer damping matter in large networks.'));
  }
});
