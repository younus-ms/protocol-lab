// ==========================================================================
// المحطة ٦٠ — مجتمعات BGP (RFC 1997, RFC 8092)
// الـ community رقم ٣٢ بت بيتعلق على المسار ويسافر معاه عبر الـ AS،
// فتقدر تقول لجيرانك "متعلنش ده" أو "ده داخلي" من غير ما تكلّمهم.
// ==========================================================================
LAB.define({
  num: 60, id: 'bgp-communities', category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="7" cy="7" r="2.5"/><circle cx="17" cy="7" r="2.5"/><circle cx="12" cy="17" r="2.5"/><path d="M9 8l2 7M15 8l-2 7M9 7h6"/></svg>',
  title: { ar: 'المجتمعات: تعليمات بتسافر مع المسار', en: 'Communities: instructions that travel with the route' },
  subtitle: { ar: 'BGP · سياسة بلا كلام', en: 'BGP · policy without conversation' },
  card: {
    ar: 'رقم ٣٢ بت بيتعلق على المسار: «متعلنش»، «داخلي»، «خروج من هنا» — والقرار بيتنفّذ عند الجار.',
    en: 'A 32-bit tag attached to the route: “do not advertise”, “internal only”, “exit here” — and the neighbour enforces it.'
  },
  fact: {
    ar: 'الـ community (RFC 1997) صفة اختيارية transitive نوع ٨: قائمة أرقام ٣٢ بت، كل واحد بصيغة AS:value (مثلاً 65001:100). المعروفة (well-known) بتبدأ بـ 0xFFFF0000: NO_EXPORT = 0xFFFFFF01 (ما تعلنوش برّه الـ AS)، NO_ADVERTISE = 0xFFFFFF02 (ما تعلنوش لأي جار خالص)، NO_EXPORT_SUBCONFED = 0xFFFFFF03 (ما تعلنوش برّه الـ confederation)، NOPEER = 0xFFFFFF04 (RFC 3765). والقيم العادية (65001:100 مثلاً) معناها اللي إنت تحدده في الـ route-map: ممكن تعني "مسارات العميل" أو "اتعلن في أوروبا بس". الـ Large Community (RFC 8092) ظهرت لما أرقام AS الـ ٣٢ بت بقت شائعة: ٣ أرقام ٣٢ بت (Global:Local1:Local2) عشان ما يحصلش تعارض بين الأرقام الخاصة. وBGP Extended Communities (RFC 4360) بقت ٦٤ بت وبتستخدم في VPNv4 وroute targets. الفايدة الحقيقية إن السياسة بتتنقل مع المسار: الجار بيطبّقها من غير ما تعمل له كونفيج، وده أساس كل التعامل بين الشبكات الكبيرة.',
    en: 'The community (RFC 1997) is an optional transitive attribute, type 8: a list of 32-bit numbers, each as AS:value (65001:100 for instance). The well-known ones start at 0xFFFF0000: NO_EXPORT = 0xFFFFFF01 (do not advertise outside the AS), NO_ADVERTISE = 0xFFFFFF02 (do not advertise to any peer at all), NO_EXPORT_SUBCONFED = 0xFFFFFF03 (do not advertise outside the confederation), NOPEER = 0xFFFFFF04 (RFC 3765). Ordinary values such as 65001:100 mean whatever your route-map says: “customer routes”, or “announce in Europe only”. Large Communities (RFC 8092) arrived once 32-bit AS numbers became common: three 32-bit numbers (Global:Local1:Local2) so private ranges cannot collide. BGP Extended Communities (RFC 4360) are 64 bits and are used in VPNv4 and route targets. The real gain is that policy travels with the route: the neighbour enforces it without you configuring anything on their side, which is the basis of how large networks work together.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل NO_EXPORT وشوف المسار بيتوقف عند حدود الـ AS. بعد كده ضيف community خاصة (65001:100) وشوف البايتات: ٤ بايت لكل رقم، والـ flags 0xC0 (optional + transitive) عشان تفضل مسافرة.',
    en: '<b>Try this:</b> turn on NO_EXPORT and watch the route stop at the AS boundary. Then add a private community (65001:100) and read the bytes: four bytes per value, with flags 0xC0 (optional plus transitive) so it keeps travelling.'
  },
  rfcLabel: 'RFC 1997 §3',
  sourceLabel: 'RFC 1997 (communities), RFC 3765 (NOPEER), RFC 8092 (large communities), RFC 4360 (extended communities)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc1997.html',

  init: function (api) {
    var st = { noExport: false, noAdv: false, local: true };

    var wireBody = api.card('wire', { ar: 'صفة COMMUNITIES', en: 'The COMMUNITIES attribute' }, 'RFC 1997 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المسار والسياسة', en: 'The route and the policy' }, 'RFC 1997');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'a', label: { ar: 'AS 65001 · R1', en: 'AS 65001 · R1' } },
              { id: 'b', label: { ar: 'AS 65002 · R2', en: 'AS 65002 · R2' } },
              { id: 'c', label: { ar: 'AS 65003 · R3', en: 'AS 65003 · R3' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCount = api.metric({ label: { ar: 'عدد المجتمعات', en: 'Communities' } });
    var mSize = api.metric({ label: { ar: 'حجم الصفة', en: 'Attribute size' }, unit: 'B' });
    var mStops = api.metric({ label: { ar: 'بيقف عند', en: 'Stops at' } });
    var mFlags = api.metric({ label: { ar: 'Flags', en: 'Flags' } });

    api.ui.toggle(api.panel, {
      label: { ar: 'NO_EXPORT (0xFFFFFF01)', en: 'NO_EXPORT (0xFFFFFF01)' }, value: false,
      onLabel: { ar: 'متعلقة', en: 'set' }, offLabel: { ar: 'مش متعلقة', en: 'unset' },
      onchange: function (v) { st.noExport = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'NO_ADVERTISE (0xFFFFFF02)', en: 'NO_ADVERTISE (0xFFFFFF02)' }, value: false,
      onLabel: { ar: 'متعلقة', en: 'set' }, offLabel: { ar: 'مش متعلقة', en: 'unset' },
      onchange: function (v) { st.noAdv = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'community خاصة 65001:100', en: 'A private community 65001:100' }, value: true,
      onLabel: { ar: 'متعلقة', en: 'set' }, offLabel: { ar: 'مش متعلقة', en: 'unset' },
      onchange: function (v) { st.local = v; build(); }
    });

    function u32(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }

    function build() {
      var values = [];
      if (st.local) values.push({ v: 0x65010064, label: { ar: '65001:100 — عميل', en: '65001:100 — customer' } });
      if (st.noExport) values.push({ v: 0xFFFFFF01, label: { ar: 'NO_EXPORT', en: 'NO_EXPORT' } });
      if (st.noAdv) values.push({ v: 0xFFFFFF02, label: { ar: 'NO_ADVERTISE', en: 'NO_ADVERTISE' } });
      if (!values.length) values.push({ v: 0xFFFFFF01, label: { ar: 'NO_EXPORT', en: 'NO_EXPORT' } });
      var list = [];
      values.forEach(function (x) { list = list.concat(u32(x.v)); });
      // صفة: flags 0xC0 (optional + transitive)، النوع ٨، الطول، القيمة
      var attr = [0xc0, 8, list.length].concat(list);
      wire.set({ bytes: attr, fields: [
        { key: 'flags', name: { ar: 'Flags', en: 'Flags' }, bit: 0, bits: 8,
          meaning: { ar: '0xC0 = optional (0x80) + transitive (0x40): الجار اللي ما يفهمهاش لازم يبعتها زي ما هي.', en: '0xC0 = optional (0x80) plus transitive (0x40): a peer that does not understand it must still pass it on.' }, rfc: 'RFC 4271 §4.3' },
        { key: 'type', name: { ar: 'نوع الصفة', en: 'Attribute type' }, bit: 8, bits: 8,
          meaning: { ar: '٨ = COMMUNITIES.', en: '8 = COMMUNITIES.' }, rfc: 'RFC 4271 §5' },
        { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 16, bits: 8,
          meaning: { ar: list.length + ' بايت = ' + values.length + ' × ٤.', en: list.length + ' bytes = ' + values.length + ' × 4.' }, rfc: 'RFC 1997 §3' }
      ].concat(values.map(function (x, i) {
        return {
          key: 'c' + i, name: { ar: api.pick(x.label), en: x.label.en }, bit: (24 + i * 32), bits: 32,
          meaning: {
            ar: x.v === 0xFFFFFF01 ? '0xFFFFFF01 = NO_EXPORT: ما تعلنوش برّه الـ AS.'
              : x.v === 0xFFFFFF02 ? '0xFFFFFF02 = NO_ADVERTISE: ما تعلنوش لأي جار خالص.'
              : '0x65010064 = 65001:100 — قيمة محلية، معناها اللي الـ route-map بيحدده.',
            en: x.v === 0xFFFFFF01 ? '0xFFFFFF01 = NO_EXPORT: do not advertise outside the AS.'
              : x.v === 0xFFFFFF02 ? '0xFFFFFF02 = NO_ADVERTISE: do not advertise to any peer at all.'
              : '0x65010064 = 65001:100 — a local value whose meaning the route-map defines.'
          }, rfc: 'RFC 1997 §2'
        };
      })), bitWords: 4,
        title: { ar: 'COMMUNITIES — ' + attr.length + ' بايت', en: 'COMMUNITIES — ' + attr.length + ' bytes' } });

      mCount.set(String(values.length));
      mSize.set(String(attr.length));
      mFlags.set('0xC0');
      mStops.set(st.noAdv ? api.t('مفيش إعلان خالص', 'no advertisement at all') : st.noExport ? api.t('حدود الـ AS', 'the AS boundary') : api.t('مفيش', 'nowhere'));
      log.clear();
      log.add(api.t('الصفة: ' + values.map(function (x) { return x.label.en; }).join(' · '), 'Attribute: ' + values.map(function (x) { return x.label.en; }).join(' · ')), 'send');
      if (st.noAdv) log.add(api.t('NO_ADVERTISE: المسار بيفضل محلي — مش بيطلع لأي جار.', 'NO_ADVERTISE: the route stays local — it leaves to no peer at all.'), 'err');
      else if (st.noExport) log.add(api.t('NO_EXPORT: المسار بيلف جوّه الـ AS وما بيطلعش لحد برّه.', 'NO_EXPORT: the route circulates inside the AS and never leaves it.'), 'warn');
      else log.add(api.t('بلا مجتمعات معروفة: المسار بيتعلن عادي.', 'With no well-known community: the route is advertised normally.'), 'ok');
    }
    build();

    function run() {
      seq.clear();
      seq.add({ from: 'a', to: 'b', label: { ar: 'UPDATE: 203.0.113.0/24 + community', en: 'UPDATE: 203.0.113.0/24 + community' } });
      if (st.noAdv) {
        seq.add({ from: 'b', to: 'a', label: { ar: 'R2 بيحتفظ بالمسار وما بيعلنوش لحد', en: 'R2 keeps the route and advertises it to nobody' }, dashed: true });
        log.add(api.t('NO_ADVERTISE اتحققت عند R2 — من غير أي كونفيج من ناحية R1.', 'NO_ADVERTISE was honoured at R2 — with no configuration on R1’s side.'), 'ok');
      } else if (st.noExport) {
        seq.add({ from: 'b', to: 'c', label: { ar: 'مفيش إعلان لـ AS 65003', en: 'no advertisement to AS 65003' }, dashed: true });
        log.add(api.t('R2 لف المسار جوّه AS 65002 ووقّفه عند الحدود.', 'R2 spread the route inside AS 65002 and stopped it at the boundary.'), 'warn');
      } else {
        seq.add({ from: 'b', to: 'c', label: { ar: 'UPDATE لـ AS 65003', en: 'UPDATE to AS 65003' }, dashed: true });
        log.add(api.t('المسار كمل للـ AS اللي بعده.', 'The route carried on to the next AS.'), 'ok');
      }
    }
    api.ui.button(api.panel, {
      label: { ar: 'شوف الانتشار', en: 'Show propagation' }, kind: 'primary', wide: true,
      onclick: function () { run(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المجتمع رقم صغير بمعنى كبير: تعليمات بتتنقل مع المسار وتتنفّذ عند الطرف التاني من غير اتفاق مسبق. عشان كده الـ communities هي اللغة اللي الشبكات الكبيرة بتتكلم بيها — والعيب إن مفيش معيار لمعاني الأرقام الخاصة، فكل شبكة بتعرّف لغتها.',
      '<b>Takeaway:</b> A community is a small number carrying a large meaning: instructions that travel with the route and are enforced at the far end without any prior agreement. That is why communities are the language large networks speak — and the weakness is that private values have no standard meaning, so every network defines its own.'));
  }
});
