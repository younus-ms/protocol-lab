// ==========================================================================
// المحطة ٣٤ — جدول مفاتيح TLS 1.3 (RFC 8446 §7.1)
// كل مفتاح في TLS 1.3 بيتولد من سلسلة واحدة: سرّ سابق + HKDF-Extract،
// وبعدين HKDF-Expand-Label بنص ثابت ("c hs traffic" مثلاً) عشان كل مفتاح
// يبقى مستقل. الاشتقاق ده هو اللي بيمنع مفتاح إنه يفتح حاجة مش بتاعته.
// ==========================================================================
LAB.define({
  num: 34, id: 'tls13-keyschedule', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="6" r="2.5"/><circle cx="8" cy="18" r="2.5"/><circle cx="16" cy="12" r="2.5"/><path d="M10 7l4 4M10 17l4-4"/></svg>',
  title: { ar: 'جدول المفاتيح: من سرّ واحد لكل المفاتيح', en: 'The key schedule: one secret becomes every key' },
  subtitle: { ar: 'TLS 1.3 · HKDF وExpand-Label', en: 'TLS 1.3 · HKDF and Expand-Label' },
  card: {
    ar: 'سلسلة واحدة: سرّ المصافحة يتفرّع لمفاتيح تشفير ومفاتيح Finished، وكل فرع بنص ثابت مختلف.',
    en: 'One chain: the handshake secret branches into traffic keys and Finished keys, each branch under a different fixed label.'
  },
  fact: {
    ar: 'TLS 1.3 ما بيشتقش المفاتيح بتجزئة عشوائية — بيستخدم HKDF (RFC 5869) بخطوتين: Extract بيحوّل أي سرّ (حتى لو ضعيف) لمفتاح ثابت الطول ٣٢ أو ٤٨ بايت، وExpand بيطلّع منه المقدار المطلوب. وفوقهم RFC 8446 عرّفت HKDF-Expand-Label (§7.1): بنية ليها طول (٢ بايت) ونص التسمية «tls13 » + الاسم (زي "c hs traffic") وطول السياق وسياق (هاش الـ transcript). السلسلة: Early Secret = Extract(0, PSK أو أصفار)، وبعدين Handshake Secret = Extract(Derive-Secret(Early, "derived"), ECDHE)، وبعدها Master Secret = Extract(Derive-Secret(Handshake, "derived"), 0). من كل سرّ بيتفرّع: client_handshake_traffic_secret وserver_handshake_traffic_secret، ومنهم key وiv لكل اتجاه، ومن الـ Handshake Secret كمان Finished key. المفاتيح اللي بتتغيّر بعد كل مرحلة بتخلّي أي تسريب لمفتاح مرحلة ما يفتحش المرحلة اللي بعدها (forward secrecy) — والسرّ الجديد بيتولد من ECDHE اللي مش موجود في الـ transcript، فأي تسجيل قديم ما يفيدش مع تسريب مفتاح الشهادة بعدين.',
    en: 'TLS 1.3 does not derive keys by hashing things together — it uses HKDF (RFC 5869) in two steps: Extract turns any secret (even a weak one) into a fixed-length key of 32 or 48 bytes, and Expand produces the needed amount from it. On top, RFC 8446 defines HKDF-Expand-Label (§7.1): a structure with a length (2 bytes), a label string “tls13 ” plus the name (such as “c hs traffic”), a context length and a context (the transcript hash). The chain: Early Secret = Extract(0, PSK or zeros), then Handshake Secret = Extract(Derive-Secret(Early, “derived”), ECDHE), then Master Secret = Extract(Derive-Secret(Handshake, “derived”), 0). From each secret branch client_handshake_traffic_secret and server_handshake_traffic_secret, and from those a key and an iv per direction, plus a Finished key from the handshake secret. Keys changing at every stage mean a leaked key from one stage cannot open the next (forward secrecy), and the fresh secret comes from ECDHE, which never appears in the transcript — so a recorded session stays closed even if the certificate key leaks later.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين المراحل الثلاث وشوف كل واحدة بتشتق من إيه. وبص على بنية HKDF-Expand-Label في البايتات: الطول ٢ بايت، ثم «tls13 » + اسم المفتاح، ثم طول السياق. غيّر اسم المفتاح في القائمة وشوف البايتات بتتغيّر — ده كل الفرق بين مفتاح ومفتاح.',
    en: '<b>Try this:</b> switch between the three stages and see what each derives from. Then look at the HKDF-Expand-Label structure in bytes: a 2-byte length, then “tls13 ” plus the key name, then the context length. Change the key name and watch the bytes change — that is the entire difference between one key and another.'
  },
  rfcLabel: 'RFC 8446 §7.1',
  sourceLabel: 'RFC 8446 §7.1 (key schedule, HKDF-Expand-Label), §7.3 (traffic key calculation), RFC 5869 (HKDF)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8446.html#section-7.1',

  init: function (api) {
    var st = { stage: 'hs', label: 'c hs traffic' };

    var wireBody = api.card('wire', { ar: 'بنية HKDF-Expand-Label', en: 'The HKDF-Expand-Label structure' }, 'RFC 8446 §7.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var treeBody = api.card('stage', { ar: 'شجرة الاشتقاق', en: 'The derivation tree' }, 'RFC 8446 §7.1');
    var treeHost = api.el('div');
    treeBody.appendChild(treeHost);

    var tblBody = api.card('log', { ar: 'المفاتيح المشتقة', en: 'Derived keys' }, 'RFC 8446 §7.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'المفتاح', en: 'Secret' }, { ar: 'من', en: 'From' }, { ar: 'التسمية', en: 'Label' }, { ar: 'الطول', en: 'Len' }], rows: [] });

    var mStage = api.metric({ label: { ar: 'المرحلة', en: 'Stage' } });
    var mHash = api.metric({ label: { ar: 'الهاش', en: 'Hash' } });
    var mKeys = api.metric({ label: { ar: 'مفاتيح', en: 'Keys' } });
    var mLen = api.metric({ label: { ar: 'طول المفتاح', en: 'Key length' }, unit: 'B' });

    var STAGES = {
      early: { ar: 'Early Secret', en: 'Early Secret', from: 'PSK أو أصفار', fromEn: 'PSK or zeros', labels: ['c e traffic', 'e exp master'] },
      hs: { ar: 'Handshake Secret', en: 'Handshake Secret', from: 'ECDHE + Derive("derived")', fromEn: 'ECDHE + Derive("derived")', labels: ['c hs traffic', 's hs traffic'] },
      master: { ar: 'Master Secret', en: 'Master Secret', from: 'Derive("derived") + أصفار', fromEn: 'Derive("derived") + zeros', labels: ['c ap traffic', 's ap traffic', 'exp master', 'res master'] }
    };

    api.ui.segmented(api.panel, {
      label: { ar: 'المرحلة', en: 'Stage' }, value: 'hs',
      options: [{ value: 'early', label: { ar: 'Early', en: 'Early' } },
                { value: 'hs', label: { ar: 'Handshake', en: 'Handshake' } },
                { value: 'master', label: { ar: 'Master', en: 'Master' } }],
      onchange: function (v) { st.stage = v; var L = STAGES[v].labels; if (L.indexOf(st.label) < 0) st.label = L[0]; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'نص التسمية', en: 'Label string' }, value: 'c hs traffic',
      options: [{ value: 'c hs traffic', label: { ar: 'c hs traffic', en: 'c hs traffic' } },
                { value: 's hs traffic', label: { ar: 's hs traffic', en: 's hs traffic' } },
                { value: 'c ap traffic', label: { ar: 'c ap traffic', en: 'c ap traffic' } }],
      onchange: function (v) { st.label = v; build(); }
    });

    var stage = LAB.stage(treeHost, {
      height: 230,
      onDraw: function (ctx, W, H) {
        var rows = [
          { k: 'early', t: { ar: 'Early Secret', en: 'Early Secret' } },
          { k: 'hs', t: { ar: 'Handshake Secret', en: 'Handshake Secret' } },
          { k: 'master', t: { ar: 'Master Secret', en: 'Master Secret' } }
        ];
        ctx.font = '12px system-ui, sans-serif';
        var x = W * 0.24, top = 30, gap = (H - 60) / (rows.length - 1);
        rows.forEach(function (r, i) {
          var y = top + gap * i;
          var on = r.k === st.stage;
          ctx.fillStyle = on ? 'rgba(154,140,248,.9)' : 'rgba(70,86,110,.7)';
          ctx.beginPath();
          ctx.arc(x, y, 7, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = on ? 'rgba(235,240,250,.98)' : 'rgba(160,185,215,.7)';
          ctx.textAlign = 'right';
          ctx.fillText(api.pick(r.t), x - 16, y + 4);
          if (i < rows.length - 1) {
            ctx.strokeStyle = 'rgba(120,140,170,.5)';
            ctx.beginPath(); ctx.moveTo(x, y + 8); ctx.lineTo(x, y + gap - 8); ctx.stroke();
          }
        });
        // فروع المرحلة المختارة
        var si = ['early', 'hs', 'master'].indexOf(st.stage);
        var y0 = top + gap * si;
        var labels = STAGES[st.stage].labels;
        labels.forEach(function (lb, j) {
          var y1 = top + gap * si + (j - (labels.length - 1) / 2) * 26;
          var x2 = W * 0.72;
          var on = lb === st.label;
          ctx.strokeStyle = on ? 'rgba(55,214,194,.9)' : 'rgba(120,140,170,.35)';
          ctx.lineWidth = on ? 2 : 1;
          ctx.beginPath();
          ctx.moveTo(x + 8, y0);
          ctx.bezierCurveTo(x + W * 0.2, y0, x2 - W * 0.18, y1, x2, y1);
          ctx.stroke();
          ctx.fillStyle = on ? 'rgba(55,214,194,.95)' : 'rgba(160,185,215,.6)';
          ctx.textAlign = 'left';
          ctx.font = on ? 'bold 12px ui-monospace, monospace' : '12px ui-monospace, monospace';
          ctx.fillText(lb, x2 + 8, y1 + 4);
        });
      }
    });

    // بنية HKDF-Expand-Label: طول (٢) + "tls13 " + التسمية + طول السياق + السياق
    function build() {
      var name = 'tls13 ' + st.label;
      var bytes = [];
      var outLen = 32;
      bytes.push((outLen >> 8) & 255, outLen & 255);
      bytes.push(name.length);
      for (var i = 0; i < name.length; i++) bytes.push(name.charCodeAt(i));
      var ctxHash = [];
      for (var j = 0; j < 32; j++) ctxHash.push((0x80 + j * 3) & 255);
      bytes.push(ctxHash.length);
      bytes = bytes.concat(ctxHash);
      var labelStart = 2 + 1;
      var ctxStart = labelStart + name.length + 1;
      wire.set({ bytes: bytes, fields: [
        { key: 'len', name: { ar: 'الطول المطلوب', en: 'Output length' }, bit: 0, bits: 16,
          meaning: { ar: '٣٢ بايت = طول مفتاح AES-128-GCM أو ChaCha20.', en: '32 bytes = the length of an AES-128-GCM or ChaCha20 key.' }, rfc: 'RFC 8446 §7.1' },
        { key: 'labellen', name: { ar: 'طول التسمية', en: 'Label length' }, bit: 16, bits: 8,
          meaning: { ar: String(name.length) + ' بايت.', en: String(name.length) + ' bytes.' }, rfc: 'RFC 8446 §7.1' },
        { key: 'label', name: { ar: 'التسمية', en: 'Label' }, bit: 24, bits: name.length * 8,
          meaning: { ar: '«tls13 » + اسم المفتاح — البادئة دي بتمنع تعارض المفاتيح بين البروتوكولات اللي بتستخدم نفس الـ HKDF.', en: '“tls13 ” plus the key name — the prefix keeps keys from colliding with other protocols using the same HKDF.' }, rfc: 'RFC 8446 §7.1' },
        { key: 'ctxlen', name: { ar: 'طول السياق', en: 'Context length' }, bit: 24 + name.length * 8, bits: 8,
          meaning: { ar: '٣٢ = طول هاش المصافحة (SHA-256).', en: '32 = the handshake hash length (SHA-256).' }, rfc: 'RFC 8446 §7.1' },
        { key: 'ctx', name: { ar: 'السياق', en: 'Context' }, bit: 32 + name.length * 8, bits: 256,
          meaning: { ar: 'هاش الـ transcript — بيربط المفتاح بكل رسالة اتكلمت قبل كده، فأي تعديل بيفسخ المفتاح.', en: 'The transcript hash — it binds the key to every message so far, so any edit breaks the key.' }, rfc: 'RFC 8446 §4.4.1' }
      ], bitWords: 4,
        title: { ar: 'HKDF-Expand-Label — ' + bytes.length + ' بايت', en: 'HKDF-Expand-Label — ' + bytes.length + ' bytes' } });

      var S = STAGES[st.stage];
      mStage.set(api.pick(S));
      mHash.set('SHA-256');
      mKeys.set(String(S.labels.length));
      mLen.set('32');
      tbl.set(S.labels.map(function (lb) {
        return { cells: [lb, api.pick({ ar: S.from, en: S.fromEn }), 'tls13 ' + lb, '32'], on: lb === st.label };
      }).concat([
        { cells: ['key', st.label, 'HKDF-Expand-Label(secret, "key", "", key_length)', '16'] },
        { cells: ['iv', st.label, 'HKDF-Expand-Label(secret, "iv", "", 12)', '12'] }
      ]));
      stage.redraw();
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السرّ واحد، والمفاتيح كتير، وكل مفتاح بيتفرّع بنص ثابت — فلو المفاتيح اتلخبطت مستحيل، ولو مفتاح اتسرّب ما بيفتحش مرحلة تانية. والـ HKDF-Extract هو اللي بيسمح للسرّ الضعيف (زي PSK) إنه يبقى مفتاح سليم.',
      '<b>Takeaway:</b> One secret, many keys, each branched off a fixed label — so keys cannot collide, and a leaked key opens no other stage. HKDF-Extract is what lets even a weak secret (a PSK) become a sound key.'));
  }
});
