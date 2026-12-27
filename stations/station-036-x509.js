// ==========================================================================
// المحطة ٣٦ — شهادة X.509 (RFC 5280)
// الشهادة مش صورة: هي بنية DER (ASN.1) ليها حقول ثابتة، وتوقيع من جهة
// أعلى في السلسلة. التحقق معناه: التوقيع سليم، والاسم مطابق، والمدة سارية.
// ==========================================================================
LAB.define({
  num: 36, id: 'x509', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M8 9h8M8 13h5"/><circle cx="16" cy="16" r="2"/></svg>',
  title: { ar: 'الشهادة: DER وتوقيع وسلسلة', en: 'The certificate: DER, signature, chain' },
  subtitle: { ar: 'X.509 · البنية والتحقق', en: 'X.509 · structure and verification' },
  card: {
    ar: 'الشهادة بنية بايتات ثابتة: بيانات + توقيع من الجهة الأعلى. التحقق هو ثلاث خطوات مش أكتر.',
    en: 'A certificate is a fixed byte structure: data plus a signature from the level above. Verification is three steps, no more.'
  },
  fact: {
    ar: 'شهادة X.509 v3 (RFC 5280 §4.1) بنية DER — ترميز ASN.1 صارم ومش قابل للقراءة بغير محلل. جذرها SEQUENCE (0x30) جوّاه: tbsCertificate (SEQUENCE) وsignatureAlgorithm (SEQUENCE) وsignatureValue (BIT STRING). الـ tbsCertificate جوّاه: الإصدار (v3 = ٢)، الرقم التسلسلي (١–٢٠ بايت، فريد من المُصدِر)، خوارزمية التوقيع، المُصدِر (issuer)، صلاحية (notBefore وnotAfter بـ UTCTime أو GeneralizedTime)، الموضوع (subject)، المفتاح العام (SubjectPublicKeyInfo)، وامتدادات. أهم الامتدادات: subjectAltName (2.5.29.17) اللي فيه الأسماء اللي الشهادة صالحة لها (والمتصفحات بتقارن الاسم ده مش حقل subject)، basicConstraints (2.5.29.19) اللي بيقول الشهادة دي CA ولا لأ، keyUsage، وCRL Distribution Points وAuthority Information Access (ocsp). التوقيع بيتحسب على بايتات tbsCertificate زي ما هي — أي تغيير ولو بايت واحد بيكسر التوقيع. التحقق: (١) السلسلة توصل لجذر موثوق في المخزن، (٢) كل توقيع سليم بمفتاح اللي فوقه، (٣) الاسم في SAN مطابق، والمدة سارية، والشهادة مش ملغية (CRL أو OCSP أو must-staple).',
    en: 'An X.509 v3 certificate (RFC 5280 §4.1) is DER — strict ASN.1 encoding, not readable without a parser. Its root is a SEQUENCE (0x30) containing tbsCertificate (SEQUENCE), signatureAlgorithm (SEQUENCE) and signatureValue (BIT STRING). Inside tbsCertificate: version (v3 = 2), serial number (1–20 bytes, unique per issuer), signature algorithm, issuer, validity (notBefore and notAfter as UTCTime or GeneralizedTime), subject, SubjectPublicKeyInfo, and extensions. The extensions that matter: subjectAltName (2.5.29.17) holding the names the certificate is valid for (browsers match this, not the subject field), basicConstraints (2.5.29.19) saying whether it is a CA, keyUsage, CRL Distribution Points and Authority Information Access (ocsp). The signature is computed over the tbsCertificate bytes exactly as they are — changing one byte breaks it. Verification: (1) the chain reaches a trusted root in the store, (2) every signature verifies under the key above it, (3) the name in SAN matches, the dates are valid, and the certificate is not revoked (CRL, OCSP, or must-staple).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط على أي حقل في الجدول وشوف مكانه في البايتات. بعد كده بدّل الشهادة من الورقة للوسيطة للجذر وشوف حقل «المُصدِر» و«الموضوع» بيتعاكسوا — ده اللي بيبني السلسلة. وأخيرًا حرّك «بايت اتغيّر» وشوف التحقق بيفشل من أول خطوة.',
    en: '<b>Try this:</b> click any field in the table and see where it sits in the bytes. Then switch from leaf to intermediate to root and watch issuer and subject swap — that is what builds the chain. Finally move the “one byte changed” slider and watch verification fail at the first step.'
  },
  rfcLabel: 'RFC 5280 §4.1',
  sourceLabel: 'RFC 5280 §4.1 (certificate), §4.2 (extensions), §6 (path validation), RFC 6960 (OCSP)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1',

  init: function (api) {
    var st = { which: 'leaf', corrupt: false };

    var wireBody = api.card('wire', { ar: 'الشهادة بايت بايت (DER)', en: 'The certificate, byte by byte (DER)' }, 'RFC 5280 §4.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var stageBody = api.card('stage', { ar: 'السلسلة والتحقق', en: 'The chain and its checks' }, 'RFC 5280 §6');
    var chainHost = api.el('div');
    stageBody.appendChild(chainHost);

    var logBody = api.card('log', { ar: 'خطوات التحقق', en: 'Verification steps' }, '');
    var log = LAB.log(logBody);

    var mAlg = api.metric({ label: { ar: 'التوقيع', en: 'Signature' } });
    var mDays = api.metric({ label: { ar: 'أيام متبقية', en: 'Days left' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mChain = api.metric({ label: { ar: 'السلسلة', en: 'Chain' }, unit: 'certs' });

    var CERTS = {
      leaf: { ar: 'شهادة الموقع', en: 'Leaf', issuer: 'Example Intermediate CA', subject: 'example.com', days: 78, ca: false },
      inter: { ar: 'الوسيطة', en: 'Intermediate', issuer: 'Example Root CA', subject: 'Example Intermediate CA', days: 1900, ca: true },
      root: { ar: 'الجذر', en: 'Root', issuer: 'Example Root CA', subject: 'Example Root CA', days: 4200, ca: true }
    };

    api.ui.segmented(api.panel, {
      label: { ar: 'أي شهادة في السلسلة', en: 'Which certificate' }, value: 'leaf',
      options: [{ value: 'leaf', label: { ar: 'الموقع', en: 'Leaf' } },
                { value: 'inter', label: { ar: 'الوسيطة', en: 'Intermediate' } },
                { value: 'root', label: { ar: 'الجذر', en: 'Root' } }],
      onchange: function (v) { st.which = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'بايت اتغيّر في tbsCertificate', en: 'One byte changed in tbsCertificate' }, value: false,
      onLabel: { ar: 'متغيّر', en: 'corrupted' }, offLabel: { ar: 'سليم', en: 'intact' },
      onchange: function (v) { st.corrupt = v; build(); }
    });

    // بايتات DER مبسّطة: الرؤوس والوسوم صحيحة، والمحتوى الداخلي مختصر.
    function build() {
      var c = CERTS[st.which];
      var tbs = [];
      // [0] version v3 = 2
      tbs = tbs.concat([0xa0, 0x03, 0x02, 0x01, 0x02]);
      // serial
      var serial = [0x0d, 0xe1, 0x4a, 0x9b, 0x2c, 0x77, 0x10, 0xf2];
      if (st.corrupt) serial[3] = 0x9c;
      tbs = tbs.concat([0x02, serial.length], serial);
      // signature algorithm: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
      tbs = tbs.concat([0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
      // issuer (RDNSequence)
      var iss = [];
      for (var i = 0; i < c.issuer.length; i++) iss.push(c.issuer.charCodeAt(i) & 255);
      tbs = tbs.concat([0x30, iss.length + 2, 0x31, iss.length], iss);
      // validity: notBefore 2025-11-01, notAfter
      tbs = tbs.concat([0x30, 0x1e, 0x17, 0x0d], '251101000000Z'.split('').map(function (ch) { return ch.charCodeAt(0); }));
      tbs = tbs.concat([0x17, 0x0d], '280101000000Z'.split('').map(function (ch) { return ch.charCodeAt(0); }));
      // subject
      var sub = [];
      for (var j = 0; j < c.subject.length; j++) sub.push(c.subject.charCodeAt(j) & 255);
      tbs = tbs.concat([0x30, sub.length + 2, 0x31, sub.length], sub);
      // SubjectPublicKeyInfo: ecPublicKey + P-256 + 65-byte point
      var pk = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04];
      for (var k = 0; k < 64; k++) pk.push((0x30 + k * 5) & 255);
      tbs = tbs.concat(pk);
      // extensions: subjectAltName (dNSName example.com) + basicConstraints
      var san = [0x30, 0x11, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0a, 0x30, 0x08, 0x82, 0x06, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65];
      var bc = c.ca
        ? [0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00]
        : [0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0x00];
      var exts = [0xa3, san.length + bc.length + 2, 0x30, san.length + bc.length].concat(san, bc);
      tbs = tbs.concat(exts);
      // tbsCertificate كـ SEQUENCE
      var tbsSeq = [0x30, 0x81, tbs.length].concat(tbs);
      // signatureAlgorithm + signatureValue (BIT STRING)
      var sigAlg = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
      var sig = [0x03, 0x49, 0x00];
      for (var s = 0; s < 72; s++) sig.push((st.corrupt ? 0x90 : 0x5a) ^ (s * 7 & 255));
      var cert = tbsSeq.concat(sigAlg, sig);
      var der = [0x30, 0x82, (cert.length >> 8) & 255, cert.length & 255].concat(cert);

      // مواضع الحقول (بالبايت) لبناء جدول قابل للنقر
      var off = 4; // بعد رأس SEQUENCE الرئيسي
      var tbsOff = off + 3;
      var pos = {
        ver: off, serial: off + 5, alg: off + 5 + 2 + serial.length,
        issuer: off + 5 + 2 + serial.length + 12,
        validity: off + 5 + 2 + serial.length + 12 + 2 + iss.length + 2,
        subject: off + 5 + 2 + serial.length + 12 + 2 + iss.length + 2 + 32,
        spki: off + 5 + 2 + serial.length + 12 + 2 + iss.length + 2 + 32 + 2 + sub.length + 2,
        ext: off + tbs.length - exts.length,
        sigAlg: tbsOff + tbs.length,
        sig: tbsOff + tbs.length + 12
      };

      var fields = [
        { key: 'ver', name: { ar: 'الإصدار', en: 'Version' }, bit: pos.ver * 8, bits: 40,
          meaning: { ar: 'a0 03 02 01 02 = [0] الإصدار ٢ أي v3.', en: 'a0 03 02 01 02 = [0] version 2, meaning v3.' }, rfc: 'RFC 5280 §4.1.2.1' },
        { key: 'serial', name: { ar: 'الرقم التسلسلي', en: 'Serial number' }, bit: pos.serial * 8, bits: (serial.length + 2) * 8,
          meaning: { ar: 'فريد من المُصدِر — هو المفتاح اللي بيتسأل بيه عن الإلغاء (CRL/OCSP).', en: 'Unique per issuer — the key used to ask about revocation (CRL/OCSP).' }, rfc: 'RFC 5280 §4.1.2.2' },
        { key: 'alg', name: { ar: 'خوارزمية التوقيع', en: 'Signature algorithm' }, bit: pos.alg * 8, bits: 96,
          meaning: { ar: 'ecdsa-with-SHA256 (1.2.840.10045.4.3.2) — لازم تطابق الحقل الأخير برّه الـ tbs.', en: 'ecdsa-with-SHA256 (1.2.840.10045.4.3.2) — must match the field outside the tbs.' }, rfc: 'RFC 5280 §4.1.1.2' },
        { key: 'issuer', name: { ar: 'المُصدِر', en: 'Issuer' }, bit: pos.issuer * 8, bits: (iss.length + 4) * 8,
          meaning: { ar: c.issuer + ' — لازم يطابق «الموضوع» في الشهادة اللي فوقها في السلسلة.', en: c.issuer + ' — must equal the subject of the certificate above it in the chain.' }, rfc: 'RFC 5280 §4.1.2.4' },
        { key: 'validity', name: { ar: 'الصلاحية', en: 'Validity' }, bit: pos.validity * 8, bits: 256,
          meaning: { ar: 'notBefore 2025-11-01 وnotAfter 2028-01-01 (UTCTime، سنة قرن ٢١).', en: 'notBefore 2025-11-01 and notAfter 2028-01-01 (UTCTime, 21st century).' }, rfc: 'RFC 5280 §4.1.2.5' },
        { key: 'subject', name: { ar: 'الموضوع', en: 'Subject' }, bit: pos.subject * 8, bits: (sub.length + 4) * 8,
          meaning: { ar: c.subject + ' — بس المتصفح مش بيقارن ده، بيقارن SAN.', en: c.subject + ' — but browsers do not match this, they match SAN.' }, rfc: 'RFC 5280 §4.1.2.6' },
        { key: 'spki', name: { ar: 'المفتاح العام', en: 'Public key' }, bit: pos.spki * 8, bits: pk.length * 8,
          meaning: { ar: 'ecPublicKey على P-256 — ٦٥ بايت نقطة غير مضغوطة.', en: 'ecPublicKey over P-256 — a 65-byte uncompressed point.' }, rfc: 'RFC 5480 §2' },
        { key: 'ext', name: { ar: 'الامتدادات', en: 'Extensions' }, bit: pos.ext * 8, bits: exts.length * 8,
          meaning: { ar: 'subjectAltName = example.com، وbasicConstraints: ' + (c.ca ? 'CA = TRUE' : 'CA = FALSE'), en: 'subjectAltName = example.com, and basicConstraints: ' + (c.ca ? 'CA = TRUE' : 'CA = FALSE') }, rfc: 'RFC 5280 §4.2' },
        { key: 'sigalg', name: { ar: 'خوارزمية التوقيع (خارج tbs)', en: 'Signature algorithm (outside tbs)' }, bit: pos.sigAlg * 8, bits: 96,
          meaning: { ar: 'لازم تكون مطابقة للي جوّه، وإلا الشهادة مرفوضة.', en: 'Must match the one inside, or the certificate is rejected.' }, rfc: 'RFC 5280 §4.1.1.2' },
        { key: 'sig', name: { ar: 'قيمة التوقيع', en: 'Signature value' }, bit: pos.sig * 8, bits: (der.length - pos.sig) * 8,
          meaning: { ar: 'توقيع المُصدِر على بايتات tbsCertificate زي ما هي بالحرف.', en: 'The issuer’s signature over the tbsCertificate bytes exactly as they are.' }, rfc: 'RFC 5280 §4.1.1.3' }
      ].filter(function (f) { return f.bits > 0 && f.bit < der.length * 8; });

      wire.set({ bytes: der, fields: fields, bitWords: 4,
        title: { ar: c.en + ' certificate — ' + der.length + ' بايت DER', en: c.en + ' certificate — ' + der.length + ' bytes of DER' } });

      mAlg.set('ECDSA P-256');
      mDays.set(String(c.days));
      mSize.set(String(der.length));
      mChain.set('3');

      log.clear();
      log.add(api.t('١. السلسلة: ' + c.subject + ' ← ' + c.issuer, '1. Chain: ' + c.subject + ' ← ' + c.issuer), 'send');
      log.add(api.t('٢. التوقيع: ', '2. Signature: ') + (st.corrupt ? api.t('فاشل — بايت اتغيّر فالتجزئة اتغيّرت', 'failed — one byte changed, so the hash changed') : api.t('سليم', 'valid')), st.corrupt ? 'err' : 'ok');
      log.add(api.t('٣. الاسم والمدة والإلغاء: ', '3. Name, dates, revocation: ') + (st.corrupt ? api.t('متوقف', 'halted') : api.t('example.com مطابق · ' + c.days + ' يوم باقي · مش ملغية', 'example.com matches · ' + c.days + ' days left · not revoked')), st.corrupt ? 'warn' : 'ok');
    }

    var stage = LAB.stage(chainHost, {
      height: 170,
      onDraw: function (ctx, W, H) {
        var order = ['root', 'inter', 'leaf'];
        var w = Math.min(150, (W - 40) / 3 - 10);
        order.forEach(function (k, i) {
          var x = 20 + i * ((W - 40) / 3);
          var on = k === st.which;
          var y = H * 0.36;
          ctx.fillStyle = on ? 'rgba(154,140,248,.18)' : 'rgba(40,50,66,.55)';
          ctx.strokeStyle = on ? 'rgba(154,140,248,.9)' : 'rgba(120,140,170,.45)';
          ctx.lineWidth = on ? 2 : 1;
          ctx.beginPath();
          ctx.roundRect ? ctx.roundRect(x, y, w, 46, 8) : ctx.rect(x, y, w, 46);
          ctx.fill(); ctx.stroke();
          ctx.fillStyle = on ? 'rgba(235,240,250,.98)' : 'rgba(180,200,220,.8)';
          ctx.font = '12px system-ui, sans-serif';
          ctx.textAlign = 'center';
          ctx.fillText(api.pick(CERTS[k]), x + w / 2, y + 22);
          ctx.fillStyle = 'rgba(160,185,215,.6)';
          ctx.font = '10px ui-monospace, monospace';
          ctx.fillText(k === 'root' ? 'trust store' : 'signed by', x + w / 2, y + 37);
          if (i < order.length - 1) {
            ctx.strokeStyle = 'rgba(120,140,170,.5)';
            ctx.beginPath(); ctx.moveTo(x + w, y + 23); ctx.lineTo(x + w + ((W - 40) / 3) - w, y + 23); ctx.stroke();
          }
        });
        ctx.fillStyle = st.corrupt ? 'rgba(239,100,114,.9)' : 'rgba(90,215,150,.85)';
        ctx.font = '12px system-ui, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(st.corrupt ? api.t('التوقيع فاشل: أي بايت في tbsCertificate بيكسر التوقيع', 'Signature fails: any byte in tbsCertificate breaks it') : api.t('السلسلة سليمة حتى الجذر الموثوق', 'Chain valid up to a trusted root'), W / 2, H - 16);
      }
    });

    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الشهادة بيانات موقّعة، مش تأكيد ثقة. الثقة بتيجي من السلسلة لحد جذر في المخزن، والاسم اللي بيتقارن هو SAN مش subject، والتوقيع بيتحسب على البايتات بالحرف — عشان كده أي تعديل ولو بايت واحد بيسقط التحقق في أول خطوة.',
      '<b>Takeaway:</b> A certificate is signed data, not a statement of trust. Trust comes from the chain up to a root in the store, the name that gets matched is SAN and not subject, and the signature covers the bytes literally — which is why a single changed byte drops verification at the first step.'));
  }
});
