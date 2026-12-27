// ==========================================================================
// المحطة ٧٢ — LDAP Search: الفلتر والأتريبيوت (RFC 4511 §4.5)
// البحث في LDAP مش استعلام SQL: بتقول «ابدأ من هنا، وبص في العمق ده،
// وهات السجلات اللي الفلتر بتاعها بيساوي كذا».
// ==========================================================================
LAB.define({
  num: 72, id: 'ldap-search', category: 'identity',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="10" cy="10" r="5"/><path d="M14 14l6 6"/></svg>',
  title: { ar: 'LDAP Search: فلتر مش استعلام', en: 'LDAP Search: a filter, not a query' },
  subtitle: { ar: 'LDAP · الفلتر والنطاق', en: 'LDAP · filter and scope' },
  card: {
    ar: 'النطاق بيحدد فين تدوّر (نفس المستوى أو الشجرة كلها)، والفلتر بيحدد مين يطلع — والاتنين بيرموا شكل الشجرة.',
    en: 'Scope says where to look (one level or the whole subtree), the filter says who matches — and both shape what comes back.'
  },
  fact: {
    ar: 'SearchRequest (0x63) فيه: baseObject (OCTET STRING — الـ DN اللي تبدأ منه)، scope (ENUMERATED: ٠ baseObject = السجل ده بس، ١ singleLevel = الأبناء المباشرين، ٢ wholeSubtree = كل الشجرة تحته)، derefAliases (٠–٣ — هل تتبع الـ aliases)، sizeLimit (INTEGER — أقصى عدد نتائج، و٠ = بلا حد)، timeLimit (INTEGER — ثواني)، typesOnly (BOOLEAN — أسماء بدون قيم)، filter، ثم attributes (SEQUENCE من أسماء الأتريبيوت اللي عايزها). الفلتر شجرة منطقية: 0xA0 and، 0xA1 or، 0xA2 not، 0xA3 equalityMatch (attributeDescription + assertionValue)، 0xA4 substrings (initial/any/final)، 0xA5 greaterOrEqual، 0xA6 lessOrEqual، 0x87 present (الأتريبيوت موجود — وهو أشهر فلتر: (objectClass=*))، 0xA9 extensibleMatch. مثال نصّي: (&(objectClass=person)(uid=ahmed)) = AND بين شرطين. الرد بيجي كسلسلة: SearchResultEntry (0x64) لكل سجل، وبعدهم SearchResultDone (0x65) فيه resultCode — فمفيش رد واحد كبير، والعميل بيقرا لحد ما يشوف Done. ده اللي بيخلي البحث في شجرة ضخمة يشتغل بالتدريج.',
    en: 'SearchRequest (0x63) holds: baseObject (OCTET STRING — the DN to start from), scope (ENUMERATED: 0 baseObject = that entry only, 1 singleLevel = its immediate children, 2 wholeSubtree = everything below), derefAliases (0–3 — whether to follow aliases), sizeLimit (INTEGER — max results, 0 meaning none), timeLimit (INTEGER — seconds), typesOnly (BOOLEAN — attribute names without values), the filter, then attributes (a SEQUENCE of the attribute names you want). The filter is a logical tree: 0xA0 and, 0xA1 or, 0xA2 not, 0xA3 equalityMatch (attributeDescription plus assertionValue), 0xA4 substrings (initial/any/final), 0xA5 greaterOrEqual, 0xA6 lessOrEqual, 0x87 present (the attribute exists — the most common filter: (objectClass=*)), 0xA9 extensibleMatch. A textual example: (&(objectClass=person)(uid=ahmed)) is an AND of two conditions. The reply arrives as a series: a SearchResultEntry (0x64) per record, then SearchResultDone (0x65) carrying the resultCode — so there is no single large response; the client reads until it sees Done. That is what makes searching a huge tree work incrementally.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل النطاق من baseObject لـ wholeSubtree وشوف عدد النتائج بيتغيّر. بعد كده بدّل الفلتر من (uid=ahmed) لـ (objectClass=person) وشوف البايتات: 0xA3 للمساواة و0x87 لـ present.',
    en: '<b>Try this:</b> change the scope from baseObject to wholeSubtree and watch the result count change. Then switch the filter from (uid=ahmed) to (objectClass=person) and read the bytes: 0xA3 for equality and 0x87 for present.'
  },
  rfcLabel: 'RFC 4511 §4.5.1',
  sourceLabel: 'RFC 4511 §4.5.1 (SearchRequest), §4.5.1.7 (filter), §4.5.2 (entries and done), RFC 4515 (filter string form)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4511.html#section-4.5.1',

  init: function (api) {
    var st = { scope: 2, filter: 'eq' };

    var wireBody = api.card('wire', { ar: 'SearchRequest على السلك', en: 'The SearchRequest on the wire' }, 'RFC 4511 §4.5.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'النتائج', en: 'The results' }, 'RFC 4511 §4.5.2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'DN', en: 'DN' }, { ar: 'uid', en: 'uid' }, { ar: 'cn', en: 'cn' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mScope = api.metric({ label: { ar: 'النطاق', en: 'Scope' } });
    var mCount = api.metric({ label: { ar: 'نتائج', en: 'Results' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mFilter = api.metric({ label: { ar: 'الفلتر', en: 'Filter' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'النطاق', en: 'Scope' }, value: '2',
      options: [{ value: '0', label: { ar: 'base', en: 'base' } },
                { value: '1', label: { ar: 'one level', en: 'one level' } },
                { value: '2', label: { ar: 'subtree', en: 'subtree' } }],
      onchange: function (v) { st.scope = Number(v); build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الفلتر', en: 'Filter' }, value: 'eq',
      options: [{ value: 'eq', label: { ar: '(uid=ahmed)', en: '(uid=ahmed)' } },
                { value: 'present', label: { ar: '(objectClass=*)', en: '(objectClass=*)' } },
                { value: 'and', label: { ar: '(&(objectClass=person)(uid=ahmed))', en: '(&(objectClass=person)(uid=ahmed))' } }],
      onchange: function (v) { st.filter = v; build(); }
    });

    function tlv(tag, body) {
      var len = body.length;
      return [tag].concat(len < 128 ? [len] : [0x81, len], body);
    }
    function str(s) {
      var b = [];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return tlv(0x04, b);
    }
    function integer(v) {
      var b = [];
      if (v === 0) b = [0];
      else { while (v > 0) { b.unshift(v & 255); v = v >> 8; } if (b[0] & 0x80) b.unshift(0); }
      return tlv(0x02, b);
    }

    function filterBytes() {
      if (st.filter === 'eq') return tlv(0xa3, str('uid').concat(str('ahmed')));
      if (st.filter === 'present') return tlv(0x87, (function () { var b = []; 'objectClass'.split('').forEach(function (c) { b.push(c.charCodeAt(0)); }); return b; })());
      return tlv(0xa0, tlv(0xa3, str('objectClass').concat(str('person'))).concat(tlv(0xa3, str('uid').concat(str('ahmed')))));
    }

    function build() {
      var f = filterBytes();
      var body = str('dc=example,dc=com')
        .concat(tlv(0x0a, [st.scope]))        // scope ENUMERATED
        .concat(tlv(0x0a, [0]))               // derefAliases never
        .concat(integer(100))                 // sizeLimit
        .concat(integer(10))                  // timeLimit
        .concat(tlv(0x01, [0]))               // typesOnly false
        .concat(f)
        .concat(tlv(0x30, str('cn').concat(str('uid')))); // attributes
      var op = tlv(0x63, body);
      var msg = tlv(0x30, integer(2).concat(op));

      var offBase = 2 + 3 + 2;
      wire.set({ bytes: msg, fields: [
        { key: 'mid', name: { ar: 'messageID', en: 'messageID' }, bit: 2 * 8, bits: 24,
          meaning: { ar: '٢ — العمليات على نفس الاتصال ليها أرقام مختلفة.', en: '2 — operations on one connection have different numbers.' }, rfc: 'RFC 4511 §4.1.1' },
        { key: 'op', name: { ar: 'protocolOp', en: 'protocolOp' }, bit: 5 * 8, bits: 16,
          meaning: { ar: '0x63 = SearchRequest.', en: '0x63 = SearchRequest.' }, rfc: 'RFC 4511 §4.1.1' },
        { key: 'base', name: { ar: 'baseObject', en: 'baseObject' }, bit: offBase * 8, bits: 20 * 8,
          meaning: { ar: 'dc=example,dc=com — من هنا يبدأ البحث.', en: 'dc=example,dc=com — where the search starts.' }, rfc: 'RFC 4511 §4.5.1.1' },
        { key: 'scope', name: { ar: 'scope', en: 'scope' }, bit: (offBase + 20) * 8, bits: 24,
          meaning: { ar: st.scope === 0 ? '٠ = السجل نفسه بس.' : st.scope === 1 ? '١ = الأبناء المباشرين.' : '٢ = الشجرة كلها تحته.', en: st.scope === 0 ? '0 = that entry only.' : st.scope === 1 ? '1 = immediate children.' : '2 = the whole subtree.' }, rfc: 'RFC 4511 §4.5.1.2' },
        { key: 'limits', name: { ar: 'sizeLimit وtimeLimit', en: 'size and time limits' }, bit: (offBase + 23) * 8, bits: 80,
          meaning: { ar: '١٠٠ نتيجة و١٠ ثواني — السيرفر بيقطع لو زاد.', en: '100 results and 10 seconds — the server stops if either is hit.' }, rfc: 'RFC 4511 §4.5.1.4' },
        { key: 'filter', name: { ar: 'الفلتر', en: 'The filter' }, bit: (msg.length - (f.length + 3 + 2 + 3 + 2 + 3)) * 8, bits: f.length * 8,
          meaning: {
            ar: st.filter === 'eq' ? '0xA3 equalityMatch: uid = ahmed.' : st.filter === 'present' ? '0x87 present: objectClass موجود (أي سجل عنده الفئة دي).' : '0xA0 and: شرطين مع بعض.',
            en: st.filter === 'eq' ? '0xA3 equalityMatch: uid = ahmed.' : st.filter === 'present' ? '0x87 present: objectClass exists (any entry with that class).' : '0xA0 and: two conditions together.'
          }, rfc: 'RFC 4511 §4.5.1.7' },
        { key: 'attrs', name: { ar: 'الأتريبيوت المطلوبة', en: 'Requested attributes' }, bit: (msg.length - 12) * 8, bits: 12 * 8,
          meaning: { ar: 'cn وuid بس — طلب أتريبيوت محدد بيقلّل حجم الرد.', en: 'Only cn and uid — asking for specific attributes keeps replies small.' }, rfc: 'RFC 4511 §4.5.1.8' }
      ], bitWords: 4,
        title: { ar: 'SearchRequest — ' + msg.length + ' بايت', en: 'SearchRequest — ' + msg.length + ' bytes' } });

      var all = [
        { dn: 'uid=ahmed,dc=example,dc=com', uid: 'ahmed', cn: 'Ahmed Salem' },
        { dn: 'uid=sara,dc=example,dc=com', uid: 'sara', cn: 'Sara Ali' }
      ];
      var rows;
      if (st.scope === 0) rows = [];
      else if (st.filter === 'eq') rows = [all[0]];
      else if (st.filter === 'present') rows = all;
      else rows = [all[0]];
      tbl.set(rows.map(function (r, i) { return { cells: [r.dn, r.uid, r.cn], on: i === 0 }; }));
      if (!rows.length) tbl.set([{ cells: [api.t('مفيش — baseObject بترجّع السجل نفسه بس', 'none — baseObject returns only the entry itself'), '—', '—'] }]);

      mScope.set(st.scope === 0 ? 'base' : st.scope === 1 ? 'one' : 'subtree');
      mCount.set(String(rows.length));
      mSize.set(String(msg.length));
      mFilter.set(st.filter === 'eq' ? '(uid=ahmed)' : st.filter === 'present' ? '(objectClass=*)' : '(&…)');
      log.clear();
      log.add(api.t('SearchRequest · scope ' + st.scope + ' · ' + msg.length + ' بايت', 'SearchRequest · scope ' + st.scope + ' · ' + msg.length + ' bytes'), 'send');
      log.add(api.t('الرد: ' + rows.length + ' × SearchResultEntry ثم SearchResultDone (resultCode 0)', 'Reply: ' + rows.length + ' × SearchResultEntry then SearchResultDone (resultCode 0)'), 'recv');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> LDAP بيدوّر في شجرة: النطاق بيحدد الفرع، والفلتر بيحدد السجلات، والأتريبيوت المطلوبة بتحدد حجم الرد. والرد بييجي على دفعات + Done — فمفيش "استعلام" واحد بيرجّع كل حاجة في رسالة.',
      '<b>Takeaway:</b> LDAP searches a tree: the scope picks the branch, the filter picks the records, and the requested attributes decide the reply size. The reply arrives in pieces plus a Done — there is no single “query” that returns everything in one message.'));
  }
});
