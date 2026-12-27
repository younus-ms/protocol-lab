// ==========================================================================
// مختبر البروتوكولات — المحرّك (٥): بناء الرسائل والمجاميع الاختبارية
// الرسالة اللي بتظهر على الشاشة بتُبنى هنا بايت بايت من الحقول نفسها،
// والمجموع الاختباري بيتحسب بالخوارزمية الحقيقية (ones' complement sum)
// على الهيدر الزائف + الهيدر + البيانات — مش رقم مزوّق للعرض.
// ==========================================================================
(function () {
  'use strict';
  var LAB = window.LAB;

  // جمع متمّم الواحد: المستخدم في IPv4 و TCP و UDP و ICMP.
  LAB.onesSum = function (bytes) {
    var sum = 0;
    for (var i = 0; i < bytes.length; i += 2) {
      var w = (bytes[i] << 8) + (i + 1 < bytes.length ? bytes[i + 1] : 0);
      sum += w;
      if (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
    }
    return sum;
  };
  LAB.checksum = function (bytes) {
    var s = LAB.onesSum(bytes);
    return (~s) & 0xffff;
  };
  // الهيدر الزائف لـ TCP/UDP على IPv4 — RFC 9293 §3.1 / RFC 768.
  LAB.pseudo4 = function (src, dst, proto, len) {
    var b = [];
    b.push((src >> 24) & 255, (src >> 16) & 255, (src >> 8) & 255, src & 255);
    b.push((dst >> 24) & 255, (dst >> 16) & 255, (dst >> 8) & 255, dst & 255);
    b.push(0, proto, (len >> 8) & 255, len & 255);
    return b;
  };
  // الهيدر الزائف لـ IPv6 — RFC 8200 §8.1: ٤٠ بايت (عنوانين ١٦ بايت + طول + صفر + التالي).
  LAB.pseudo6 = function (srcBytes, dstBytes, proto, len) {
    return srcBytes.concat(dstBytes, [(len >> 24) & 255, (len >> 16) & 255, (len >> 8) & 255, len & 255, 0, 0, 0, proto]);
  };

  function u16(v) { return [(v >> 8) & 255, v & 255]; }
  function u32(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }
  LAB.u16 = u16; LAB.u32 = u32;

  // هيدر TCP + خيارات + بيانات. كل حقل بيتحط في موضعه بالظبط زي RFC 9293 §3.1.
  // o.flags: {cwr,ece,urg,ack,psh,rst,syn,fin} — أي علم مش مذكور = صفر.
  LAB.buildTcp = function (o) {
    o = o || {};
    var fl = o.flags || {};
    var optBytes = o.options || [];
    var data = o.data || [];
    var doffWords = 5 + Math.ceil(optBytes.length / 4);
    var hdr = [];
    hdr = hdr.concat(u16(o.sport || 0), u16(o.dport || 0), u32(o.seq >>> 0), u32((o.ack || 0) >>> 0));
    // بايت ١٢: طول الهيدر (٤ بت) + ٣ بت محجوزة + NS
    hdr.push(((doffWords & 15) << 4) | 0);
    // بايت ١٣: الأعلام الثمانية بالترتيب CWR ECE URG ACK PSH RST SYN FIN
    var f = 0;
    if (fl.cwr) f |= 0x80;
    if (fl.ece) f |= 0x40;
    if (fl.urg) f |= 0x20;
    if (fl.ack) f |= 0x10;
    if (fl.psh) f |= 0x08;
    if (fl.rst) f |= 0x04;
    if (fl.syn) f |= 0x02;
    if (fl.fin) f |= 0x01;
    hdr.push(f);
    hdr = hdr.concat(u16(o.win == null ? 65535 : o.win), u16(0), u16(o.urgPtr || 0));
    // حشو الخيارات بـ NOP حتى تبقى مضاعف ٤ بايت
    var opt = optBytes.slice();
    while (opt.length % 4 !== 0) opt.push(1);
    var seg = hdr.concat(opt, data);
    var csum = o.csum;
    if (csum == null) {
      var pseudo = LAB.pseudo4(o.srcIP || 0, o.dstIP || 0, 6, seg.length);
      csum = LAB.checksum(pseudo.concat(seg));
    }
    seg[16] = (csum >> 8) & 255;
    seg[17] = csum & 255;
    return seg;
  };

  // هيدر UDP — RFC 768.
  LAB.buildUdp = function (o) {
    o = o || {};
    var data = o.data || [];
    var len = 8 + data.length;
    var seg = u16(o.sport || 0).concat(u16(o.dport || 0), u16(len), [0, 0], data);
    var csum = o.csum;
    if (csum == null) {
      var pseudo = LAB.pseudo4(o.srcIP || 0, o.dstIP || 0, 17, len);
      csum = LAB.checksum(pseudo.concat(seg));
      if (csum === 0) csum = 0xffff; // صفر محفوظة لـ«بدون مجموع» — RFC 768
    }
    seg[6] = (csum >> 8) & 255;
    seg[7] = csum & 255;
    return seg;
  };

  // هيدر IPv4 — RFC 791 §3.1.
  LAB.buildIpv4 = function (o) {
    o = o || {};
    var payload = o.payload || [];
    var hdr = [0x45, o.dscp == null ? 0 : (o.dscp << 2) | (o.ecn || 0)];
    hdr = hdr.concat(u16(20 + payload.length), u16(o.id || 0), u16(o.frag || 0x4000),
      [o.ttl == null ? 64 : o.ttl, o.proto || 6], u16(0));
    hdr = hdr.concat(u32(o.src || 0), u32(o.dst || 0));
    var csum = LAB.checksum(hdr);
    hdr[10] = (csum >> 8) & 255; hdr[11] = csum & 255;
    return hdr.concat(payload);
  };

  // هيدر Ethernet II + الحمولة.
  LAB.buildEth = function (o) {
    o = o || {};
    return (o.dst || [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).concat(o.src || [0, 0, 0, 0, 0, 0], u16(o.ethertype || 0x0800), o.payload || []);
  };

  // خيارات TCP الجاهزة — كل واحد بالبنية اللي في الـ RFC.
  LAB.tcpOpts = {
    mss: function (v) { return [2, 4].concat(u16(v == null ? 1460 : v)); },              // RFC 9293 §3.1
    sackPermitted: function () { return [4, 2]; },                                      // RFC 2018 §2
    windowScale: function (shift) { return [3, 3, shift == null ? 7 : shift]; },        // RFC 7323 §2.3
    timestamp: function (tsval, tsecr) { return [8, 10].concat(u32(tsval >>> 0), u32((tsecr || 0) >>> 0)); }, // RFC 7323 §3.2
    sack: function (blocks) {                                                            // RFC 2018 §3
      var b = [5, 2 + 8 * blocks.length];
      blocks.forEach(function (bl) { b = b.concat(u32(bl[0] >>> 0), u32(bl[1] >>> 0)); });
      return b;
    }
  };

  // أسماء الأعلام كنص مختصر للعرض في الجدول: "SYN, ACK"
  LAB.flagNames = function (flags) {
    var order = [['cwr', 'CWR'], ['ece', 'ECE'], ['urg', 'URG'], ['ack', 'ACK'], ['psh', 'PSH'], ['rst', 'RST'], ['syn', 'SYN'], ['fin', 'FIN']];
    var out = [];
    order.forEach(function (p) { if (flags[p[0]]) out.push(p[1]); });
    return out.join(', ') || '—';
  };

  // نص ست عشري للبايتات (للتحقق والتشخيص في الـ console).
  LAB.hexdump = function (bytes) {
    return bytes.map(function (b) { return LAB.hx(b); }).join(' ');
  };
})();
