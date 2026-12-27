// ==========================================================================
// مختبر البروتوكولات — المحرّك (٤): قوالب الحقول المشتركة
// نفس الهيدر بيتكرر في محطات كتير (TCP في ١٠ محطات، IPv4 في كل محطة تقريبًا).
// القوالب هنا بتوصّف مواضع البتات ومعنى كل حقل مرة واحدة، والمحطة تمرّر
// القيم في البايتات نفسها — فالشرح مايتكررش والخطأ مايتكررش.
// كل موضع بت هنا مأخوذ من الـ RFC المذكور مع الحقل.
// ==========================================================================
(function () {
  'use strict';
  var LAB = window.LAB;

  function F(key, ar, en, bit, bits, meanAr, meanEn, rfc) {
    return { key: key, name: { ar: ar, en: en }, bit: bit, bits: bits, meaning: { ar: meanAr, en: meanEn }, rfc: rfc };
  }

  LAB.f = {
    // هيدر TCP — RFC 9293 §3.1. المواضع من بداية هيدر TCP.
    tcp: function (opt) {
      opt = opt || {};
      var list = [
        F('sport', 'منفذ المصدر', 'Source port', 0, 16,
          'منفذ الطرف المُرسِل. النواة بتختاره من النطاق المؤقت (عادة 32768–60999 في لينكس) لو الاتصال صادر.',
          'Sender port. The kernel picks it from the ephemeral range, typically 32768–60999 on Linux, for an outbound connection.',
          'RFC 9293 §3.1'),
        F('dport', 'منفذ الوجهة', 'Destination port', 16, 16,
          'منفذ الخدمة عند الطرف الآخر: 443 لـ HTTPS، 22 لـ SSH، 53 لـ DNS.',
          'Service port at the far end: 443 for HTTPS, 22 for SSH, 53 for DNS.', 'RFC 9293 §3.1'),
        F('seq', 'رقم التسلسل', 'Sequence number', 32, 32,
          'رقم أول بايت في هذه القطعة داخل تدفّق البيانات. أول SYN بيحمل الرقم الابتدائي ISN، وأول بايت بيانات بعد كده = ISN+1.',
          'Sequence number of the first data byte in this segment. The first SYN carries the initial sequence number (ISN); the first data byte after that is ISN+1.',
          'RFC 9293 §3.1, §3.4'),
        F('ack', 'رقم الإقرار', 'Acknowledgment number', 64, 32,
          'الرقم اللي المُرسِل بيقول فيه: «استلمت كل حاجة قبله، وده اللي مستنيه». معناه صحيح فقط لما علم ACK يكون مفعّل.',
          'Says: everything before this number arrived, this is what I expect next. Meaningful only when the ACK flag is set.',
          'RFC 9293 §3.1'),
        F('doff', 'طول الهيدر', 'Data offset', 96, 4,
          'عدد كلمات ٣٢ بت في هيدر TCP. ٥ = ٢٠ بايت بدون خيارات، و٨ = ٣٢ بايت مع خيارات.',
          'Header length in 32-bit words. 5 = 20 bytes with no options; 8 = 32 bytes with options.', 'RFC 9293 §3.1'),
        F('res', 'محجوز', 'Reserved', 100, 3,
          'ثلاث بتات محجوزة، لازم تتبعت صفر. البتة الرابعة (NS) كانت لتخفيت ECN وأُلغيت.',
          'Three reserved bits, sent as zero. The fourth bit (NS) was for ECN nonce and is deprecated.', 'RFC 9293 §3.1'),
        F('ns', 'NS', 'NS', 103, 1,
          'بتة ECN-nonce القديمة (RFC 3540)، أُلغيت وما بتُستخدمش. لازم صفر.',
          'The old ECN-nonce bit (RFC 3540), deprecated and unused. Sent as zero.', 'RFC 9293 §3.1'),
        F('cwr', 'CWR', 'CWR', 104, 1,
          'Congestion Window Reduced: المُرسِل قلّل نافذة الازدحام بعد ما استلم ECE.',
          'Congestion Window Reduced: the sender shrank its congestion window after an ECE.', 'RFC 3168 §6.1'),
        F('ece', 'ECE', 'ECE', 105, 1,
          'ECN-Echo: الشبكة فيها ازدحام. في SYN بيقول إن الطرف بيدعم ECN.',
          'ECN-Echo: the path is congested. In SYN it says the endpoint supports ECN.', 'RFC 3168 §6.1'),
        F('urg', 'URG', 'URG', 106, 1,
          'مؤشر الاستعجال صالح: فيه بيانات مستعجلة في مؤشر الاستعجال.',
          'Urgent pointer is valid: urgent data sits at the urgent pointer.', 'RFC 9293 §3.1'),
        F('ackf', 'ACK', 'ACK', 107, 1,
          'رقم الإقرار صالح. مفعّل في كل القطع بعد المصافحة.',
          'The acknowledgment number is valid. Set on every segment after the handshake.', 'RFC 9293 §3.1'),
        F('psh', 'PSH', 'PSH', 108, 1,
          'اطلب من المستقبِل يسلّم البيانات للتطبيق فورًا بدل ما يستنى امتلاء المخزن.',
          'Ask the receiver to hand the data to the application now instead of buffering it.', 'RFC 9293 §3.1'),
        F('rst', 'RST', 'RST', 109, 1,
          'إعادة ضبط الاتصال فورًا. الرقم التسلسلي في القطعة بيحدد هل الطرف التاني يقبلها ولا يعتبرها هجوم.',
          'Reset the connection now. The sequence number decides whether the peer accepts it or treats it as an attack.', 'RFC 9293 §3.5.2'),
        F('syn', 'SYN', 'SYN', 110, 1,
          'بداية الاتصال ومزامنة أرقام التسلسل. بيستهلك رقم تسلسل واحد.',
          'Open the connection and synchronise sequence numbers. Consumes one sequence number.', 'RFC 9293 §3.5'),
        F('fin', 'FIN', 'FIN', 111, 1,
          'انتهت بيانات المُرسِل. بيستهلك رقم تسلسل واحد كذلك.',
          'The sender has no more data. Also consumes one sequence number.', 'RFC 9293 §3.5'),
        F('win', 'النافذة', 'Window', 112, 16,
          'عدد البايتات اللي المُرسِل مستعد يستقبلها من غير إقرار. النافذة صفر معناها «وقّف» — وده التحكم في التدفّق.',
          'Bytes the sender is willing to accept without further acknowledgment. Zero means stop; that is flow control.', 'RFC 9293 §3.1, §3.8.6'),
        F('csum', 'المجموع الاختباري', 'Checksum', 128, 16,
          'مجموع اختباري على الهيدر والبيانات + هيدر زائف فيه عناوين IP. غلط واحد = القطعة تُرمى بصمت.',
          'Checksum over header and data plus a pseudo-header with the IP addresses. One bit wrong and the segment is dropped silently.', 'RFC 9293 §3.1, §3.10.1'),
        F('urp', 'مؤشر الاستعجال', 'Urgent pointer', 144, 16,
          'إزاحة آخر بايت مستعجل عن رقم التسلسل. صالح فقط لو URG مفعّل.',
          'Offset of the last urgent byte from the sequence number. Valid only with URG set.', 'RFC 9293 §3.1')
      ];
      if (opt.options !== false) {
        list.push(F('opt', 'الخيارات', 'Options', 160, opt.optBits || 96,
          'خيارات المصافحة: MSS (نوع ٢) أكبر حجم قطعة، SACK-permitted (٤)، Window Scale (٣)، Timestamps (٨). الهيدر لازم يكون مضاعف ٤ بايت بحشو NOP/END.',
          'Handshake options: MSS (kind 2), SACK-permitted (4), Window Scale (3), Timestamps (8). The header must stay a multiple of 4 bytes, padded with NOP/END.',
          'RFC 9293 §3.1; RFC 7323 §2'));
      }
      if (opt.extra) list = list.concat(opt.extra);
      return list;
    },

    // هيدر IPv4 — RFC 791 §3.1. المواضع من بداية هيدر IP.
    ipv4: function () {
      return [
        F('ver', 'الإصدار', 'Version', 0, 4, '٤ لـ IPv4.', '4 for IPv4.', 'RFC 791 §3.1'),
        F('ihl', 'طول الهيدر', 'IHL', 4, 4, 'طول الهيدر بكلمات ٣٢ بت: ٥ = ٢٠ بايت بدون خيارات.', 'Header length in 32-bit words: 5 = 20 bytes, no options.', 'RFC 791 §3.1'),
        F('dscp', 'DSCP', 'DSCP', 8, 6, 'فئة الخدمة (Differentiated Services): ٤٦ = EF للصوت، ٠ = best effort.', 'Service class: 46 = EF for voice, 0 = best effort.', 'RFC 2474 §3'),
        F('ecn', 'ECN', 'ECN', 14, 2, 'إشارة الازدحام: ٠ لا يدعم، ١ و٢ الطرف بيدعم، ٣ الشبكة بتقول ازدحام.', 'Congestion signal: 0 not capable, 1 and 2 capable, 3 congestion experienced.', 'RFC 3168 §5'),
        F('tlen', 'الطول الكلي', 'Total length', 16, 16, 'طول الرزمة كاملة (هيدر + بيانات) بالبايت. أقصى قيمة ٦٥٥٣٥.', 'Whole packet length in bytes, header plus data. Maximum 65535.', 'RFC 791 §3.1'),
        F('id', 'المُعرِّف', 'Identification', 32, 16, 'معرّف الرزمة الأصلية، يُستخدم في التجزئة وإعادة التجميع.', 'Identifies the original datagram for fragmentation and reassembly.', 'RFC 791 §3.1'),
        F('flags', 'الأعلام', 'Flags', 48, 3, 'DF = متجزّأش، MF = فيه أجزاء بعده.', 'DF = do not fragment, MF = more fragments follow.', 'RFC 791 §3.1'),
        F('frag', 'إزاحة التجزئة', 'Fragment offset', 51, 13, 'موضع هذه القطعة في الرزمة الأصلية بوحدات ٨ بايت.', 'Position of this fragment in the original datagram in 8-byte units.', 'RFC 791 §3.1'),
        F('ttl', 'مدة الحياة', 'TTL', 64, 8, 'يقل بمقدار ١ عند كل راوتر؛ لو وصل صفر تُرمى الرزمة ويتبعت ICMP Time Exceeded. عمليًا هو حد القفزات.', 'Decremented by one at every router; at zero the packet is dropped and ICMP Time Exceeded is sent. In practice a hop limit.', 'RFC 791 §3.1'),
        F('proto', 'البروتوكول', 'Protocol', 72, 8, '٦ = TCP، ١٧ = UDP، ١ = ICMP، ٥٠ = ESP، ٥١ = AH.', '6 = TCP, 17 = UDP, 1 = ICMP, 50 = ESP, 51 = AH.', 'RFC 791 §3.1'),
        F('hcsum', 'مجموع الهيدر', 'Header checksum', 80, 16, 'مجموع اختباري للهيدر فقط، بيتحسب من جديد عند كل راوتر لأن TTL بيتغيّر.', 'Checksum of the header only, recomputed at every router because TTL changes.', 'RFC 791 §3.1'),
        F('src', 'المصدر', 'Source address', 96, 32, 'عنوان IPv4 للمُرسِل.', 'IPv4 address of the sender.', 'RFC 791 §3.1'),
        F('dst', 'الوجهة', 'Destination address', 128, 32, 'عنوان IPv4 للمستقبِل.', 'IPv4 address of the receiver.', 'RFC 791 §3.1')
      ];
    },

    // هيدر UDP — RFC 768. ثمانية بايتات فقط.
    udp: function () {
      return [
        F('sport', 'منفذ المصدر', 'Source port', 0, 16, 'منفذ المُرسِل. ممكن يكون صفر لو الرد مش مطلوب.', 'Sender port. May be zero when no reply is expected.', 'RFC 768'),
        F('dport', 'منفذ الوجهة', 'Destination port', 16, 16, 'منفذ المستقبِل.', 'Receiver port.', 'RFC 768'),
        F('len', 'الطول', 'Length', 32, 16, 'طول الرسم البياني كامل (هيدر + بيانات) بالبايت، ٨ على الأقل.', 'Length of the whole datagram in bytes, at least 8.', 'RFC 768'),
        F('csum', 'المجموع الاختباري', 'Checksum', 48, 16, 'مجموع على الهيدر والبيانات والهيدر الزائف. في IPv4 صفر معناها «مش محسوب»، وفي IPv6 إلزامي.', 'Checksum over header, data and pseudo-header. Zero means not computed in IPv4; mandatory in IPv6.', 'RFC 768; RFC 8200 §8.1')
      ];
    },

    // هيدر Ethernet II — IEEE 802.3 §3.2 (حقول MAC) + RFC 894 للتغليف.
    eth: function () {
      return [
        F('dst', 'عنوان الوجهة', 'Destination MAC', 0, 48, 'عنوان MAC للمستقبِل. FF:FF:FF:FF:FF:FF = بثّ لكل الأجهزة في الشبكة المحلية.', 'Receiver MAC. FF:FF:FF:FF:FF:FF broadcasts to every station on the LAN.', 'IEEE 802.3 §3.2.4'),
        F('src', 'عنوان المصدر', 'Source MAC', 48, 48, 'عنوان MAC للمُرسِل.', 'Sender MAC.', 'IEEE 802.3 §3.2.5'),
        F('type', 'النوع', 'EtherType', 96, 16, '0x0800 = IPv4، 0x86DD = IPv6، 0x0806 = ARP، 0x8100 = VLAN.', '0x0800 = IPv4, 0x86DD = IPv6, 0x0806 = ARP, 0x8100 = VLAN.', 'IEEE 802.3 §3.2.6')
      ];
    },

    // هيدر IPv6 — RFC 8200 §3.
    ipv6: function () {
      return [
        F('ver', 'الإصدار', 'Version', 0, 4, '٦ لـ IPv6.', '6 for IPv6.', 'RFC 8200 §3'),
        F('tc', 'فئة الحركة', 'Traffic class', 4, 8, 'نفس دور DSCP/ECN في IPv4.', 'Same role as DSCP/ECN in IPv4.', 'RFC 8200 §3'),
        F('flow', 'التدفّق', 'Flow label', 12, 20, 'وسم لتدفّق واحد يخلي الراوترات تعامله بنفس الطريقة.', 'Labels one flow so routers treat it consistently.', 'RFC 8200 §3'),
        F('plen', 'طول الحمولة', 'Payload length', 32, 16, 'طول كل اللي بعد الهيدر الأساسي، بما فيه الهيدرات الإضافية.', 'Length of everything after the base header, extension headers included.', 'RFC 8200 §3'),
        F('nh', 'الهيدر التالي', 'Next header', 48, 8, 'نوع اللي بعد الهيدر: ٦ = TCP، ١٧ = UDP، ٥٨ = ICMPv6، ٤٣ = Routing، ٥٠ = ESP.', 'Type of what follows: 6 = TCP, 17 = UDP, 58 = ICMPv6, 43 = Routing, 50 = ESP.', 'RFC 8200 §4'),
        F('hlim', 'حد القفزات', 'Hop limit', 56, 8, 'زي TTL بالظبط: يقل عند كل راوتر.', 'Exactly like TTL: decremented at every router.', 'RFC 8200 §3'),
        F('src', 'المصدر', 'Source address', 64, 128, 'عنوان ١٢٨ بت للمُرسِل.', '128-bit sender address.', 'RFC 8200 §3'),
        F('dst', 'الوجهة', 'Destination address', 192, 128, 'عنوان ١٢٨ بت للمستقبِل.', '128-bit receiver address.', 'RFC 8200 §3')
      ];
    }
  };
})();
