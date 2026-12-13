import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:fl_clash/common/constant.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';

typedef OutboundProbeFn =
    Future<OutboundIpResult> Function(
      String proxyName,
      List<String> urls,
      int timeoutMs,
    );

class ActiveNodeSelection {
  const ActiveNodeSelection({
    required this.mode,
    this.entryGroup,
    this.selectedGroup,
    this.leafGroup,
    this.node,
    this.chain = const [],
    this.viaSubGroup = false,
  });

  final Mode mode;
  final String? entryGroup;
  final String? selectedGroup;
  final String? leafGroup;
  final String? node;
  final List<String> chain;
  final bool viaSubGroup;
}

class ProxyChainResult {
  const ProxyChainResult({
    this.chain = const [],
    this.leaf,
    this.leafGroup,
    this.viaSubGroup = false,
    this.cycle = false,
  });

  final List<String> chain;
  final String? leaf;
  final String? leafGroup;
  final bool viaSubGroup;
  final bool cycle;
}

class IpCheckSourceMeta {
  const IpCheckSourceMeta({
    required this.id,
    required this.label,
    required this.desc,
    this.isRisk = true,
    this.defaultEnabled = true,
    this.requiresKey,
  });

  final String id;
  final String label;
  final String desc;
  final bool isRisk;
  final bool defaultEnabled;
  final String? requiresKey;
}

class IpCheckSourceResult {
  const IpCheckSourceResult({
    required this.id,
    required this.label,
    required this.desc,
    required this.ok,
    this.risk,
    this.flags = const {},
    this.note,
    this.error,
    this.ms = 0,
  });

  final String id;
  final String label;
  final String desc;
  final bool ok;
  final int? risk;
  final Map<String, String> flags;
  final String? note;
  final String? error;
  final int ms;
}

class IpCheckNodeResult {
  const IpCheckNodeResult({
    required this.ok,
    required this.node,
    required this.group,
    this.ip,
    this.country,
    this.countryCode,
    this.region,
    this.city,
    this.isp,
    this.asn,
    this.sources = const [],
    this.cached = false,
    this.error,
    this.checkedAt,
  });

  final bool ok;
  final String node;
  final String group;
  final String? ip;
  final String? country;
  final String? countryCode;
  final String? region;
  final String? city;
  final String? isp;
  final String? asn;
  final List<IpCheckSourceResult> sources;
  final bool cached;
  final String? error;
  final DateTime? checkedAt;
}

const ipCheckSources = <IpCheckSourceMeta>[
  IpCheckSourceMeta(
    id: 'ippure',
    label: 'IPPure',
    desc: '纯净度·原生/广播·住宅/机房（云机房易弹CF盾）',
    defaultEnabled: true,
  ),
  IpCheckSourceMeta(
    id: 'ripestat',
    label: 'RIPEstat',
    desc: '官方WHOIS·原生/广播IP判定（免Key无盾）',
    defaultEnabled: true,
  ),
  IpCheckSourceMeta(
    id: 'abuseipdb',
    label: 'AbuseIPDB',
    desc: '官方滥用库·用途类型（需免费API Key）',
    defaultEnabled: false,
    requiresKey: 'abuseipdb',
  ),
  IpCheckSourceMeta(
    id: 'ipqs',
    label: 'IPQualityScore',
    desc: '官方严格欺诈分·VPN/滥用（需免费API Key）',
    defaultEnabled: false,
    requiresKey: 'ipqs',
  ),
  IpCheckSourceMeta(
    id: 'todetect',
    label: 'ToDetect',
    desc: '质量评分（宽松）',
    defaultEnabled: true,
  ),
  IpCheckSourceMeta(
    id: 'scamalytics',
    label: 'Scamalytics',
    desc: '欺诈分',
    defaultEnabled: true,
  ),
  IpCheckSourceMeta(
    id: 'proxycheck',
    label: 'proxycheck.io',
    desc: '代理判定+风险分',
    defaultEnabled: true,
  ),
  IpCheckSourceMeta(
    id: 'ipregistry',
    label: 'ipregistry',
    desc: 'VPN/代理/Tor 多维标记',
    defaultEnabled: true,
  ),
  IpCheckSourceMeta(
    id: 'ipapicom',
    label: 'ip-api.com',
    desc: '代理/机房标记',
    defaultEnabled: true,
  ),
  IpCheckSourceMeta(
    id: 'ping0',
    label: 'ping0.cc',
    desc: '风控值·共享人数（当前易触发验证码）',
    defaultEnabled: false,
  ),
];

const _euMembers = {
  'AT',
  'BE',
  'BG',
  'CY',
  'CZ',
  'DE',
  'DK',
  'EE',
  'ES',
  'FI',
  'FR',
  'GR',
  'HR',
  'HU',
  'IE',
  'IT',
  'LT',
  'LU',
  'LV',
  'MT',
  'NL',
  'PL',
  'PT',
  'RO',
  'SE',
  'SI',
  'SK',
  'GB',
  'NO',
  'CH',
};

const _builtinSkipNames = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'};

Group? _findGroup(List<Group> groups, String name) {
  for (final g in groups) {
    if (g.name == name) return g;
  }
  return null;
}

List<String> leafMembersOf(List<Group> groups, Group group) {
  final groupNames = {for (final g in groups) g.name};
  return [
    for (final proxy in group.all)
      if (!groupNames.contains(proxy.name)) proxy.name,
  ];
}

List<Group> visibleCheckGroups(List<Group> groups, Mode mode) {
  final nonGlobal = <Group>[];
  Group? globalGroup;
  for (final g in groups) {
    if (g.hidden == true && g.name != GroupName.GLOBAL.name) continue;
    final members = leafMembersOf(groups, g);
    if (members.isEmpty) continue;
    if (g.name == GroupName.GLOBAL.name) {
      globalGroup = g;
    } else {
      nonGlobal.add(g);
    }
  }
  if (mode == Mode.global && globalGroup != null) {
    return [globalGroup, ...nonGlobal];
  }
  if (nonGlobal.isEmpty && globalGroup != null) {
    return [globalGroup];
  }
  return nonGlobal;
}

ProxyChainResult resolveProxyChain(
  List<Group> groups,
  String startName,
  Map<String, String> selectedMap, {
  int maxDepth = 16,
}) {
  final chain = <String>[];
  final visited = <String>{};
  String? curr = startName;
  String? leafGroup;

  while (curr != null && curr.isNotEmpty && chain.length < maxDepth) {
    if (visited.contains(curr)) {
      return ProxyChainResult(
        chain: chain,
        leaf: null,
        leafGroup: leafGroup,
        viaSubGroup: chain.length > 2,
        cycle: true,
      );
    }
    visited.add(curr);
    chain.add(curr);

    final g = _findGroup(groups, curr);
    if (g == null) {
      return ProxyChainResult(
        chain: chain,
        leaf: curr,
        leafGroup: leafGroup,
        viaSubGroup: chain.length > 2,
      );
    }

    leafGroup = curr;
    final next = g.getCurrentSelectedName(selectedMap[curr] ?? '');
    if (next.isEmpty) {
      return ProxyChainResult(
        chain: chain,
        leaf: null,
        leafGroup: leafGroup,
        viaSubGroup: chain.length > 1,
      );
    }
    curr = next;
  }

  return ProxyChainResult(
    chain: chain,
    leaf: null,
    leafGroup: leafGroup,
    viaSubGroup: chain.length > 2,
  );
}

String? pickEntryGroup(
  List<Group> groups,
  Mode mode, {
  String? preferredGroup,
}) {
  if (mode == Mode.direct) return null;
  if (mode == Mode.global) {
    return _findGroup(groups, GroupName.GLOBAL.name) != null
        ? GroupName.GLOBAL.name
        : null;
  }

  final nonGlobal = [
    for (final g in groups)
      if (g.name != GroupName.GLOBAL.name && g.hidden != true) g,
  ];
  final selectors = [
    for (final g in nonGlobal)
      if (g.type == GroupType.Selector) g,
  ];

  // 1. 优先匹配常见主手动选择分组名（兼容 Emoji 前缀如 🚀 节点选择）
  final nameRe = RegExp(r'节点选择|节点列表|proxy|manual|手动', caseSensitive: false);
  for (final g in selectors) {
    if (nameRe.hasMatch(g.name)) return g.name;
  }

  // 2. 其次用当前配置记录的分组
  if (preferredGroup != null &&
      preferredGroup.isNotEmpty &&
      preferredGroup != GroupName.GLOBAL.name &&
      _findGroup(nonGlobal, preferredGroup) != null) {
    return preferredGroup;
  }

  // 3. 成员最多的 Selector
  if (selectors.isNotEmpty) {
    final sorted = List<Group>.of(selectors)
      ..sort((a, b) => b.all.length.compareTo(a.all.length));
    return sorted.first.name;
  }

  if (nonGlobal.isNotEmpty) return nonGlobal.first.name;
  return _findGroup(groups, GroupName.GLOBAL.name)?.name;
}

ActiveNodeSelection resolveActiveSelection(
  List<Group> groups,
  Map<String, String> selectedMap,
  Mode mode, {
  String? preferredGroup,
}) {
  final visible = visibleCheckGroups(groups, mode);
  if (mode == Mode.direct) {
    return ActiveNodeSelection(
      mode: mode,
      selectedGroup: visible.isNotEmpty ? visible.first.name : null,
      node: 'DIRECT',
      chain: const ['DIRECT'],
    );
  }

  final entryGroup = pickEntryGroup(
    groups,
    mode,
    preferredGroup: preferredGroup,
  );
  if (entryGroup == null) {
    return ActiveNodeSelection(
      mode: mode,
      selectedGroup: visible.isNotEmpty ? visible.first.name : null,
    );
  }

  final resolved = resolveProxyChain(groups, entryGroup, selectedMap);
  final visibleByName = {for (final g in visible) g.name: g};

  String? selectedGroup;
  final entryObj = visibleByName[entryGroup];
  final leafObj = resolved.leafGroup != null
      ? visibleByName[resolved.leafGroup!]
      : null;

  if (entryObj != null &&
      (resolved.leaf == null ||
          leafMembersOf(groups, entryObj).contains(resolved.leaf))) {
    selectedGroup = entryObj.name;
  } else if (leafObj != null &&
      (resolved.leaf == null ||
          leafMembersOf(groups, leafObj).contains(resolved.leaf))) {
    selectedGroup = leafObj.name;
  } else if (resolved.leaf != null) {
    Group? owner;
    for (final g in visible) {
      if (g.type == GroupType.Selector &&
          leafMembersOf(groups, g).contains(resolved.leaf)) {
        owner = g;
        break;
      }
    }
    owner ??= visible.cast<Group?>().firstWhere(
      (g) => g != null && leafMembersOf(groups, g).contains(resolved.leaf),
      orElse: () => null,
    );
    selectedGroup =
        owner?.name ??
        entryObj?.name ??
        (visible.isNotEmpty ? visible.first.name : null);
  } else {
    selectedGroup =
        entryObj?.name ?? (visible.isNotEmpty ? visible.first.name : null);
  }

  return ActiveNodeSelection(
    mode: mode,
    entryGroup: entryGroup,
    selectedGroup: selectedGroup,
    leafGroup: resolved.leafGroup,
    node: resolved.leaf,
    chain: resolved.chain,
    viaSubGroup: resolved.viaSubGroup,
  );
}

({int risk, String from})? bestRiskOf(IpCheckNodeResult result) {
  if (!result.ok) return null;
  final risks = [
    for (final s in result.sources)
      if (s.ok && s.risk != null) s,
  ];
  if (risks.isEmpty) return null;
  const order = [
    ('ippure', 'IPPure'),
    ('ipqs', 'IPQS'),
    ('abuseipdb', 'AbuseIPDB'),
    ('ping0', 'ping0'),
    ('scamalytics', 'Scamalytics'),
    ('todetect', 'ToDetect'),
    ('proxycheck', 'proxycheck'),
  ];
  for (final (id, label) in order) {
    for (final s in risks) {
      if (s.id == id) return (risk: s.risk!, from: label);
    }
  }
  return (risk: risks.first.risk!, from: risks.first.label);
}

bool isCloudflareChallengeBody(int? statusCode, String body) {
  if (statusCode == HttpStatus.forbidden &&
      RegExp(
        r'Just a moment|challenges\.cloudflare\.com',
        caseSensitive: false,
      ).hasMatch(body)) {
    return true;
  }
  return false;
}

IpCheckSourceResult? parseIppureJson(
  Map<String, dynamic> j, {
  String? expectedIp,
  int ms = 0,
}) {
  final ip = j['ip'];
  if (ip is! String || ip.isEmpty) return null;
  final rawScore = j['fraudScore'];
  final risk = rawScore is num ? rawScore.round() : null;
  final isBroadcast = j['isBroadcast'];
  final isResidential = j['isResidential'];
  final org = j['asOrganization'];

  final flags = <String, String>{
    '原生/广播': isBroadcast == true
        ? '广播 IP'
        : (isBroadcast == false ? '原生 IP' : '-'),
    'IP类型': isResidential == true
        ? '住宅/家宽'
        : (isResidential == false ? '机房/非住宅' : '-'),
  };
  if (org is String && org.isNotEmpty) flags['组织'] = org;
  if (expectedIp != null && expectedIp.isNotEmpty && ip != expectedIp) {
    flags['实测IP'] = ip;
  }

  var note = '已检测';
  if (risk != null) {
    note = risk < 25
        ? '低风险'
        : risk < 50
        ? '中低风险'
        : risk < 75
        ? '中高风险'
        : '高风险';
  }
  if (expectedIp != null && expectedIp.isNotEmpty && ip != expectedIp) {
    note = '$note（与查询 IP 不同，可能为多出口或分流）';
  }
  return IpCheckSourceResult(
    id: 'ippure',
    label: 'IPPure',
    desc: '纯净度·原生/广播·住宅/机房',
    ok: true,
    risk: risk,
    flags: flags,
    note: note,
    ms: ms,
  );
}

IpCheckSourceResult? parseRipestatJson(
  Map<String, dynamic> j, {
  String? actualCountryCode,
  int ms = 0,
}) {
  final data = j['data'];
  if (data is! Map<String, dynamic>) return null;
  final records = data['records'];
  if (records is! List || records.isEmpty) return null;

  String? findVal(RegExp keyRe) {
    for (final group in records) {
      if (group is! List) continue;
      for (final item in group) {
        if (item is! Map) continue;
        final k = item['key']?.toString() ?? '';
        final v = item['value']?.toString().trim() ?? '';
        if (keyRe.hasMatch(k) && v.isNotEmpty) return v;
      }
    }
    return null;
  }

  final regCountry = findVal(RegExp(r'^country$', caseSensitive: false))
      ?.toUpperCase();
  final netName = findVal(RegExp(r'^netname$', caseSensitive: false));
  final authorities = data['authorities'];
  final rir = (authorities is List && authorities.isNotEmpty)
      ? authorities.first.toString().toUpperCase()
      : null;
  final actual = actualCountryCode?.toUpperCase();

  var nativeType = '-';
  var note = 'WHOIS 注册归属';
  if (regCountry != null && actual != null && actual.isNotEmpty) {
    if (regCountry == actual) {
      nativeType = '原生 IP';
      note = '注册地 $regCountry 与落地一致';
    } else if (regCountry == 'EU' && _euMembers.contains(actual)) {
      nativeType = '原生 IP';
      note = '欧洲区注册 ($regCountry) 落地 $actual';
    } else {
      nativeType = '广播 IP';
      note = '注册地 $regCountry ≠ 落地 $actual';
    }
  } else if (regCountry != null) {
    note = 'WHOIS 注册地 $regCountry';
  }

  final flags = <String, String>{'原生/广播': nativeType};
  if (regCountry != null) flags['注册地'] = regCountry;
  if (rir != null && rir.isNotEmpty) flags['RIR'] = rir;
  if (netName != null && netName.isNotEmpty) flags['网段'] = netName;

  return IpCheckSourceResult(
    id: 'ripestat',
    label: 'RIPEstat',
    desc: '官方WHOIS·原生/广播IP判定',
    ok: true,
    flags: flags,
    note: note,
    ms: ms,
  );
}

IpCheckSourceResult? parseAbuseipdbJson(
  Map<String, dynamic> j, {
  int ms = 0,
}) {
  final d = j['data'];
  if (d is! Map<String, dynamic>) return null;
  final raw = d['abuseConfidenceScore'];
  if (raw is! num) return null;
  final v = raw.round();
  final usage = (d['usageType'] as String?) ?? '-';
  final isHosting = RegExp(
    r'data center|hosting|transit',
    caseSensitive: false,
  ).hasMatch(usage);
  final isRes = RegExp(
    r'fixed line|residential|mobile',
    caseSensitive: false,
  ).hasMatch(usage);

  final flags = <String, String>{
    '滥用分': '$v%',
    '举报数': '${d['totalReports'] ?? 0}',
    '用途': usage,
  };
  if (d['isTor'] == true) flags['Tor'] = '是';
  if (isHosting) {
    flags['IP类型'] = '机房/非住宅';
  } else if (isRes) {
    flags['IP类型'] = '住宅/家宽';
  }

  return IpCheckSourceResult(
    id: 'abuseipdb',
    label: 'AbuseIPDB',
    desc: '官方滥用库·用途类型',
    ok: true,
    risk: v,
    flags: flags,
    note: v == 0
        ? '无滥用记录'
        : v < 25
        ? '低风险'
        : v < 50
        ? '中风险'
        : '高风险',
    ms: ms,
  );
}

IpCheckSourceResult? parseIpqsJson(Map<String, dynamic> j, {int ms = 0}) {
  if (j['success'] != true || j['fraud_score'] is! num) return null;
  final v = (j['fraud_score'] as num).round();
  final flags = <String, String>{
    '代理': j['proxy'] == true ? '是' : '否',
    'VPN': (j['vpn'] == true || j['active_vpn'] == true) ? '是' : '否',
    'Tor': j['tor'] == true ? '是' : '否',
    '滥用': j['recent_abuse'] == true ? '是' : '否',
  };
  if (j['bot_status'] == true) flags['Bot'] = '是';
  if (j['mobile'] == true) flags['移动'] = '是';
  return IpCheckSourceResult(
    id: 'ipqs',
    label: 'IPQualityScore',
    desc: '官方严格欺诈分·VPN/滥用',
    ok: true,
    risk: v,
    flags: flags,
    note: v < 25
        ? '低风险'
        : v < 75
        ? '中风险'
        : '高风险',
    ms: ms,
  );
}

IpCheckSourceResult? parseTodetectJson(Map<String, dynamic> j, {int ms = 0}) {
  if (j['Success'] != true || j['ResData'] == null) return null;
  final v = int.tryParse(j['ResData'].toString());
  if (v == null) return null;
  return IpCheckSourceResult(
    id: 'todetect',
    label: 'ToDetect',
    desc: '质量评分（宽松）',
    ok: true,
    risk: v,
    flags: {'质量评分': '$v%'},
    note: v < 25
        ? '极度纯净'
        : v < 50
        ? '中性'
        : v < 76
        ? '高风险'
        : '极度风险',
    ms: ms,
  );
}

IpCheckSourceResult? parseScamalyticsHtml(String html, {int ms = 0}) {
  final m = RegExp(
    r'Fraud Score[^0-9]{0,40}(\d+)',
    caseSensitive: false,
  ).firstMatch(html);
  if (m == null) return null;
  final v = int.tryParse(m.group(1) ?? '');
  if (v == null) return null;
  return IpCheckSourceResult(
    id: 'scamalytics',
    label: 'Scamalytics',
    desc: '欺诈分',
    ok: true,
    risk: v,
    flags: {'欺诈分': '$v'},
    note: v < 25
        ? '低风险'
        : v < 50
        ? '中风险'
        : '高风险',
    ms: ms,
  );
}

IpCheckSourceResult? parseProxycheckJson(
  Map<String, dynamic> j,
  String ip, {
  int ms = 0,
}) {
  final d = j[ip];
  if (d is! Map<String, dynamic>) return null;
  final risk = d['risk'] is num ? (d['risk'] as num).round() : null;
  final isProxy = d['proxy'] == 'yes';
  return IpCheckSourceResult(
    id: 'proxycheck',
    label: 'proxycheck.io',
    desc: '代理判定+风险分',
    ok: true,
    risk: risk,
    flags: {
      '代理': isProxy ? '是' : '否',
      '类型': (d['type'] as String?) ?? '-',
      '风险分': risk != null ? '$risk' : '-',
    },
    note: isProxy ? '检测为代理' : '未检测为代理',
    ms: ms,
  );
}

IpCheckSourceResult? parseIpregistryJson(
  Map<String, dynamic> j, {
  int ms = 0,
}) {
  final s = j['security'];
  if (s is! Map<String, dynamic>) return null;
  final badCount = [
    'is_abuser',
    'is_attacker',
    'is_threat',
    'is_tor',
    'is_proxy',
    'is_vpn',
  ].where((k) => s[k] == true).length;
  return IpCheckSourceResult(
    id: 'ipregistry',
    label: 'ipregistry',
    desc: 'VPN/代理/Tor 多维标记',
    ok: true,
    flags: {
      'VPN': s['is_vpn'] == true ? '是' : '否',
      '代理': s['is_proxy'] == true ? '是' : '否',
      '机房': s['is_cloud_provider'] == true ? '是' : '否',
      'Tor': s['is_tor'] == true ? '是' : '否',
      '滥用': s['is_abuser'] == true ? '是' : '否',
      '威胁': s['is_threat'] == true ? '是' : '否',
    },
    note: badCount > 0 ? '标记 $badCount 项' : '无负面标记',
    ms: ms,
  );
}

IpCheckSourceResult? parseIpApiComJson(Map<String, dynamic> j, {int ms = 0}) {
  if (j['status'] != 'success') return null;
  final isProxy = j['proxy'] == true;
  final isHosting = j['hosting'] == true;
  final isMobile = j['mobile'] == true;
  return IpCheckSourceResult(
    id: 'ipapicom',
    label: 'ip-api.com',
    desc: '代理/机房标记',
    ok: true,
    flags: {
      '代理': isProxy ? '是' : '否',
      '机房': isHosting ? '是' : '否',
      '移动': isMobile ? '是' : '否',
    },
    note: isProxy
        ? '检测为代理'
        : isHosting
        ? '机房 IP'
        : '未标记',
    ms: ms,
  );
}

IpCheckSourceResult? parsePing0Html(String html, {int ms = 0}) {
  final riskMatch = RegExp(
    r'riskitem riskcurrent[^>]*title="([^"]*)"[^>]*>\s*<span class="value">(\d+)%</span>\s*<span class="lab">\s*([^<]*)</span>',
  ).firstMatch(html);
  if (riskMatch == null) return null;
  final risk = int.tryParse(riskMatch.group(2) ?? '');
  if (risk == null) return null;
  final nativeMatch = RegExp(
    r'<span class="label[^"]*"[^>]*>(原生 IP|广播 IP)</span>',
  ).firstMatch(html);
  final shareMatch = RegExp(
    r'<div class="usecountbar"\s+usecount="([^"]+)"',
  ).firstMatch(html);
  final contentStart = html.indexOf('class="content"');
  final bodySlice = contentStart >= 0 ? html.substring(contentStart) : html;
  final typeMatch = RegExp(r'(家庭宽带|IDC机房|机房|数据中心|商业宽带)').firstMatch(bodySlice);
  return IpCheckSourceResult(
    id: 'ping0',
    label: 'ping0.cc',
    desc: '风控值·共享人数',
    ok: true,
    risk: risk,
    flags: {
      '原生/广播': nativeMatch?.group(1) ?? '-',
      'IP类型': typeMatch?.group(1) ?? '-',
      '共享人数': shareMatch?.group(1) ?? '-',
    },
    note: riskMatch.group(3)?.trim(),
    ms: ms,
  );
}

bool isCheckableNode(String name) => !_builtinSkipNames.contains(name);

Map<String, dynamic>? _decodeMap(String? raw) {
  if (raw == null || raw.isEmpty) return null;
  try {
    final decoded = jsonDecode(raw);
    return decoded is Map<String, dynamic> ? decoded : null;
  } catch (_) {
    return null;
  }
}

Future<IpCheckNodeResult> runIpCheckForNode({
  required Dio dio,
  required String groupName,
  required String nodeName,
  required Set<String> enabledSourceIds,
  required Map<String, String> apiKeys,
  required OutboundProbeFn outboundProbe,
  required IpInfo? Function(OutboundIpResult) parseOutbound,
  required List<String> outboundUrls,
  IpCheckNodeResult? Function(String ip)? readCache,
}) async {
  // 1. 通过 FlClash Go 内核直接指定单节点探出站 IP（零切换、零断流）
  IpInfo? ipInfo;
  for (var attempt = 0; attempt < 2; attempt++) {
    final res = await outboundProbe(nodeName, outboundUrls, 15000);
    final parsed = parseOutbound(res);
    if (parsed != null && parsed.ip.isNotEmpty) {
      ipInfo = parsed;
      break;
    }
    if (attempt == 0) {
      await Future<void>.delayed(const Duration(milliseconds: 600));
    }
  }
  if (ipInfo == null) {
    return IpCheckNodeResult(
      ok: false,
      node: nodeName,
      group: groupName,
      error: '无法获取出口 IP（节点可能超时或不可用）',
      checkedAt: DateTime.now(),
    );
  }

  final ip = ipInfo.ip;
  final countryCode = ipInfo.countryCode;

  final cachedHit = readCache?.call(ip);
  if (cachedHit != null) {
    return IpCheckNodeResult(
      ok: true,
      node: nodeName,
      group: groupName,
      ip: ip,
      country: cachedHit.country,
      countryCode: cachedHit.countryCode ?? countryCode,
      region: cachedHit.region,
      city: cachedHit.city,
      isp: cachedHit.isp,
      asn: cachedHit.asn,
      sources: cachedHit.sources,
      cached: true,
      checkedAt: DateTime.now(),
    );
  }

  // 2. 拉取 ip-api.com 补全归属地、ISP 与 ASN（同时供 ipapicom 源复用，减少重复请求）
  Map<String, dynamic>? ipApiGeo;
  Future<Map<String, dynamic>?> fetchIpApiGeo() async {
    try {
      final resp = await dio
          .get<String>(
            'http://ip-api.com/json/$ip?fields=status,country,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile',
            options: Options(
              responseType: ResponseType.plain,
              validateStatus: (_) => true,
            ),
          )
          .timeout(const Duration(seconds: 12));
      if (resp.statusCode == HttpStatus.ok) {
        final map = _decodeMap(resp.data);
        if (map?['status'] == 'success') return map;
      }
    } catch (_) {}
    return null;
  }

  final ipApiFuture = fetchIpApiGeo();
  final activeSources = [
    for (final s in ipCheckSources)
      if (enabledSourceIds.contains(s.id)) s,
  ];

  Future<IpCheckSourceResult> runOne(IpCheckSourceMeta meta) async {
    final sw = Stopwatch()..start();
    try {
      switch (meta.id) {
        case 'ippure':
          final r = await outboundProbe(
            nodeName,
            const ['https://my.ippure.com/v1/info'],
            15000,
          );
          if (r.error == null && r.body.isNotEmpty) {
            final j = _decodeMap(r.body);
            final parsed = j != null
                ? parseIppureJson(
                    j,
                    expectedIp: ip,
                    ms: sw.elapsedMilliseconds,
                  )
                : null;
            if (parsed != null) return parsed;
            return IpCheckSourceResult(
              id: meta.id,
              label: meta.label,
              desc: meta.desc,
              ok: false,
              error: '解析失败',
              ms: sw.elapsedMilliseconds,
            );
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: r.error == 'timeout' ? '超时' : '触发 CF 人机盾或受限',
            ms: sw.elapsedMilliseconds,
          );

        case 'ripestat':
          final resp = await dio
              .get<String>(
                'https://stat.ripe.net/data/whois/data.json?resource=${Uri.encodeQueryComponent(ip)}',
                options: Options(
                  responseType: ResponseType.plain,
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 15));
          if (resp.statusCode == HttpStatus.ok) {
            final j = _decodeMap(resp.data);
            final parsed = j != null
                ? parseRipestatJson(
                    j,
                    actualCountryCode: countryCode,
                    ms: sw.elapsedMilliseconds,
                  )
                : null;
            if (parsed != null) return parsed;
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: 'HTTP ${resp.statusCode ?? '失败'}',
            ms: sw.elapsedMilliseconds,
          );

        case 'abuseipdb':
          final key = apiKeys['abuseipdb']?.trim() ?? '';
          if (key.isEmpty) {
            return IpCheckSourceResult(
              id: meta.id,
              label: meta.label,
              desc: meta.desc,
              ok: false,
              error: '未配置 Key',
              ms: sw.elapsedMilliseconds,
            );
          }
          final resp = await dio
              .get<String>(
                'https://api.abuseipdb.com/api/v2/check?ipAddress=${Uri.encodeQueryComponent(ip)}&maxAgeInDays=90',
                options: Options(
                  responseType: ResponseType.plain,
                  headers: {'Key': key, 'Accept': 'application/json'},
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 15));
          if (resp.statusCode == HttpStatus.ok) {
            final j = _decodeMap(resp.data);
            final parsed = j != null
                ? parseAbuseipdbJson(j, ms: sw.elapsedMilliseconds)
                : null;
            if (parsed != null) return parsed;
          }
          final err = switch (resp.statusCode) {
            HttpStatus.unauthorized => 'Key 无效',
            HttpStatus.tooManyRequests => '额度用尽',
            _ => 'HTTP ${resp.statusCode ?? '失败'}',
          };
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: err,
            ms: sw.elapsedMilliseconds,
          );

        case 'ipqs':
          final key = apiKeys['ipqs']?.trim() ?? '';
          if (key.isEmpty) {
            return IpCheckSourceResult(
              id: meta.id,
              label: meta.label,
              desc: meta.desc,
              ok: false,
              error: '未配置 Key',
              ms: sw.elapsedMilliseconds,
            );
          }
          final resp = await dio
              .get<String>(
                'https://www.ipqualityscore.com/api/json/ip/${Uri.encodeComponent(key)}/${Uri.encodeComponent(ip)}?strictness=1&allow_public_access_points=true',
                options: Options(
                  responseType: ResponseType.plain,
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 15));
          if (resp.statusCode == HttpStatus.ok) {
            final j = _decodeMap(resp.data);
            final parsed = j != null
                ? parseIpqsJson(j, ms: sw.elapsedMilliseconds)
                : null;
            if (parsed != null) return parsed;
            final msg = j?['message']?.toString();
            return IpCheckSourceResult(
              id: meta.id,
              label: meta.label,
              desc: meta.desc,
              ok: false,
              error: (msg != null && msg.isNotEmpty)
                  ? msg.substring(0, msg.length.clamp(0, 28))
                  : '解析失败',
              ms: sw.elapsedMilliseconds,
            );
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: 'HTTP ${resp.statusCode ?? '失败'}',
            ms: sw.elapsedMilliseconds,
          );

        case 'todetect':
          final resp = await dio
              .get<String>(
                'https://api.todetect.cn/api/ToDetect/Scamalytics/IpChecking?ip=${Uri.encodeQueryComponent(ip)}',
                options: Options(
                  responseType: ResponseType.plain,
                  headers: {
                    'User-Agent': browserUa,
                    'Origin': 'https://www.todetect.cn',
                    'Referer': 'https://www.todetect.cn/',
                  },
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 15));
          if (resp.statusCode == HttpStatus.ok) {
            final j = _decodeMap(resp.data);
            final parsed = j != null
                ? parseTodetectJson(j, ms: sw.elapsedMilliseconds)
                : null;
            if (parsed != null) return parsed;
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: '解析失败',
            ms: sw.elapsedMilliseconds,
          );

        case 'scamalytics':
          final resp = await dio
              .get<String>(
                'https://scamalytics.com/ip/${Uri.encodeComponent(ip)}',
                options: Options(
                  responseType: ResponseType.plain,
                  headers: {'User-Agent': browserUa},
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 18));
          if (resp.statusCode == HttpStatus.ok && resp.data != null) {
            final parsed = parseScamalyticsHtml(
              resp.data!,
              ms: sw.elapsedMilliseconds,
            );
            if (parsed != null) return parsed;
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: '解析失败',
            ms: sw.elapsedMilliseconds,
          );

        case 'proxycheck':
          final resp = await dio
              .get<String>(
                'https://proxycheck.io/v2/${Uri.encodeComponent(ip)}?vpn=1&asn=1&risk=1',
                options: Options(
                  responseType: ResponseType.plain,
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 15));
          if (resp.statusCode == HttpStatus.ok) {
            final j = _decodeMap(resp.data);
            final parsed = j != null
                ? parseProxycheckJson(j, ip, ms: sw.elapsedMilliseconds)
                : null;
            if (parsed != null) return parsed;
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: '查询失败',
            ms: sw.elapsedMilliseconds,
          );

        case 'ipregistry':
          final resp = await dio
              .get<String>(
                'https://api.ipregistry.co/${Uri.encodeComponent(ip)}?key=tryout',
                options: Options(
                  responseType: ResponseType.plain,
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 15));
          if (resp.statusCode == HttpStatus.ok) {
            final j = _decodeMap(resp.data);
            final parsed = j != null
                ? parseIpregistryJson(j, ms: sw.elapsedMilliseconds)
                : null;
            if (parsed != null) return parsed;
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: '查询失败',
            ms: sw.elapsedMilliseconds,
          );

        case 'ipapicom':
          final j = await ipApiFuture;
          final parsed = j != null
              ? parseIpApiComJson(j, ms: sw.elapsedMilliseconds)
              : null;
          if (parsed != null) return parsed;
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: '查询失败',
            ms: sw.elapsedMilliseconds,
          );

        case 'ping0':
          final resp = await dio
              .get<String>(
                'https://ping0.cc/ip/${Uri.encodeComponent(ip)}',
                options: Options(
                  responseType: ResponseType.plain,
                  headers: {
                    'User-Agent': browserUa,
                    'Referer': 'https://ping0.cc/',
                  },
                  validateStatus: (_) => true,
                ),
              )
              .timeout(const Duration(seconds: 18));
          final body = resp.data ?? '';
          if (RegExp(r'AliyunCaptcha|captcha', caseSensitive: false).hasMatch(
            body,
          )) {
            return IpCheckSourceResult(
              id: meta.id,
              label: meta.label,
              desc: meta.desc,
              ok: false,
              error: '触发验证码',
              ms: sw.elapsedMilliseconds,
            );
          }
          if (resp.statusCode == HttpStatus.ok && body.length > 5000) {
            final parsed = parsePing0Html(body, ms: sw.elapsedMilliseconds);
            if (parsed != null) return parsed;
            return IpCheckSourceResult(
              id: meta.id,
              label: meta.label,
              desc: meta.desc,
              ok: false,
              error: '页面结构变化',
              ms: sw.elapsedMilliseconds,
            );
          }
          return IpCheckSourceResult(
            id: meta.id,
            label: meta.label,
            desc: meta.desc,
            ok: false,
            error: '限流',
            ms: sw.elapsedMilliseconds,
          );
      }
    } on TimeoutException {
      return IpCheckSourceResult(
        id: meta.id,
        label: meta.label,
        desc: meta.desc,
        ok: false,
        error: '超时',
        ms: sw.elapsedMilliseconds,
      );
    } catch (_) {
      return IpCheckSourceResult(
        id: meta.id,
        label: meta.label,
        desc: meta.desc,
        ok: false,
        error: '请求异常',
        ms: sw.elapsedMilliseconds,
      );
    }
    return IpCheckSourceResult(
      id: meta.id,
      label: meta.label,
      desc: meta.desc,
      ok: false,
      error: '未知数据源',
      ms: sw.elapsedMilliseconds,
    );
  }

  final sourceResults = await Future.wait(activeSources.map(runOne));
  ipApiGeo = await ipApiFuture;

  return IpCheckNodeResult(
    ok: true,
    node: nodeName,
    group: groupName,
    ip: ip,
    country: (ipApiGeo?['country'] as String?) ?? countryCode,
    countryCode: (ipApiGeo?['countryCode'] as String?) ?? countryCode,
    region: ipApiGeo?['regionName'] as String?,
    city: ipApiGeo?['city'] as String?,
    isp: (ipApiGeo?['isp'] as String?) ?? (ipApiGeo?['org'] as String?),
    asn: ipApiGeo?['as'] as String?,
    sources: sourceResults,
    cached: false,
    checkedAt: DateTime.now(),
  );
}
