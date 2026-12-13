import 'package:fl_clash/common/ip_check_engine.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter_test/flutter_test.dart';

List<Group> _sampleGroups() {
  return const [
    Group(
      name: 'GLOBAL',
      type: GroupType.Selector,
      now: '🇺🇸 美国1',
      all: [
        Proxy(name: 'DIRECT', type: 'Direct'),
        Proxy(name: '🚀 节点选择', type: 'Selector'),
        Proxy(name: '🇭🇰 香港A', type: 'Shadowsocks'),
        Proxy(name: '🇯🇵 日本5', type: 'Shadowsocks'),
        Proxy(name: '🇺🇸 美国1', type: 'Shadowsocks'),
      ],
    ),
    Group(
      name: '♻️ 自动选择',
      type: GroupType.URLTest,
      now: '🇯🇵 日本5',
      all: [
        Proxy(name: '🇭🇰 香港A', type: 'Shadowsocks'),
        Proxy(name: '🇯🇵 日本5', type: 'Shadowsocks'),
        Proxy(name: '🇺🇸 美国1', type: 'Shadowsocks'),
      ],
    ),
    Group(
      name: '🚀 节点选择',
      type: GroupType.Selector,
      now: '♻️ 自动选择',
      all: [
        Proxy(name: '♻️ 自动选择', type: 'URLTest'),
        Proxy(name: 'DIRECT', type: 'Direct'),
        Proxy(name: '🇭🇰 香港A', type: 'Shadowsocks'),
        Proxy(name: '🇯🇵 日本5', type: 'Shadowsocks'),
        Proxy(name: '🇺🇸 美国1', type: 'Shadowsocks'),
      ],
    ),
  ];
}

void main() {
  group('resolveActiveSelection', () {
    test('resolves nested Selector -> URLTest -> Leaf in rule mode', () {
      final res = resolveActiveSelection(
        _sampleGroups(),
        const {'🚀 节点选择': '♻️ 自动选择'},
        Mode.rule,
      );
      expect(res.mode, Mode.rule);
      expect(res.entryGroup, '🚀 节点选择');
      expect(res.selectedGroup, '🚀 节点选择');
      expect(res.leafGroup, '♻️ 自动选择');
      expect(res.node, '🇯🇵 日本5');
      expect(res.viaSubGroup, isTrue);
      expect(res.chain, ['🚀 节点选择', '♻️ 自动选择', '🇯🇵 日本5']);
    });

    test('resolves direct leaf selection without viaSubGroup', () {
      final res = resolveActiveSelection(
        _sampleGroups(),
        const {'🚀 节点选择': '🇺🇸 美国1'},
        Mode.rule,
      );
      expect(res.node, '🇺🇸 美国1');
      expect(res.viaSubGroup, isFalse);
      expect(res.chain, ['🚀 节点选择', '🇺🇸 美国1']);
    });

    test('resolves GLOBAL in global mode', () {
      final res = resolveActiveSelection(_sampleGroups(), const {}, Mode.global);
      expect(res.entryGroup, 'GLOBAL');
      expect(res.selectedGroup, 'GLOBAL');
      expect(res.node, '🇺🇸 美国1');
    });

    test('returns DIRECT in direct mode', () {
      final res = resolveActiveSelection(_sampleGroups(), const {}, Mode.direct);
      expect(res.node, 'DIRECT');
      expect(res.chain, ['DIRECT']);
    });

    test('handles cyclic group references safely', () {
      const cyclic = [
        Group(
          name: 'A',
          type: GroupType.Selector,
          now: 'B',
          all: [Proxy(name: 'B', type: 'Selector')],
        ),
        Group(
          name: 'B',
          type: GroupType.Selector,
          now: 'A',
          all: [Proxy(name: 'A', type: 'Selector')],
        ),
      ];
      final res = resolveProxyChain(cyclic, 'A', const {});
      expect(res.cycle, isTrue);
      expect(res.leaf, isNull);
    });
  });

  group('source parsers', () {
    test('parseIppureJson parses datacenter broadcast IP', () {
      final res = parseIppureJson(
        const {
          'ip': '45.95.212.181',
          'asOrganization': 'ISIF',
          'fraudScore': 54,
          'isResidential': false,
          'isBroadcast': true,
        },
        expectedIp: '45.95.212.181',
      );
      expect(res, isNotNull);
      expect(res!.risk, 54);
      expect(res.flags['原生/广播'], '广播 IP');
      expect(res.flags['IP类型'], '机房/非住宅');
      expect(res.note, '中高风险');
    });

    test('parseRipestatJson detects native vs broadcast IP', () {
      final nativeRes = parseRipestatJson(
        const {
          'data': {
            'authorities': ['arin'],
            'records': [
              [
                {'key': 'NetName', 'value': 'AT-88-Z'},
                {'key': 'Country', 'value': 'US'},
              ],
            ],
          },
        },
        actualCountryCode: 'US',
      );
      expect(nativeRes!.flags['原生/广播'], '原生 IP');

      final broadcastRes = parseRipestatJson(
        const {
          'data': {
            'authorities': ['ripe'],
            'records': [
              [
                {'key': 'country', 'value': 'EE'},
              ],
            ],
          },
        },
        actualCountryCode: 'JP',
      );
      expect(broadcastRes!.flags['原生/广播'], '广播 IP');
    });

    test('parseAbuseipdbJson and parseIpqsJson parse risk and flags', () {
      final abuse = parseAbuseipdbJson(const {
        'data': {
          'abuseConfidenceScore': 12,
          'totalReports': 2,
          'usageType': 'Data Center/Web Hosting/Transit',
          'isTor': false,
        },
      });
      expect(abuse!.risk, 12);
      expect(abuse.flags['IP类型'], '机房/非住宅');

      final ipqs = parseIpqsJson(const {
        'success': true,
        'fraud_score': 78,
        'proxy': true,
        'vpn': true,
        'tor': false,
        'recent_abuse': true,
      });
      expect(ipqs!.risk, 78);
      expect(ipqs.flags['代理'], '是');
      expect(ipqs.flags['VPN'], '是');
    });

    test('parseTodetectJson and parseScamalyticsHtml', () {
      final td = parseTodetectJson(const {'Success': true, 'ResData': '0'});
      expect(td!.risk, 0);
      expect(td.note, '极度纯净');

      final sc = parseScamalyticsHtml('<div>Fraud Score: 18</div>');
      expect(sc!.risk, 18);
      expect(sc.note, '低风险');
    });
  });
}
