import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/common/ip_check_engine.dart';
import 'package:fl_clash/common/service_probe.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

const _prefKeyAbuseIpDb = 'custom_ipcheck_key_abuseipdb';
const _prefKeyIpqs = 'custom_ipcheck_key_ipqs';
const _cacheTtl = Duration(minutes: 30);

class _CachedEntry {
  const _CachedEntry({required this.at, required this.result});

  final DateTime at;
  final IpCheckNodeResult result;
}

class IpCheckView extends ConsumerStatefulWidget {
  const IpCheckView({super.key});

  @override
  ConsumerState<IpCheckView> createState() => _IpCheckViewState();
}

class _IpCheckViewState extends ConsumerState<IpCheckView> {
  final Map<String, IpCheckNodeResult> _results = {};
  final Set<String> _loadingNodes = {};
  final Map<String, _CachedEntry> _ipCache = {};
  final Set<String> _enabledSources = {
    for (final s in ipCheckSources)
      if (s.defaultEnabled) s.id,
  };
  final Map<String, String> _apiKeys = {};
  final ScrollController _scrollController = ScrollController();

  String? _selectedGroup;
  bool _userChangedGroup = false;
  String? _viewingNode;
  String _searchQuery = '';
  bool _batchRunning = false;
  bool _batchCancelled = false;
  bool _showKeyPanel = false;

  @override
  void initState() {
    super.initState();
    unawaited(_loadApiKeys());
  }

  @override
  void dispose() {
    _scrollController.dispose();
    super.dispose();
  }

  Future<void> _loadApiKeys() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final abuse = prefs.getString(_prefKeyAbuseIpDb)?.trim() ?? '';
      final ipqs = prefs.getString(_prefKeyIpqs)?.trim() ?? '';
      if (!mounted) return;
      setState(() {
        if (abuse.isNotEmpty) {
          _apiKeys['abuseipdb'] = abuse;
          _enabledSources.add('abuseipdb');
        }
        if (ipqs.isNotEmpty) {
          _apiKeys['ipqs'] = ipqs;
          _enabledSources.add('ipqs');
        }
      });
    } catch (_) {}
  }

  Future<void> _editApiKey(String keyId, String title) async {
    final existing = _apiKeys[keyId] ?? '';
    final value = await dialogs.showCommonDialog<String>(
      child: InputDialog(
        title: '$title API Key',
        value: existing,
        labelText: '留空保存可清除 Key',
        obscureText: true,
      ),
    );
    if (value == null) return;
    final trimmed = value.trim();
    final prefs = await SharedPreferences.getInstance();
    final prefKey = keyId == 'abuseipdb' ? _prefKeyAbuseIpDb : _prefKeyIpqs;
    if (trimmed.isEmpty) {
      await prefs.remove(prefKey);
    } else {
      await prefs.setString(prefKey, trimmed);
    }
    if (!mounted) return;
    setState(() {
      if (trimmed.isEmpty) {
        _apiKeys.remove(keyId);
        _enabledSources.remove(keyId);
      } else {
        _apiKeys[keyId] = trimmed;
        _enabledSources.add(keyId);
      }
      _ipCache.clear();
      _results.clear();
      _viewingNode = null;
    });
    dialogs.showBanner(
      trimmed.isEmpty ? '已清除 $title Key' : '已保存并启用 $title',
      level: BannerLevel.success,
    );
  }

  String _cacheKey(String ip) {
    final ids = _enabledSources.toList()..sort();
    return '$ip|${ids.join(',')}';
  }

  Future<void> _checkNode(
    String groupName,
    String nodeName, {
    bool openDetail = true,
  }) async {
    if (_loadingNodes.contains(nodeName)) return;
    if (!isCheckableNode(nodeName)) {
      dialogs.showBanner('内置规则节点「$nodeName」无需检测', level: BannerLevel.info);
      return;
    }

    setState(() {
      _loadingNodes.add(nodeName);
    });

    try {
      final core = ref.read(coreHandlerProvider);
      final enabledSnapshot = Set<String>.of(_enabledSources);
      final keysSnapshot = Map<String, String>.of(_apiKeys);

      final result = await runIpCheckForNode(
        dio: request.dio,
        groupName: groupName,
        nodeName: nodeName,
        enabledSourceIds: enabledSnapshot,
        apiKeys: keysSnapshot,
        outboundProbe: (proxyName, urls, timeoutMs) => core.outboundIp(
          OutboundIpParams(
            proxyName: proxyName,
            urls: urls,
            timeout: timeoutMs,
          ),
        ),
        parseOutbound: parseOutboundIp,
        outboundUrls: ipInfoSources.keys.toList(),
        readCache: (ip) {
          final hit = _ipCache[_cacheKey(ip)];
          if (hit != null && DateTime.now().difference(hit.at) < _cacheTtl) {
            return hit.result;
          }
          return null;
        },
      );

      if (!mounted) return;

      if (result.ok && result.ip != null && !result.cached) {
        final ck = _cacheKey(result.ip!);
        _ipCache[ck] = _CachedEntry(at: DateTime.now(), result: result);
      }
      setState(() {
        _results[nodeName] = result;
        if (openDetail && result.ok) {
          _viewingNode = nodeName;
        }
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _results[nodeName] = IpCheckNodeResult(
          ok: false,
          node: nodeName,
          group: groupName,
          error: '检测异常：$e',
          checkedAt: DateTime.now(),
        );
      });
    } finally {
      if (mounted) {
        setState(() {
          _loadingNodes.remove(nodeName);
        });
      }
    }
  }

  Future<void> _checkAllInGroup(String groupName, List<String> members) async {
    if (_batchRunning) {
      setState(() => _batchCancelled = true);
      return;
    }
    final targets = [
      for (final m in members)
        if (isCheckableNode(m) && !(_results[m]?.ok ?? false)) m,
    ];
    if (targets.isEmpty) {
      dialogs.showBanner('当前列表中的节点都已检测完成', level: BannerLevel.info);
      return;
    }
    setState(() {
      _batchRunning = true;
      _batchCancelled = false;
    });

    try {
      // 每次并发 2 个节点（由 Go 内核直连探测，完全不切换你当前在用的代理）
      const concurrency = 2;
      var cursor = 0;
      Future<void> worker() async {
        while (mounted && !_batchCancelled) {
          if (cursor >= targets.length) break;
          final name = targets[cursor++];
          await _checkNode(groupName, name, openDetail: false);
        }
      }

      await Future.wait([
        for (var i = 0; i < concurrency; i++) worker(),
      ]);
    } finally {
      if (mounted) {
        setState(() {
          _batchRunning = false;
          _batchCancelled = false;
        });
      }
    }
  }

  void _onCardTap(String groupName, String nodeName) {
    final existing = _results[nodeName];
    if (existing != null && existing.ok) {
      setState(() {
        _viewingNode = nodeName;
      });
      if (_scrollController.hasClients && _scrollController.offset > 220) {
        unawaited(
          _scrollController.animateTo(
            0,
            duration: const Duration(milliseconds: 240),
            curve: Curves.easeOutCubic,
          ),
        );
      }
      return;
    }
    unawaited(_checkNode(groupName, nodeName));
  }

  void _toggleSource(IpCheckSourceMeta meta) {
    if (meta.requiresKey != null &&
        (_apiKeys[meta.requiresKey!]?.isEmpty ?? true)) {
      unawaited(_editApiKey(meta.requiresKey!, meta.label));
      return;
    }
    setState(() {
      if (_enabledSources.contains(meta.id)) {
        _enabledSources.remove(meta.id);
      } else {
        _enabledSources.add(meta.id);
      }
      _results.clear();
      _ipCache.clear();
      _viewingNode = null;
    });
  }

  String _modeLabel(Mode mode) {
    return switch (mode) {
      Mode.rule => '规则模式',
      Mode.global => '全局模式',
      Mode.direct => '直连模式',
    };
  }

  (Color bg, Color fg) _riskColors(BuildContext context, int? risk) {
    final cs = context.colorScheme;
    if (risk == null) {
      return (context.raisedSurfaceLevel.colorOf(cs), cs.onSurfaceVariant);
    }
    if (risk < 25) return (cs.successContainer, cs.onSuccessContainer);
    if (risk < 50) return (cs.warningContainer, cs.onWarningContainer);
    return (cs.errorContainer, cs.onErrorContainer);
  }

  Widget _buildPill(
    BuildContext context,
    String text, {
    required Color bg,
    required Color fg,
  }) {
    return DecoratedBox(
      decoration: ShapeDecoration(color: bg, shape: AppShape.full),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 3),
        child: Text(
          text,
          style: AppTextStyle.caption1
              .of(context, emphasized: true)
              .copyWith(color: fg),
        ),
      ),
    );
  }

  Widget _buildActiveBanner(
    BuildContext context,
    ActiveNodeSelection active,
    String? currentGroup,
    List<String> visibleMembers,
  ) {
    final cs = context.colorScheme;
    final cardBg = context.raisedSurfaceLevel.colorOf(cs);
    final nodeText = active.node ?? '未识别';
    final chainText = active.chain.length > 1
        ? '路由链：${active.chain.join(' → ')}'
        : (active.entryGroup != null
              ? '当前分组：${active.entryGroup}'
              : '当前为直连模式（未走代理节点）');
    final canCheckCurrent =
        active.selectedGroup != null &&
        active.node != null &&
        isCheckableNode(active.node!);

    return DecoratedBox(
      decoration: ShapeDecoration(
        color: cardBg,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: cs.primary, width: 1.5),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Wrap(
          spacing: 12,
          runSpacing: 10,
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 680),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 4,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      _buildPill(
                        context,
                        _modeLabel(active.mode),
                        bg: cs.primary,
                        fg: cs.onPrimary,
                      ),
                      Text(
                        '当前选用：',
                        style: AppTextStyle.subheadline.of(context),
                      ),
                      Text(
                        nodeText,
                        style: AppTextStyle.subheadline
                            .of(context, emphasized: true)
                            .copyWith(color: cs.primary),
                      ),
                    ],
                  ),
                  Text(
                    chainText,
                    style: AppTextStyle.caption1
                        .of(context)
                        .copyWith(color: cs.onSurfaceVariant),
                  ),
                ],
              ),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                if (canCheckCurrent)
                  TonalButton(
                    glyph: AppGlyphs.radar,
                    label: _loadingNodes.contains(active.node)
                        ? '检测中…'
                        : '检测当前节点',
                    onPressed: _loadingNodes.contains(active.node)
                        ? null
                        : () {
                            setState(() {
                              _selectedGroup = active.selectedGroup;
                              _userChangedGroup = false;
                            });
                            unawaited(
                              _checkNode(active.selectedGroup!, active.node!),
                            );
                          },
                  ),
                if (currentGroup != null && visibleMembers.isNotEmpty)
                  TonalButton(
                    glyph: _batchRunning ? AppGlyphs.close : AppGlyphs.sync,
                    label: _batchRunning ? '停止批量检测' : '检测当前组全部',
                    onPressed: () =>
                        unawaited(_checkAllInGroup(currentGroup, visibleMembers)),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildSourcesBar(BuildContext context) {
    final cs = context.colorScheme;
    final cardBg = context.raisedSurfaceLevel.colorOf(cs);
    return DecoratedBox(
      decoration: ShapeDecoration(
        color: cardBg,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: cs.outlineVariant),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: 10,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    '数据源（点击开关 · 已选 ${_enabledSources.length}/${ipCheckSources.length} · 零切节点直测）',
                    style: AppTextStyle.caption1
                        .of(context)
                        .copyWith(color: cs.onSurfaceVariant),
                  ),
                ),
                MouseRegion(
                  cursor: SystemMouseCursors.click,
                  child: GestureDetector(
                    onTap: () => setState(() => _showKeyPanel = !_showKeyPanel),
                    child: _buildPill(
                      context,
                      _showKeyPanel ? '收起 API Key' : 'API Key 设置',
                      bg: _showKeyPanel ? cs.primary : cs.surface,
                      fg: _showKeyPanel ? cs.onPrimary : cs.primary,
                    ),
                  ),
                ),
              ],
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                for (final s in ipCheckSources)
                  Builder(
                    builder: (context) {
                      final on = _enabledSources.contains(s.id);
                      final needKey =
                          s.requiresKey != null &&
                          (_apiKeys[s.requiresKey!]?.isEmpty ?? true);
                      final label = needKey ? '${s.label} (需Key)' : s.label;
                      return MouseRegion(
                        cursor: SystemMouseCursors.click,
                        child: GestureDetector(
                          onTap: () => _toggleSource(s),
                          child: DecoratedBox(
                            decoration: ShapeDecoration(
                              color: on ? cs.primaryContainer : cs.surface,
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(999),
                                side: BorderSide(
                                  color: on ? cs.primary : cs.outlineVariant,
                                ),
                              ),
                            ),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 11,
                                vertical: 5,
                              ),
                              child: Text(
                                '${on ? '● ' : '○ '}$label',
                                style: AppTextStyle.caption1
                                    .of(context, emphasized: on)
                                    .copyWith(
                                      color: on
                                          ? cs.primary
                                          : cs.onSurfaceVariant,
                                    ),
                              ),
                            ),
                          ),
                        ),
                      );
                    },
                  ),
              ],
            ),
            if (_showKeyPanel) ...[
              Container(height: 1, color: cs.outlineVariant),
              Wrap(
                spacing: 10,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  TonalButton(
                    glyph: AppGlyphs.key,
                    label:
                        'AbuseIPDB（${_apiKeys.containsKey('abuseipdb') ? '已配置' : '未配置'}）',
                    onPressed: () =>
                        unawaited(_editApiKey('abuseipdb', 'AbuseIPDB')),
                  ),
                  TonalButton(
                    glyph: AppGlyphs.key,
                    label:
                        'IPQualityScore（${_apiKeys.containsKey('ipqs') ? '已配置' : '未配置'}）',
                    onPressed: () =>
                        unawaited(_editApiKey('ipqs', 'IPQualityScore')),
                  ),
                  TonalButton(
                    glyph: AppGlyphs.openExternal,
                    label: '申请 AbuseIPDB 免费 Key',
                    onPressed: () =>
                        dialogs.openUrl('https://www.abuseipdb.com/account/api'),
                  ),
                  TonalButton(
                    glyph: AppGlyphs.openExternal,
                    label: '申请 IPQS 免费 Key',
                    onPressed: () => dialogs.openUrl(
                      'https://www.ipqualityscore.com/create-account',
                    ),
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildDetailPanel(BuildContext context, IpCheckNodeResult r) {
    final cs = context.colorScheme;
    final cardBg = context.raisedSurfaceLevel.colorOf(cs);
    final loc = [
      r.country,
      r.region,
      r.city,
    ].where((e) => e != null && e.isNotEmpty).join(' / ');
    final isLoading = _loadingNodes.contains(r.node);

    return DecoratedBox(
      decoration: ShapeDecoration(
        color: cardBg,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: cs.primary, width: 1.2),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: 10,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 8,
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  '${r.node} 检测详情',
                  style: AppTextStyle.callout.of(context, emphasized: true),
                ),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    TonalButton(
                      glyph: AppGlyphs.refresh,
                      label: isLoading ? '重测中…' : '重新检测',
                      onPressed: isLoading
                          ? null
                          : () => unawaited(_checkNode(r.group, r.node)),
                    ),
                    TonalButton(
                      glyph: AppGlyphs.close,
                      label: '收起',
                      onPressed: () => setState(() => _viewingNode = null),
                    ),
                  ],
                ),
              ],
            ),
            Wrap(
              spacing: 18,
              runSpacing: 6,
              children: [
                _kvChip(context, '出口 IP', r.ip ?? '-'),
                _kvChip(context, '位置', loc.isEmpty ? '-' : loc),
                _kvChip(context, '运营商', r.isp ?? '-'),
                _kvChip(context, 'ASN', r.asn ?? '-'),
              ],
            ),
            Container(height: 1, color: cs.outlineVariant),
            Column(
              spacing: 8,
              children: [
                for (final s in r.sources) _buildSourceRow(context, s),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _kvChip(BuildContext context, String k, String v) {
    final cs = context.colorScheme;
    return Row(
      mainAxisSize: MainAxisSize.min,
      spacing: 6,
      children: [
        Text(
          '$k:',
          style: AppTextStyle.caption1
              .of(context)
              .copyWith(color: cs.onSurfaceVariant),
        ),
        Text(
          v,
          style: AppTextStyle.caption1.of(context, emphasized: true),
        ),
      ],
    );
  }

  Widget _buildSourceRow(BuildContext context, IpCheckSourceResult s) {
    final cs = context.colorScheme;
    final (riskBg, riskFg) = _riskColors(context, s.risk);
    final riskWidget = s.risk != null
        ? _buildPill(context, '${s.risk}%', bg: riskBg, fg: riskFg)
        : Text(
            '—',
            style: AppTextStyle.footnote
                .of(context)
                .copyWith(color: cs.onSurfaceVariant),
          );
    final detailsWidget = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 4,
      children: [
        if (s.flags.isNotEmpty)
          Wrap(
            spacing: 6,
            runSpacing: 4,
            children: [
              for (final entry in s.flags.entries)
                _buildFlagTag(context, entry.key, entry.value),
            ],
          ),
        if (s.note != null && s.note!.isNotEmpty)
          Text(
            s.note!,
            style: AppTextStyle.caption1
                .of(context)
                .copyWith(color: cs.onSurfaceVariant),
          ),
      ],
    );

    return DecoratedBox(
      decoration: ShapeDecoration(
        color: cs.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: cs.outlineVariant),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        child: LayoutBuilder(
          builder: (context, constraints) {
            if (constraints.maxWidth < 460) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 6,
                children: [
                  Row(
                    spacing: 8,
                    children: [
                      Expanded(
                        child: Wrap(
                          spacing: 6,
                          runSpacing: 2,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              s.label,
                              style: AppTextStyle.footnote
                                  .of(context, emphasized: true),
                            ),
                            Text(
                              '${s.ms}ms',
                              style: AppTextStyle.caption1
                                  .of(context)
                                  .copyWith(color: cs.onSurfaceVariant),
                            ),
                          ],
                        ),
                      ),
                      if (s.ok) riskWidget,
                    ],
                  ),
                  if (!s.ok)
                    Text(
                      '失败：${s.error ?? '未知'}',
                      style: AppTextStyle.footnote
                          .of(context)
                          .copyWith(color: cs.onSurfaceVariant),
                    )
                  else
                    detailsWidget,
                ],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 10,
              children: [
                SizedBox(
                  width: 120,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 2,
                    children: [
                      Text(
                        s.label,
                        style: AppTextStyle.footnote
                            .of(context, emphasized: true),
                      ),
                      Text(
                        '${s.ms}ms',
                        style: AppTextStyle.caption1
                            .of(context)
                            .copyWith(color: cs.onSurfaceVariant),
                      ),
                    ],
                  ),
                ),
                if (!s.ok)
                  Expanded(
                    child: Text(
                      '失败：${s.error ?? '未知'}',
                      style: AppTextStyle.footnote
                          .of(context)
                          .copyWith(color: cs.onSurfaceVariant),
                    ),
                  )
                else ...[
                  SizedBox(width: 68, child: riskWidget),
                  Expanded(child: detailsWidget),
                ],
              ],
            );
          },
        ),
      ),
    );
  }

  Widget _buildFlagTag(BuildContext context, String k, String v) {
    final cs = context.colorScheme;
    final neg =
        ((v == '是' || v == 'true' || v == '高风险') &&
            RegExp(r'代理|VPN|Tor|滥用|威胁|机房|Bot').hasMatch(k)) ||
        v == '广播 IP' ||
        v == '机房/非住宅';
    final pos = v == '原生 IP' || v == '住宅/家宽';
    final bg = neg
        ? cs.errorContainer
        : pos
        ? cs.successContainer
        : context.raisedSurfaceLevel.colorOf(cs);
    final fg = neg
        ? cs.onErrorContainer
        : pos
        ? cs.onSuccessContainer
        : cs.onSurface;
    return DecoratedBox(
      decoration: ShapeDecoration(
        color: bg,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
        child: Text(
          '$k: $v',
          style: AppTextStyle.caption1
              .of(context, emphasized: neg || pos)
              .copyWith(color: fg),
        ),
      ),
    );
  }

  Widget _buildNodeCard(
    BuildContext context, {
    required String groupName,
    required String name,
    required bool isActive,
    required bool isViewing,
    String? viaSubGroupLabel,
  }) {
    final cs = context.colorScheme;
    final r = _results[name];
    final loading = _loadingNodes.contains(name);
    final cardBg = isActive
        ? cs.primaryContainer
        : context.raisedSurfaceLevel.colorOf(cs);
    final borderColor = isViewing
        ? cs.tertiary
        : isActive
        ? cs.primary
        : cs.outlineVariant;
    final borderWidth = (isActive || isViewing) ? 1.8 : 1.0;

    Widget statusBadge;
    if (loading) {
      statusBadge = _buildPill(
        context,
        '检测中…',
        bg: cs.surface,
        fg: cs.primary,
      );
    } else if (r != null && r.ok) {
      final best = bestRiskOf(r);
      final okCount = r.sources.where((s) => s.ok).length;
      final total = r.sources.length;
      if (best != null) {
        final (bg, fg) = _riskColors(context, best.risk);
        final lv = best.risk < 25
            ? '低'
            : best.risk < 50
            ? '中'
            : '高';
        statusBadge = Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            _buildPill(
              context,
              '${best.risk}% $lv · ${best.from}',
              bg: bg,
              fg: fg,
            ),
            Text(
              '$okCount/$total 源',
              style: AppTextStyle.caption1
                  .of(context)
                  .copyWith(color: cs.onSurfaceVariant),
            ),
          ],
        );
      } else {
        statusBadge = _buildPill(
          context,
          '$okCount/$total 源完成',
          bg: cs.surface,
          fg: cs.primary,
        );
      }
    } else if (r != null && r.error != null) {
      statusBadge = _buildPill(
        context,
        r.error!,
        bg: cs.errorContainer,
        fg: cs.onErrorContainer,
      );
    } else {
      statusBadge = _buildPill(
        context,
        '未检测',
        bg: cs.surface,
        fg: cs.onSurfaceVariant,
      );
    }

    return MouseRegion(
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: () => _onCardTap(groupName, name),
        child: DecoratedBox(
          decoration: ShapeDecoration(
            color: cardBg,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(12),
              side: BorderSide(color: borderColor, width: borderWidth),
            ),
          ),
          child: Padding(
            padding: const EdgeInsets.all(11),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 5,
              children: [
                Wrap(
                  spacing: 6,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text(
                      name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: AppTextStyle.subheadline.of(
                        context,
                        emphasized: true,
                      ),
                    ),
                    if (isActive)
                      _buildPill(
                        context,
                        '当前',
                        bg: cs.primary,
                        fg: cs.onPrimary,
                      ),
                    if (isViewing)
                      _buildPill(
                        context,
                        '查看中',
                        bg: cs.tertiary,
                        fg: cs.onPrimary,
                      ),
                  ],
                ),
                if (viaSubGroupLabel != null)
                  Text(
                    '经「$viaSubGroupLabel」自动选用',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: AppTextStyle.caption1
                        .of(context)
                        .copyWith(color: cs.onSurfaceVariant),
                  ),
                if (r != null && r.ok && r.ip != null)
                  Text(
                    '${r.ip} · ${r.country ?? ''}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: AppTextStyle.caption1
                        .of(context)
                        .copyWith(color: cs.onSurfaceVariant),
                  ),
                statusBadge,
              ],
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final groups = ref.watch(groupsProvider);
    final selectedMap = ref.watch(selectedMapProvider);
    final mode = ref.watch(patchClashConfigProvider.select((s) => s.mode));
    final profileGroup = ref.watch(
      currentProfileProvider.select((s) => s?.currentGroupName),
    );

    final visibleGroups = visibleCheckGroups(groups, mode);
    final active = resolveActiveSelection(
      groups,
      selectedMap,
      mode,
      preferredGroup: profileGroup,
    );

    final effectiveGroupName =
        (_userChangedGroup &&
            _selectedGroup != null &&
            visibleGroups.any((g) => g.name == _selectedGroup))
        ? _selectedGroup
        : (active.selectedGroup ??
              (visibleGroups.isNotEmpty ? visibleGroups.first.name : null));

    Group? currentGroup;
    if (effectiveGroupName != null) {
      for (final g in visibleGroups) {
        if (g.name == effectiveGroupName) {
          currentGroup = g;
          break;
        }
      }
    }

    final resolvedInGroup = currentGroup == null
        ? null
        : resolveProxyChain(groups, currentGroup.name, selectedMap);
    final activeNodeInGroup =
        (currentGroup != null &&
            active.selectedGroup == currentGroup.name &&
            active.node != null)
        ? active.node
        : resolvedInGroup?.leaf;

    final rawMembers = currentGroup == null
        ? const <String>[]
        : leafMembersOf(groups, currentGroup);
    final kw = _searchQuery.trim().toLowerCase();
    var members = [
      for (final m in rawMembers)
        if (kw.isEmpty || m.toLowerCase().contains(kw)) m,
    ];
    if (activeNodeInGroup != null && members.contains(activeNodeInGroup)) {
      members = [
        activeNodeInGroup,
        for (final m in members)
          if (m != activeNodeInGroup) m,
      ];
    }

    final viewingResult = _viewingNode != null ? _results[_viewingNode] : null;
    final cs = context.colorScheme;

    return Scaffold(
      title: 'IP 风险检测',
      isLoading: _batchRunning || _loadingNodes.isNotEmpty,
      searchState: AppBarSearchState(
        onSearch: (value) => setState(() => _searchQuery = value),
      ),
      iconActions: [
        IconButtonData(
          glyph: AppGlyphs.key,
          tooltip: 'API Key 设置',
          onPressed: () => setState(() => _showKeyPanel = !_showKeyPanel),
        ),
        IconButtonData(
          glyph: AppGlyphs.refresh,
          tooltip: '清空结果并重新同步当前节点',
          onPressed: () {
            setState(() {
              _results.clear();
              _ipCache.clear();
              _viewingNode = null;
              _userChangedGroup = false;
              _selectedGroup = active.selectedGroup;
            });
          },
        ),
      ],
      body: visibleGroups.isEmpty
          ? Center(
              child: Text(
                '暂无可检测的代理分组（请先选择订阅并启动内核）',
                style: AppTextStyle.subheadline
                    .of(context)
                    .copyWith(color: cs.onSurfaceVariant),
              ),
            )
          : ListView(
              controller: _scrollController,
              padding: context.listInsets.page().copyWith(
                top: context.contentTopPadding,
                bottom: 24 + context.bottomInset,
              ),
              children: [
                _buildActiveBanner(
                  context,
                  active,
                  currentGroup?.name,
                  members,
                ),
                const SizedBox(height: 12),
                _buildSourcesBar(context),
                if (viewingResult != null && viewingResult.ok) ...[
                  const SizedBox(height: 12),
                  _buildDetailPanel(context, viewingResult),
                ],
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final g in visibleGroups)
                      MouseRegion(
                        cursor: SystemMouseCursors.click,
                        child: GestureDetector(
                          onTap: () {
                            setState(() {
                              _selectedGroup = g.name;
                              _userChangedGroup = g.name != active.selectedGroup;
                            });
                          },
                          child: _buildPill(
                            context,
                            '${g.name} (${leafMembersOf(groups, g).length})${g.name == active.selectedGroup ? ' · 当前' : ''}',
                            bg: g.name == effectiveGroupName
                                ? cs.primary
                                : context.raisedSurfaceLevel.colorOf(cs),
                            fg: g.name == effectiveGroupName
                                ? cs.onPrimary
                                : cs.onSurface,
                          ),
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                Text(
                  '共 ${rawMembers.length} 个节点${kw.isNotEmpty ? '，匹配 ${members.length} 个' : ''}${activeNodeInGroup != null ? ' · 已自动选中并置顶「$activeNodeInGroup」' : ''}。点击未测节点开始检测，点击已测节点直接切换详情。',
                  style: AppTextStyle.caption1
                      .of(context)
                      .copyWith(color: cs.onSurfaceVariant),
                ),
                const SizedBox(height: 10),
                if (members.isEmpty)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 32),
                    child: Center(
                      child: Text(
                        '没有匹配的节点',
                        style: AppTextStyle.subheadline
                            .of(context)
                            .copyWith(color: cs.onSurfaceVariant),
                      ),
                    ),
                  )
                else
                  LayoutBuilder(
                    builder: (context, constraints) {
                      final cols = (constraints.maxWidth / 270).floor().clamp(
                        1,
                        4,
                      );
                      final spacing = 10.0;
                      final cardWidth =
                          (constraints.maxWidth - spacing * (cols - 1)) / cols;
                      final rawNow = currentGroup?.getCurrentSelectedName(
                        selectedMap[currentGroup.name] ?? '',
                      );
                      return Wrap(
                        spacing: spacing,
                        runSpacing: spacing,
                        children: [
                          for (final name in members)
                            SizedBox(
                              width: cardWidth,
                              child: _buildNodeCard(
                                context,
                                groupName: currentGroup!.name,
                                name: name,
                                isActive: activeNodeInGroup == name,
                                isViewing: _viewingNode == name,
                                viaSubGroupLabel:
                                    (activeNodeInGroup == name &&
                                        rawNow != null &&
                                        rawNow.isNotEmpty &&
                                        rawNow != name)
                                    ? rawNow
                                    : null,
                              ),
                            ),
                        ],
                      );
                    },
                  ),
              ],
            ),
    );
  }
}
