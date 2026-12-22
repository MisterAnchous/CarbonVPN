import { translate } from '../i18n';
import type { ServerNodeDto, TunnelRule } from '../types';

export const serverId = (node: ServerNodeDto) => node.id || node.name;
export const requiresHop = (nodes: ServerNodeDto[], key?: string | null) =>
  !!key && (/^cvpn-[a-f0-9]{32}-chain-[a-f0-9]{32}$/.test(key) ||
    nodes.some(n => serverId(n) === key && n.requiresHop));
export const usesDirect = (rule: TunnelRule, mainVpnEnabled: boolean, mandatoryChain: boolean) =>
  rule.routeMode === 'Direct' || (!mainVpnEnabled && (rule.routeMode === 'MainVpn' ||
    (rule.routeMode !== 'Block' && !rule.alwaysOn && !mandatoryChain)));

export const serverLabel = (node: ServerNodeDto) => {
  const name = node.isLte && !/\bLTE\b/i.test(node.name) ? 'LTE · ' + node.name : node.name;
  return node.providerTitle ? name + ' · ' + node.providerTitle : name;
};

const indexes = new WeakMap<ServerNodeDto[], Map<string, string>>();
export function targetLabel(nodes: ServerNodeDto[], name?: string | null) {
  if (!name?.startsWith('cvpn-')) return name ?? '';
  let index = indexes.get(nodes);
  if (!index) {
    index = new Map(nodes.map((n) => [serverId(n), serverLabel(n)]));
    indexes.set(nodes, index);
  }
  return index.get(name) ?? translate('common.serverUnavailable');
}
