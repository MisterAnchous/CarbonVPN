import { translate } from '../i18n';
import type { ServerNodeDto } from '../types';

export const serverId = (node: ServerNodeDto) => node.id || node.name;
export const serverLabel = (node: ServerNodeDto) =>
  node.providerTitle ? node.name + ' · ' + node.providerTitle : node.name;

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
