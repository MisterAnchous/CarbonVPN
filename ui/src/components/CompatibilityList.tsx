import { useI18n } from '../i18n';
import { formatCompatibilityDifference } from '../subscriptions';
import type { NodeCompatibilitySummary } from '../types';

interface Props {
  nodes: NodeCompatibilitySummary[];
  testId?: string;
}

export function CompatibilityList({ nodes, testId }: Props) {
  const { t } = useI18n();
  return (
    <ul className="compat-node-list" data-testid={testId}>
      {nodes.map((node, idx) => (
        <li key={`${node.name}-${idx}`} className="compat-node-item">
          <div className="compat-node-head">
            <strong>{node.name}</strong>
            <span className="compat-badge">{node.protocol}</span>
            <span className="compat-status">
              {node.status === 'partial' ? t('compat.statusPartial') : t('compat.statusIncompatible')}
            </span>
          </div>
          {node.differences.length > 0 && (
            <ul className="compat-node-diffs">
              {node.differences.map((code, dIdx) => (
                <li key={dIdx}>{formatCompatibilityDifference(code, t)}</li>
              ))}
            </ul>
          )}
        </li>
      ))}
    </ul>
  );
}
