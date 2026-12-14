import React, { useCallback, useEffect, useState } from 'react';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { RefreshGlyph, useDeepSleepBlocker } from '../motion';
import type { AppStateSnapshot, NodeCompatibilityReport, ServerNodeDto } from '../types';
import { formatPing, formatProtocolLabel, stripFlagEmojis } from '../utils/formatters';
import { serverId, serverLabel } from '../utils/servers';
import { Dialog } from './Controls';

interface CompatibilityDialogProps {
  server: ServerNodeDto;
  close: () => void;
  onStateUpdated?: (snapshot: AppStateSnapshot) => void;
}

const VERDICT_KEYS: Record<string, TranslationKey> = {
  ok: 'compat.verdict.ok',
  dns_error: 'compat.verdict.dns_error',
  unreachable: 'compat.verdict.unreachable',
  tls_error: 'compat.verdict.tls_error',
  server_mismatch: 'compat.verdict.server_mismatch',
  transport_incompatible: 'compat.verdict.transport_incompatible',
  intermediate_hop_failed: 'compat.verdict.intermediate_hop_failed',
  no_confirmed_exit: 'compat.verdict.no_confirmed_exit',
};

function buildDemoReport(server: ServerNodeDto, t: (k: TranslationKey) => string): NodeCompatibilityReport {
  const proto = (server.protocol || '').toLowerCase();
  const isTls = Boolean(server.security) || ['trojan', 'anytls', 'hysteria2', 'hy2', 'tuic'].includes(proto);
  const isQuic = ['hysteria2', 'hy2', 'hysteria', 'tuic'].includes(proto);
  return {
    nodeId: serverId(server),
    nodeName: serverLabel(server),
    protocol: server.protocol,
    transport: server.transport ?? (isQuic ? 'QUIC' : 'TCP'),
    security: server.security ?? (isTls ? 'TLS' : null),
    compatible: true,
    failureKind: 'ok',
    summary: t('compat.verdict.ok'),
    recommendation: t('compat.securityFootnote'),
    latencyMs: server.pingMs ?? 48,
    canAutoTune: false,
    autoTuned: false,
    appliedModeId: server.compatibilityModeId ?? null,
    appliedModeLabel: server.compatibilityModeId ?? null,
    hasActiveOverride: Boolean(server.compatibilityModeId),
    usesChain: false,
    firstHopName: null,
    capabilities: server.capabilities ?? {
      tlsFragment: isTls && !isQuic,
      ech: isTls && server.security !== 'REALITY',
      smux: ['vless', 'vmess', 'trojan', 'ss'].includes(proto),
      vision: proto === 'vless',
      reality: ['vless', 'vmess', 'trojan'].includes(proto),
      xhttp: proto === 'vless',
      http3: isQuic,
      udp: proto !== 'http' && proto !== 'ssh',
      chains: true,
    },
    steps: [
      {
        id: 'capabilities',
        status: 'ok',
        label: t('compat.capabilitiesHeading'),
        detail: [formatProtocolLabel(server.protocol), server.transport, server.security].filter(Boolean).join(' · '),
        elapsedMs: 1,
      },
    ],
    testedModes: [],
    checkedAtUtc: new Date().toISOString(),
  };
}

export const CompatibilityDialog: React.FC<CompatibilityDialogProps> = ({
  server,
  close,
  onStateUpdated,
}) => {
  const { t, language } = useI18n();
  useDeepSleepBlocker(true);

  const id = serverId(server);
  const displayName = stripFlagEmojis(serverLabel(server));
  const [phase, setPhase] = useState<'checking' | 'tuning' | 'resetting' | 'idle'>('checking');
  const [report, setReport] = useState<NodeCompatibilityReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runDiagnose = useCallback(async () => {
    setPhase('checking');
    setError(null);
    try {
      if (!bridge.isNativeHost) {
        setReport(buildDemoReport(server, t));
        return;
      }
      const next = await bridge.diagnoseNodeCompatibility(id);
      setReport(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('compat.errorFallback'));
    } finally {
      setPhase('idle');
    }
  }, [id, server, t]);

  useEffect(() => {
    void runDiagnose();
  }, [runDiagnose]);

  const handleAutoTune = async () => {
    setPhase('tuning');
    setError(null);
    try {
      const next = await bridge.autoTuneNodeCompatibility(id);
      setReport(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('compat.errorFallback'));
    } finally {
      setPhase('idle');
    }
  };

  const handleResetMode = async () => {
    setPhase('resetting');
    setError(null);
    try {
      if (bridge.isNativeHost) {
        const snap = await bridge.clearNodeCompatibilityOverride(id);
        onStateUpdated?.(snap);
      }
      await runDiagnose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('compat.errorFallback'));
      setPhase('idle');
    }
  };

  const verdictKey = report
    ? VERDICT_KEYS[report.failureKind] ?? (report.compatible ? 'compat.verdict.ok' : 'compat.verdict.no_confirmed_exit')
    : 'compat.dialogTitle';

  const capabilityPills: Array<[boolean | undefined, TranslationKey]> = report
    ? [
        [report.capabilities.tlsFragment, 'compat.cap.tlsFragment'],
        [report.capabilities.ech, 'compat.cap.ech'],
        [report.capabilities.smux, 'compat.cap.smux'],
        [report.capabilities.vision, 'compat.cap.vision'],
        [report.capabilities.reality, 'compat.cap.reality'],
        [report.capabilities.xhttp, 'compat.cap.xhttp'],
        [report.capabilities.http3, 'compat.cap.http3'],
        [report.capabilities.udp, 'compat.cap.udp'],
        [report.capabilities.chains, 'compat.cap.chains'],
      ]
    : [];

  const busy = phase !== 'idle';

  return (
    <Dialog title={t('compat.dialogTitle')} close={close}>
      <div className="compat-diag" data-testid="compat-dialog">
        <div className="text-xs text-zinc-400 truncate" title={displayName}>
          {displayName}
          {' · '}
          {formatProtocolLabel(server.protocol)}
          {server.transport ? ` · ${server.transport}` : ''}
          {server.security ? ` · ${server.security}` : ''}
        </div>

        {busy && !report && (
          <div className="compat-verdict" data-testid="compat-loading">
            <div className="compat-verdict-head">
              <RefreshGlyph busy size={15} />
              <strong>{phase === 'tuning' ? t('compat.tuning') : t('compat.checking')}</strong>
            </div>
          </div>
        )}

        {error && (
          <div className="error-box" role="alert">
            {error}
          </div>
        )}

        {report && (
          <>
            <div
              className="compat-verdict"
              data-ok={report.compatible ? 'true' : 'false'}
              data-failure={report.failureKind}
              data-testid="compat-verdict"
            >
              <div className="compat-verdict-head">
                <span className="compat-dot" data-state={report.compatible ? 'ok' : 'failed'} />
                <strong>{t(verdictKey)}</strong>
                {report.latencyMs ? (
                  <span className="text-xs text-zinc-400 tabular-nums ml-auto">
                    {formatPing(report.latencyMs, language)}
                  </span>
                ) : null}
              </div>
              <p>{report.summary}</p>
              {report.recommendation && <small>{report.recommendation}</small>}
            </div>

            {report.hasActiveOverride && report.appliedModeLabel && (
              <div className="compat-mode-bar" data-testid="compat-active-mode">
                <span>
                  {t('compat.activeModeLabel')}: <strong>{report.appliedModeLabel}</strong>
                </span>
                <button
                  type="button"
                  className="source-mini-btn"
                  data-testid="compat-reset-mode-btn"
                  disabled={busy}
                  onClick={() => void handleResetMode()}
                >
                  {t('compat.resetModeBtn')}
                </button>
              </div>
            )}

            <div className="compat-diag-actions">
              {!report.compatible && report.canAutoTune && (
                <button
                  type="button"
                  className="primary"
                  data-testid="compat-autotune-btn"
                  disabled={busy}
                  onClick={() => void handleAutoTune()}
                >
                  {phase === 'tuning' ? (
                    <>
                      <RefreshGlyph busy size={14} /> {t('compat.tuning')}
                    </>
                  ) : (
                    t('compat.autoTuneBtn')
                  )}
                </button>
              )}
              <button
                type="button"
                className="soft"
                data-testid="compat-recheck-btn"
                disabled={busy}
                onClick={() => void runDiagnose()}
              >
                {phase === 'checking' ? (
                  <>
                    <RefreshGlyph busy size={14} /> {t('compat.checking')}
                  </>
                ) : (
                  t('compat.recheckBtn')
                )}
              </button>
            </div>

            <details className="compat-details" data-testid="compat-details">
              <summary>{t('compat.detailsSummary')}</summary>
              <div className="compat-details-body">
                {report.usesChain && report.firstHopName && (
                  <div>{t('compat.chainHopLabel', { name: report.firstHopName })}</div>
                )}

                <div>
                  <div className="text-[11px] uppercase tracking-wider text-zinc-500 mb-1.5">
                    {t('compat.capabilitiesHeading')}
                  </div>
                  <div className="compat-cap-pills">
                    {capabilityPills
                      .filter(([enabled]) => Boolean(enabled))
                      .map(([, labelKey]) => (
                        <span key={labelKey} className="compat-cap-pill">
                          {t(labelKey)}
                        </span>
                      ))}
                  </div>
                </div>

                {report.steps.length > 0 && (
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-zinc-500 mb-1.5">
                      {t('compat.stepsHeading')}
                    </div>
                    <ul className="compat-step-list">
                      {report.steps.map((step, index) => (
                        <li key={`${step.id}_${index}`} className="compat-step-row">
                          <span className="compat-dot" data-state={step.status} />
                          <div>
                            <strong>{step.label}</strong>
                            <span>{step.detail}</span>
                          </div>
                          {step.elapsedMs ? (
                            <span className="compat-step-ms">{formatPing(step.elapsedMs, language)}</span>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {report.testedModes.length > 0 && (
                  <div>{t('compat.testedModesLabel', { list: report.testedModes.join(', ') })}</div>
                )}

                <p className="compat-footnote">{t('compat.securityFootnote')}</p>
              </div>
            </details>
          </>
        )}
      </div>
    </Dialog>
  );
};
