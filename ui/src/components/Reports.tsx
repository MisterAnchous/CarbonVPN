import { useEffect, useState } from 'react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { Dialog } from './Controls';
import { SwitchThumb, useDeepSleepBlocker } from '../motion';
import { words } from '../i18n/locales/reports';

type Choice = { decided: boolean; clientId: string | null };

export function Reports({ prompt = false }: { prompt?: boolean }) {
  const { language } = useI18n();
  const w = words[language];
  const [choice, setChoice] = useState<Choice | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [copied, setCopied] = useState(false);
  useDeepSleepBlocker(busy || (prompt && choice?.decided === false));
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);
  useEffect(() => {
    if (!bridge.isNativeHost) return;
    let alive = true;
    const refresh = () => {
      void bridge.invoke<Choice | null>('getReports')
        .then(c => { if (alive) setChoice(c); })
        .catch(() => { if (alive) setError(true); });
    };
    refresh();
    window.addEventListener('reports-changed', refresh);
    return () => { alive = false; window.removeEventListener('reports-changed', refresh); };
  }, []);
  useEffect(() => {
    if (!prompt || !choice?.clientId) return;
    const lastFault = new Map<string, number>();
    const report = (kind: 'script' | 'promise' | 'stall') => {
      const now = performance.now();
      if (now - (lastFault.get(kind) ?? -Infinity) < 5000) return;
      lastFault.set(kind, now);
      void bridge.invoke('reportUiFault', { kind }, 5000).catch(() => {});
    };
    const script = () => report('script');
    const promise = () => report('promise');
    window.addEventListener('error', script);
    window.addEventListener('unhandledrejection', promise);
    let last = performance.now();
    const reset = () => { last = performance.now(); };
    document.addEventListener('visibilitychange', reset);
    const timer = window.setInterval(() => {
      if (performance.now() - last > 15000 && document.visibilityState === 'visible') report('stall');
      reset();
    }, 5000);
    return () => {
      window.removeEventListener('error', script);
      window.removeEventListener('unhandledrejection', promise);
      document.removeEventListener('visibilitychange', reset);
      window.clearInterval(timer);
    };
  }, [prompt, choice?.clientId]);
  const save = async (enabled: boolean) => {
    setBusy(true); setError(false); setCopied(false);
    try {
      const next = await bridge.invoke<Choice>('setReports', { enabled });
      setChoice(next);
      window.dispatchEvent(new Event('reports-changed'));
    } catch {
      // A broken profile directory must not trap the user in the consent dialog.
      if (prompt && !enabled) setChoice({ decided: true, clientId: null });
      setError(true);
    } finally { setBusy(false); }
  };
  if (!choice) return !prompt && error ? <p role="alert" className="error-box">{w.error}</p> : null;
  if (prompt) return !choice.decided ? <Dialog title={w.title} close={() => { if (!busy) void save(false); }}>
    <p className="mb-3 text-sm text-zinc-200 leading-relaxed">{w.intro}</p>
    <p className="text-xs text-zinc-400 leading-relaxed">{w.text}</p>
    {error && <p role="alert" className="text-red-300">{w.error}</p>}
    <div className="mt-5 flex flex-wrap justify-end gap-3">
      <button className="soft" disabled={busy} onClick={() => void save(false)}>{w.no}</button>
      <button className="soft" disabled={busy} onClick={() => void save(true)}>{w.yes}</button>
    </div>
  </Dialog> : null;
  return <div className="p-5 rounded-2xl bg-[#121215] border border-zinc-800/80 space-y-3">
    <div className="flex items-center justify-between gap-3 text-sm font-bold">
      <span>{w.toggle}</span>
      <button type="button" role="switch" aria-checked={!!choice.clientId} aria-label={w.toggle}
        aria-describedby="reports-help" disabled={busy} onClick={() => void save(!choice.clientId)}
        className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${choice.clientId ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'}`}>
        <SwitchThumb checked={!!choice.clientId} />
      </button>
    </div>
    <p id="reports-help" className="text-xs text-zinc-400 leading-relaxed">{w.intro} {w.text}</p>
    {choice.clientId && <div className="flex items-center flex-wrap gap-2 text-xs text-zinc-300">
      {w.id} <code className="select-all tracking-wider">{choice.clientId}</code>
      <button className="soft" onClick={() => void navigator.clipboard.writeText(choice.clientId!)
        .then(() => setCopied(true)).catch(() => setError(true))}>{copied ? w.copied : w.copy}</button>
    </div>}
    <button className="soft" onClick={() => void bridge.invoke('openFeedback').catch(() => setError(true))}>{w.feedback}</button>
    {error && <p role="alert" className="text-red-300">{w.error}</p>}
  </div>;
}
