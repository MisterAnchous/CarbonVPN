import { createContext, useContext, useState } from 'react';
import { words } from '../i18n/locales/reports';
import { FileDown, FileText, FolderOpen, LifeBuoy, Send } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import { Dialog } from './Controls';

export const HelpContext = createContext<() => void>(() => {});

export function HelpButton() {
  const open = useContext(HelpContext);
  const { t } = useI18n();
  return <button type="button" className="soft" data-help-error="" onClick={open}>{t('help.title')}</button>;
}

export function Diagnostics() {
  const { t } = useI18n();
  const [report, setReport] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  useDeepSleepBlocker(busy || !!report);
  async function run() {
    setBusy(true);
    setError(false);
    try {
      if (!report) setReport(await bridge.previewDiagnostics());
      else if (await bridge.saveDiagnostics()) setReport('');
    } catch { setError(true); }
    finally { setBusy(false); }
  }
  const close = () => { if (!busy) { setReport(''); setError(false); } };
  const problem = error && <p className="error-box" role="alert">{t('start.exportError')}</p>;
  return <div>
    <button className="soft" data-testid="diagnostics" disabled={busy} onClick={() => void run()}>
      <FileDown size={16} />{t('start.diagnostics')}
    </button>
    {report ? <Dialog title={t('start.diagnostics')} close={close}>
      <div className="source-form">
        <p>{t('start.privacy')}</p>
        <pre className="diagnostic-preview" tabIndex={0}>{report}</pre>
        {problem}
        <div className="dialog-actions">
          <button className="soft" disabled={busy} onClick={close}>{t('common.cancel')}</button>
          <button className="primary" disabled={busy} onClick={() => void run()}>{t('common.save')}</button>
        </div>
      </div>
    </Dialog> : problem}
  </div>;
}

export function Support() {
  const { t, language } = useI18n();
  const [created, setCreated] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function run(file: boolean) {
    setError(''); setBusy(true);
    try {
      if (file) {
        if (!await bridge.invoke<boolean>('supportFile', { create: !created })) throw new Error();
        setCreated(true);
      } else await bridge.invoke('openFeedback');
    } catch { setError(file ? t('start.exportError') : words[language].error); }
    finally { setBusy(false); }
  }
  return <section className="card pad">
    <div className="setting row"><LifeBuoy size={18}/><div><b>{t('reports.support')}</b><small>{t('reports.ask')}</small></div>
      <button className="btn push" disabled={busy} onClick={()=>void run(false)}><Send size={15}/>{words[language].feedback}</button></div>
    <div className="setting row"><FileText size={18}/><div><b>{t('reports.local')}</b><small>{t('reports.localHint')}</small></div>
      <button className="btn push" disabled={busy} data-testid="support-file" onClick={()=>void run(true)}>
        <FolderOpen size={16}/>{t(created ? 'reports.show':'reports.create')}</button></div>
    {error && <p role="alert" className="error-box">{error}</p>}
  </section>;
}
