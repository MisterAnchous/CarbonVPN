import { useState } from 'react';
import { FileDown } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import { Dialog } from './Controls';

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
