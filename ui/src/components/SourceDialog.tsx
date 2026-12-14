import { useCallback, useEffect, useRef, useState } from 'react';
import { Camera, Check, Clipboard, FileImage, Link2, LockKeyhole, ScanLine, ScanQrCode, X } from 'lucide-react';
import { bridge } from '../bridge';
import { translate, useI18n } from '../i18n';
import { RefreshGlyph, usePresentationState } from '../motion';
import type { EditSubscription, ImportPreview, SubscriptionView } from '../types';
import { Dialog } from './Controls';

export function SourceDialog({ edit, profile, close, available = [], initialPreview = null }: {
  edit: EditSubscription;
  profile?: SubscriptionView;
  close: () => void;
  available?: SubscriptionView[];
  initialPreview?: ImportPreview | null;
}) {
  const { t } = useI18n();
  const [title, setTitle] = useState(initialPreview?.suggestedTitle || profile?.title || '');
  const [source, setSource] = useState('');
  const [link, setLink] = useState('');
  const [preview, setPreview] = useState<ImportPreview | null>(initialPreview);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [camera, setCamera] = useState(false);
  const video = useRef<HTMLVideoElement>(null);
  const live = useRef(true);
  const { visible } = usePresentationState();
  const fail = useCallback((ex: unknown) => setError(ex instanceof Error ? ex.message : translate('sourceDialog.qrReadError')), []);
  const forget = () => {
    if (bridge.isNativeHost) void bridge.forgetQr().catch(() => {});
  };
  useEffect(() => {
    if (initialPreview) {
      setPreview(initialPreview);
      setSource('');
      setError('');
      if (initialPreview.suggestedTitle) {
        setTitle(initialPreview.suggestedTitle);
      }
    }
  }, [initialPreview]);

  useEffect(() => {
    live.current = true;
    return () => { live.current = false; forget(); };
  }, []);
  const scan = useCallback(async (mode: 'screen' | 'clipboard' | 'file' | 'camera') => {
    setError('');
    if (!bridge.isNativeHost) { setError(translate('sourceDialog.scanDesktopOnly')); return; }
    if (mode === 'camera') { setCamera(true); return; }
    setBusy(true);
    try {
      const result = await bridge.scanQr(mode);
      if (live.current && result) {
        setSource('');
        setPreview(result);
        if (result.suggestedTitle) {
          setTitle(prev => (prev.trim() ? prev : result.suggestedTitle!));
        }
      }
    } catch (ex) { fail(ex); }
    finally { setBusy(false); }
  }, [fail]);

  useEffect(() => {
    if (!camera) return;
    if (!visible) { setCamera(false); return; }
    let disposed = false, stream: MediaStream | undefined, timer = 0;
    const stop = () => stream?.getTracks().forEach(t => t.stop());
    const frame = async () => {
      const el = video.current;
      if (disposed || !el) return;
      if (el.videoWidth && el.videoHeight && el.readyState >= 2) {
        const canvas = document.createElement('canvas');
        const ratio = Math.min(1, 960 / el.videoWidth);
        canvas.width = Math.round(el.videoWidth * ratio);
        canvas.height = Math.round(el.videoHeight * ratio);
        canvas.getContext('2d')!.drawImage(el, 0, 0, canvas.width, canvas.height);
        try {
          const result = await bridge.scanQr('camera', canvas.toDataURL('image/jpeg', .88).split(',')[1]);
          if (disposed) { forget(); return; }
          if (result) {
            stop(); setSource(''); setPreview(result); setCamera(false);
            if (result.suggestedTitle) {
              setTitle(prev => (prev.trim() ? prev : result.suggestedTitle!));
            }
            return;
          }
        } catch (ex) {
          if (!disposed) { fail(ex); setCamera(false); }
          return;
        }
      }
      if (!disposed) timer = window.setTimeout(frame, 320);
    };
    void (async () => {
      try {
        await bridge.beginCamera();
        if (disposed) return;
        stream = await navigator.mediaDevices.getUserMedia({ audio: false, video: { width: { ideal: 1280 } } });
        if (disposed || !video.current) { stop(); return; }
        video.current.srcObject = stream;
        await video.current.play();
        void frame();
      } catch {
        if (!disposed) {
          setCamera(false);
          setError(translate('sourceDialog.cameraUnavailable'));
        }
      }
    })();
    const timeout = window.setTimeout(() => { setCamera(false); setError(translate('sourceDialog.scanTimeout')); }, 60000);
    return () => { disposed = true; window.clearTimeout(timer); window.clearTimeout(timeout); stop(); };
  }, [camera, visible, fail]);

  const submit = async () => {
    setBusy(true); setError('');
    try {
      await edit({ action: link ? 'link' : profile ? 'replace' : 'add', id: profile?.id,
        title: title.trim(), source: preview || link ? undefined : source.trim(),
        importToken: preview?.token, matchId: link || undefined, enabled: profile?.needsSource ? true : profile?.enabled });
      close();
    } catch (ex) { fail(ex); }
    finally { setBusy(false); }
  };

  return <Dialog
    title={
      initialPreview
        ? t('sourceDialog.titleDeepLink')
        : profile
          ? profile.needsSource
            ? t('sourceDialog.titleConnect')
            : t('sourceDialog.titleChange')
          : t('sourceDialog.titleAdd')
    }
    close={() => { if (!busy) close(); }}>
    <form className="source-form" onSubmit={e => { e.preventDefault(); if (!busy && !camera && (source.trim() || link || preview)) void submit(); }}
      onPaste={e => {
        if (!busy && !camera && e.clipboardData.files[0]?.type.startsWith('image/')) {
          e.preventDefault(); void scan('clipboard');
        }
      }}>
      {profile?.needsSource && available.length > 0 && <label>{t('sourceDialog.matchLabel')}
        <select value={link} onChange={e => { setLink(e.target.value); setError(''); setCamera(false); }}>
          <option value="">{t('sourceDialog.addNewLink')}</option>
          {available.map(p => <option key={p.id} value={p.id}>{p.title}</option>)}
        </select>
      </label>}
      {!link && <>
        <label>{t('profiles.nameLabel')} <span className="muted"> · {t('common.optional')}</span>
          <div className="field"><input value={title} autoComplete="off" maxLength={80}
            onChange={e => setTitle(e.target.value)} placeholder={t('sourceDialog.titlePlaceholder')} /></div>
        </label>
        {preview ? (
          <div className="qr-success" data-testid="import-preview">
            {preview.scheme ? <Link2 size={21} /> : <ScanQrCode size={23} />}<div><strong>
              {preview.scheme ? t('sourceDialog.linkReady', { scheme: preview.scheme }) : t('sourceDialog.qrRecognized')}
            </strong>
              <p>{preview.description}</p></div>
            <button type="button" className="icon-btn" aria-label={preview.scheme ? t('sourceDialog.resetLinkAria') : t('sourceDialog.resetQrAria')}
              onClick={() => { forget(); setPreview(null); }}><X size={16} /></button>
          </div>
        ) : camera ? (
          <div className="camera-frame"><video ref={video} muted playsInline />
            <i aria-hidden /><button type="button" className="soft" onClick={() => setCamera(false)}>{t('sourceDialog.stopCamera')}</button>
          </div>
        ) : <>
          <label>{t('sourceDialog.sourceLabel')}
            <div className="field"><Link2 size={16} /><input type="password" autoComplete="off" spellCheck={false}
              value={source} onChange={e => {setError(''); setSource(e.target.value);}} placeholder={t('sourceDialog.sourcePlaceholder')} /></div>
          </label>
          <div><p className="mb-2">{t('sourceDialog.scanQrHeading')}</p>
            <div className="qr-methods">
              {([['screen', ScanLine, t('sourceDialog.qrScreen')], ['clipboard', Clipboard, t('sourceDialog.qrClipboard')], ['file', FileImage, t('sourceDialog.qrFile')],
                ['camera', Camera, t('sourceDialog.qrCamera')]] as const).map(([mode, Icon, text]) => <button key={mode}
                  type="button" disabled={busy} onClick={() => void scan(mode)}><Icon size={20} strokeWidth={1.6} />{text}</button>)}
            </div>
          </div>
        </>}
        <p className="privacy-note"><LockKeyhole size={14} />{t('sourceDialog.privacyNote')}</p>
      </>}
      {link && <p className="muted">{t('sourceDialog.matchNote')}</p>}
      {error && <p role="alert" className="error-box">{error}</p>}
      <div className="dialog-actions">
        <button type="button" className="soft" disabled={busy} onClick={close}>{t('common.cancel')}</button>
        <button className="primary" type="submit" disabled={busy || camera || (!source.trim() && !preview && !link)}>
          {busy ? <RefreshGlyph busy /> : <Check size={16} />}
          {busy
            ? t('sourceDialog.checking')
            : link
              ? t('sourceDialog.matchBtn')
              : profile
                ? t('common.save')
                : preview?.isLocal
                  ? t('sourceDialog.addServerBtn')
                  : t('common.add')}
        </button>
      </div>
    </form>
  </Dialog>;
}
