import { useCallback, useEffect, useRef, useState } from 'react';
import { Camera, Check, Clipboard, FileCode2, FileImage, FileText, Fingerprint, Link2, LockKeyhole, ScanLine, ScanQrCode, SlidersHorizontal, X } from 'lucide-react';
import { bridge } from '../bridge';
import { LANGUAGE_META, SUPPORTED_LANGUAGES, translate, useI18n } from '../i18n';
import { RefreshGlyph, useDeepSleepBlocker, usePresentationState } from '../motion';
import { extractHwidConsentRequest, extractPartialConfirmReport, formatCompatibilityDifference } from '../subscriptions';
import type { EditSubscription, HwidConsentRequest, ImportPreview, SubscriptionChange, SubscriptionImportReport, SubscriptionView } from '../types';
import { Dialog } from './Controls';

export function SourceDialog({ welcome, edit, profile, close, available = [], initialPreview = null }: {
  welcome?: (token: string) => Promise<void>;
  edit: EditSubscription;
  profile?: SubscriptionView;
  close: () => void;
  available?: SubscriptionView[];
  initialPreview?: ImportPreview | null;
}) {
  const { t, language, setLanguage, savingLanguage } = useI18n();
  const [review, setReview] = useState<Awaited<ReturnType<typeof bridge.reviewImport>> | null>(null);
  useDeepSleepBlocker(true);
  const [title, setTitle] = useState(initialPreview?.suggestedTitle || profile?.title || '');
  const [source, setSource] = useState('');
  const [textMode, setTextMode] = useState(false);
  const [link, setLink] = useState('');
  const [preview, setPreview] = useState<ImportPreview | null>(initialPreview);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [camera, setCamera] = useState(false);
  const [hwidConsent, setHwidConsent] = useState<HwidConsentRequest | null>(null);
  const [partialConfirm, setPartialConfirm] = useState<SubscriptionImportReport | null>(null);
  const [pendingChange, setPendingChange] = useState<SubscriptionChange | null>(null);
  const video = useRef<HTMLVideoElement>(null);
  const live = useRef(true);
  const { visible } = usePresentationState();
  useEffect(() => {
    if (welcome && !preview) {
      const frame = requestAnimationFrame(() => document.getElementById('source-input-field')?.focus());
      return () => cancelAnimationFrame(frame);
    }
  }, [!!welcome, preview]);
  const fail = useCallback((ex: unknown) => setError(ex instanceof Error ? ex.message : translate('sourceDialog.qrReadError')), []);
  const forget = () => {
    if (bridge.isNativeHost) void bridge.forgetQr().catch(() => {});
  };
  useEffect(() => {
    if (initialPreview) {
      setPreview(initialPreview);
      setReview(null);
      setPendingChange(null);
      setHwidConsent(null);
      setPartialConfirm(null);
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

  const pickConfigFile = useCallback(async () => {
    setError('');
    if (!bridge.isNativeHost) { setError(translate('sourceDialog.fileDesktopOnly')); return; }
    setBusy(true);
    try {
      const result = await bridge.importConfigFile();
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

  const executeChange = async (payload: SubscriptionChange) => {
    setBusy(true); setError('');
    try {
      if (welcome) {
        setReview(await bridge.reviewImport(payload));
        setPartialConfirm(null);
        setHwidConsent(null);
        setPendingChange(null);
        return;
      }
      await edit(payload);
      setHwidConsent(null);
      setPartialConfirm(null);
      setPendingChange(null);
      close();
    } catch (ex) {
      const partial = extractPartialConfirmReport(ex);
      if (partial && payload.partialMode === undefined) {
        setPendingChange(payload);
        setHwidConsent(null);
        setPartialConfirm(partial);
        return;
      }
      const consent = extractHwidConsentRequest(ex);
      if (consent && payload.hwidConsent === undefined) {
        setPendingChange(payload);
        setPartialConfirm(null);
        setHwidConsent(consent);
      } else {
        setHwidConsent(null);
        setPartialConfirm(null);
        setPendingChange(null);
        fail(ex);
      }
    } finally {
      setBusy(false);
    }
  };

  const submit = async () => {
    if (welcome && !preview) {
      setBusy(true);
      try {
        setPreview(await bridge.inspectSource(source.trim()));
        setSource('');
      } catch (ex) { fail(ex); }
      finally { setBusy(false); }
      return;
    }
    if (welcome && review) {
      setBusy(true);
      try { await welcome(review.token); }
      catch (ex) { setReview(null); fail(ex); }
      finally { setBusy(false); }
      return;
    }
    const payload: SubscriptionChange = {
      action: link ? 'link' : profile ? 'replace' : 'add',
      id: profile?.id,
      title: title.trim(),
      source: preview || link ? undefined : source.trim(),
      importToken: preview?.token,
      matchId: link || undefined,
      enabled: profile?.needsSource ? true : profile?.enabled,
    };
    await executeChange(payload);
  };

  const partialAffectedNodes = partialConfirm
    ? (partialConfirm.nodeDetails ?? []).filter(n => n.status !== 'compatible')
    : [];
  const partialCompatibleCount = partialConfirm?.compatibleNodes ?? 0;
  const partialCount = partialConfirm?.partialNodes ?? 0;
  const incompatibleCount = partialConfirm?.incompatibleNodes ?? 0;

  return <Dialog
    title={
      welcome ? t(review ? 'start.result' : preview ? 'start.source' : 'start.welcome') :
      initialPreview
        ? t('sourceDialog.titleDeepLink')
        : profile
          ? profile.needsSource
            ? t('sourceDialog.titleConnect')
            : t('sourceDialog.titleChange')
          : t('sourceDialog.titleAdd')
    }
    close={() => { if (!busy) close(); }}>
    <form className="source-form" onSubmit={e => {
      e.preventDefault();
      if (!busy && !camera && !hwidConsent && !partialConfirm && (source.trim() || link || preview)) void submit();
    }}
      onPaste={e => {
        if (!busy && !camera && !hwidConsent && !partialConfirm && !review && !preview && e.clipboardData.files[0]?.type.startsWith('image/')) {
          e.preventDefault(); void scan('clipboard');
        }
      }}>
      {partialConfirm && pendingChange ? (
        <div className="hwid-consent-box" data-testid="partial-compat-box">
          <div className="hwid-consent-head">
            <SlidersHorizontal size={20} />
            <div>
              <strong>{t('sourceDialog.partialTitle')}</strong>
              <p className="muted">{t('sourceDialog.partialLead')}</p>
            </div>
          </div>
          <div className="compat-summary-grid">
            <div className="compat-stat" data-kind="compatible">
              <span>{t('compat.statCompatible')}</span>
              <strong>{partialCompatibleCount}</strong>
            </div>
            <div className="compat-stat" data-kind="partial">
              <span>{t('compat.statPartial')}</span>
              <strong>{partialCount}</strong>
            </div>
            <div className="compat-stat" data-kind="incompatible">
              <span>{t('compat.statIncompatible')}</span>
              <strong>{incompatibleCount}</strong>
            </div>
          </div>
          {partialAffectedNodes.length > 0 && (
            <ul className="compat-node-list" data-testid="partial-compat-nodes">
              {partialAffectedNodes.map((node, idx) => (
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
          )}
          {(partialConfirm.ignoredClientSections ?? 0) > 0 && (
            <p className="muted">{t('sourceDialog.partialIgnoredSections', { count: partialConfirm.ignoredClientSections ?? 0 })}</p>
          )}
          {error && <p role="alert" className="error-box">{error}</p>}
          <div className="dialog-actions">
            <button
              type="button"
              className="soft"
              disabled={busy}
              data-testid="partial-compat-cancel"
              onClick={() => {
                setPartialConfirm(null);
                setPendingChange(null);
                setError('');
              }}
            >
              {t('common.cancel')}
            </button>
            {partialCompatibleCount > 0 && (
              <button
                type="button"
                className="soft"
                disabled={busy}
                data-testid="partial-compat-only"
                onClick={() => void executeChange({ ...pendingChange, partialMode: 'compatible-only' })}
              >
                {t('sourceDialog.partialOnlyCompatibleBtn', { count: partialCompatibleCount })}
              </button>
            )}
            <button
              type="button"
              className="primary"
              disabled={busy}
              data-testid="partial-compat-include"
              onClick={() => void executeChange({ ...pendingChange, partialMode: 'include' })}
            >
              {busy ? <RefreshGlyph busy /> : <Check size={16} />}
              {busy ? t('sourceDialog.checking') : t('sourceDialog.partialIncludeBtn')}
            </button>
          </div>
        </div>
      ) : hwidConsent && pendingChange ? (
        <div className="hwid-consent-box" data-testid="hwid-consent-box">
          <div className="hwid-consent-head">
            <Fingerprint size={20} />
            <div>
              <strong>{t('profiles.hwidConsentTitle')}</strong>
              <p className="muted">{t('profiles.hwidConsentOrigin', { origin: hwidConsent.origin })}</p>
            </div>
          </div>
          <p>{t('profiles.hwidConsentDesc')}</p>
          {hwidConsent.deviceLimit != null && hwidConsent.deviceLimit > 0 && (
            <p className="muted">{t('profiles.devicesLimit', { limit: hwidConsent.deviceLimit })}</p>
          )}
          <div className="dialog-actions">
            <button
              type="button"
              className="soft"
              disabled={busy}
              data-testid="hwid-consent-deny"
              onClick={() => {
                setHwidConsent(null);
                setPendingChange(null);
                setError(t('profiles.hwidConsentDeclined'));
              }}
            >
              {t('profiles.hwidConsentDeny')}
            </button>
            <button
              type="button"
              className="primary"
              disabled={busy}
              data-testid="hwid-consent-allow"
              onClick={() => void executeChange({ ...pendingChange, hwidConsent: true })}
            >
              {busy ? <RefreshGlyph busy /> : <Check size={16} />}
              {busy ? t('sourceDialog.checking') : t('profiles.hwidConsentAllow')}
            </button>
          </div>
        </div>
      ) : <>
      {profile?.needsSource && available.length > 0 && <label>{t('sourceDialog.matchLabel')}
        <select value={link} onChange={e => { setLink(e.target.value); setError(''); setCamera(false); }}>
          <option value="">{t('sourceDialog.addNewLink')}</option>
          {available.map(p => <option key={p.id} value={p.id}>{p.title}</option>)}
        </select>
      </label>}
      {!link && <>
        {welcome && !preview && <>
          <div className="start-language">
            {t('settings.languageTitle')}
            <select aria-label={t('settings.languageTitle')} value={language} disabled={savingLanguage}
              onChange={e => void setLanguage(e.target.value as typeof language)}>
              {SUPPORTED_LANGUAGES.map(code => <option key={code} value={code}>{LANGUAGE_META[code].nativeLabel}</option>)}
            </select>
          </div>
          <p className="muted">{t('start.help')}</p>
        </>}
        {!welcome && <label>{t('profiles.nameLabel')} <span className="muted"> · {t('common.optional')}</span>
          <div className="field"><input value={title} autoComplete="off" maxLength={80}
            onChange={e => setTitle(e.target.value)} placeholder={t('sourceDialog.titlePlaceholder')} /></div>
        </label>}
        {preview ? (
          <div className="qr-success" data-testid="import-preview">
            {preview.scheme === 'file' ? <FileCode2 size={21} /> : preview.scheme ? <Link2 size={21} /> : <ScanQrCode size={23} />}<div><strong>
              {welcome ? t(preview.isLocal ? 'start.config' : 'start.address') : preview.scheme === 'file'
                ? t('sourceDialog.fileReady')
                : preview.scheme
                  ? t('sourceDialog.linkReady', { scheme: preview.scheme })
                  : t('sourceDialog.qrRecognized')}
            </strong>
              <p>{preview.description}</p></div>
            <button type="button" className="icon-btn" aria-label={preview.scheme ? t('sourceDialog.resetLinkAria') : t('sourceDialog.resetQrAria')}
              disabled={busy} onClick={() => { forget(); setPreview(null); setReview(null); setError(''); }}><X size={16} /></button>
          </div>
        ) : camera ? (
          <div className="camera-frame"><video ref={video} muted playsInline />
            <i aria-hidden /><button type="button" className="soft" onClick={() => setCamera(false)}>{t('sourceDialog.stopCamera')}</button>
          </div>
        ) : <>
          <div>
            <div className="source-input-head">
              <label htmlFor="source-input-field">{t('sourceDialog.sourceLabel')}</label>
              <div className="source-input-actions">
                <button
                  type="button"
                  className="source-mini-btn"
                  data-testid="import-config-file-btn"
                  disabled={busy}
                  onClick={() => void pickConfigFile()}
                >
                  <FileCode2 size={13} />{t('sourceDialog.fromFileBtn')}
                </button>
                <button
                  type="button"
                  className="source-mini-btn"
                  data-testid="source-paste-text-toggle"
                  aria-pressed={textMode}
                  disabled={busy}
                  onClick={() => { setError(''); setTextMode(v => !v); }}
                >
                  <FileText size={13} />{textMode ? t('sourceDialog.singleLineBtn') : t('sourceDialog.pasteTextBtn')}
                </button>
              </div>
            </div>
            {textMode ? (
              <textarea
                id="source-input-field"
                className="source-textarea"
                data-testid="source-config-textarea"
                spellCheck={false}
                value={source}
                onChange={e => { setError(''); setSource(e.target.value); }}
                placeholder={t('sourceDialog.textPlaceholder')}
              />
            ) : (
              <div className="field"><Link2 size={16} /><input id="source-input-field" type="password" autoComplete="off" spellCheck={false}
                value={source}
                onPaste={e => {
                  const pasted = e.clipboardData.getData('text');
                  const trimmed = pasted.trimStart();
                  if (pasted.includes('\n') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
                    e.preventDefault();
                    setError('');
                    setTextMode(true);
                    setSource(pasted);
                  }
                }}
                onChange={e => {setError(''); setSource(e.target.value);}} placeholder={t(welcome ? 'start.placeholder' : 'sourceDialog.sourcePlaceholder')} /></div>
            )}
          </div>
          <div><p className="mb-2">{t('sourceDialog.scanQrHeading')}</p>
            <div className="qr-methods">
              {([['screen', ScanLine, t('sourceDialog.qrScreen')], ['clipboard', Clipboard, t('sourceDialog.qrClipboard')], ['file', FileImage, t('sourceDialog.qrFile')],
                ['camera', Camera, t('sourceDialog.qrCamera')]] as const).map(([mode, Icon, text]) => <button key={mode}
                  type="button" disabled={busy} onClick={() => void scan(mode)}><Icon size={20} strokeWidth={1.6} />{text}</button>)}
            </div>
          </div>
        </>}
        {review && <div role="status" data-testid="import-result">
          <strong>{t('start.count', { count: review.count })}</strong>
          {review.skipped > 0 && <p>{t('start.skipped', { count: review.skipped })}</p>}
          {review.redirected && <p>{t('start.redirect')}</p>}
        </div>}
        {welcome && preview && !review && <p>{t(preview.isLocal ? 'start.local' : 'start.remote')}</p>}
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
            : welcome ? t(review ? 'common.add' : preview ? 'start.review' : 'start.continue')
            : link
              ? t('sourceDialog.matchBtn')
              : profile
                ? t('common.save')
                : preview?.isLocal
                  ? t('sourceDialog.addServerBtn')
                  : t('common.add')}
        </button>
      </div>
      </>}
    </form>
  </Dialog>;
}
