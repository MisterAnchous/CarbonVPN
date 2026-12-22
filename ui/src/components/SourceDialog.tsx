import { HelpButton } from './Diagnostics';
import { ImportConfirmation, importPrompt, type ImportPrompt } from './ImportConfirmation';
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { Camera, Check, Clipboard, FileCode2, FileImage, FileText, Link2, LockKeyhole, ScanLine, ScanQrCode, X } from 'lucide-react';
import { bridge } from '../bridge';
import { LANGUAGE_META, SUPPORTED_LANGUAGES, translate, useI18n } from '../i18n';
import { RefreshGlyph, useDeepSleepBlocker, usePresentationState } from '../motion';
import type { AppStateSnapshot, ConnectionMode, EditSubscription, ImportPreview, SubscriptionChange, SubscriptionView } from '../types';
import { Dialog } from './Controls';

export type FirstOptions = { recovery: boolean; autoUpdate: boolean; autostart: boolean; mode: ConnectionMode; allowMetered?: boolean };

export function SourceDialog({ welcome, state, settings, withoutSubscription, customDataFolder, edit, profile, close, available = [], initialPreview = null }: {
  withoutSubscription?: () => void;
  state: AppStateSnapshot;
  settings?: () => void;
  welcome?: (token: string, options: FirstOptions) => Promise<void>;
  customDataFolder?: boolean;
  edit: EditSubscription;
  profile?: SubscriptionView;
  close: () => void;
  available?: SubscriptionView[];
  initialPreview?: ImportPreview | null;
}) {
  const { t, language, setLanguage, savingLanguage } = useI18n();
  const setup = welcome ? state : undefined;
  const sourceId = useId();
  const privacyId = useId();
  const reviewId = useId();
  const coverageId = useId();
  const [review, setReview] = useState<Awaited<ReturnType<typeof bridge.reviewImport>> | null>(null);
  const [meteredToken, setMeteredToken] = useState<string | null>(null);
  const route = setup ? review?.firstRoute ?? 'automatic' : 'automatic';
  const metered = route === 'metered' && meteredToken === review?.token;
  const cannotStart = route === 'unavailable' || (route === 'metered' && !metered);
  useDeepSleepBlocker(true);
  const [title, setTitle] = useState(initialPreview?.suggestedTitle || profile?.title || '');
  const [source, setSource] = useState('');
  const [other, setOther] = useState(!welcome);
  const allowStartup = setup?.autostartStatus === 'off' || setup?.autostartStatus === 'current';
  const [options, setOptions] = useState<FirstOptions>(() => ({
    mode: (setup?.serviceModeAvailable || setup?.isElevated) && setup.connectionMode !== 'SystemProxy' ? 'Tun' : 'SystemProxy',
    autostart: allowStartup, autoUpdate: true, recovery: true,
  }));
  const [textMode, setTextMode] = useState(false);
  const [link, setLink] = useState('');
  const [preview, setPreview] = useState<ImportPreview | null>(initialPreview);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [camera, setCamera] = useState(false);
  const [prompt, setPrompt] = useState<ImportPrompt | null>(null);
  const video = useRef<HTMLVideoElement>(null);
  const primary = useRef<HTMLButtonElement>(null);
  const pending = useRef<object | null>(null);
  const staged = useRef(initialPreview?.token);
  const { visible } = usePresentationState();
  useEffect(() => {
    if (prompt || camera || busy) return;
    const frame = requestAnimationFrame(() => {
      if (preview) primary.current?.focus({ preventScroll: true });
      else if (welcome) document.getElementById(error ? 'source-input-field' : 'paste-link')?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [!!welcome, preview, review, prompt, camera, busy]);
  const fail = useCallback((ex: unknown) => setError(ex instanceof Error ? ex.message : translate('sourceDialog.qrReadError')), []);
  const forget = (token?: string) => {
    if (token && bridge.isNativeHost) void bridge.forgetQr(token).catch(() => {});
  };
  const showPreview = useCallback((result: ImportPreview) => {
    staged.current = result.token;
    setSource('');
    setPreview(result);
    setTitle(prev => prev.trim() ? prev : result.suggestedTitle || '');
  }, []);
  useEffect(() => {
    if (!initialPreview) return;
    // A link opened while a different source was being checked owns this
    // dialog now. Do not display the old result or reuse its consent.
    pending.current = null;
    setBusy(false);
    setCamera(false);
    setReview(null);
    setPrompt(null);
    setError('');
    showPreview(initialPreview);
    setTitle(initialPreview.suggestedTitle || '');
  }, [initialPreview, showPreview]);
  useEffect(() => () => {
    pending.current = null;
    forget(staged.current);
  }, []);

  const run = async (work: (current: () => boolean) => Promise<void>) => {
    if (pending.current) return;
    const job = {};
    pending.current = job;
    const current = () => pending.current === job;
    setError('');
    setBusy(true);
    try { await work(current); }
    catch (ex) { if (current()) fail(ex); }
    finally {
      if (current()) {
        pending.current = null;
        setBusy(false);
      }
    }
  };
  const stage = async (read: () => Promise<ImportPreview | null>, current: () => boolean) => {
    const result = await read();
    if (!result) return;
    if (current()) showPreview(result);
    else forget(result.token);
  };
  const scan = (mode: 'screen' | 'clipboard' | 'file' | 'camera') => {
    if (!bridge.isNativeHost) { setError(t('sourceDialog.scanDesktopOnly')); return; }
    if (mode === 'camera') { setError(''); setCamera(true); return; }
    return run(current => stage(() => bridge.scanQr(mode), current));
  };

  const pickConfigFile = () => {
    if (!bridge.isNativeHost) { setError(t('sourceDialog.fileDesktopOnly')); return; }
    return run(current => stage(() => bridge.importConfigFile(), current));
  };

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
          if (disposed) { forget(result?.token); return; }
          if (result) {
            stop(); showPreview(result); setCamera(false);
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
  }, [camera, visible, fail, showPreview]);

  const needsPreview = !link && !preview && (welcome || bridge.isNativeHost);
  const checking = !!preview && !link && !review;
  const canCancel = !busy || checking;

  const executeChange = (payload: SubscriptionChange) => run(async current => {
    try {
      if (checking) {
        const result = await bridge.reviewImport(payload);
        if (current()) { setReview(result); setPrompt(null); }
      } else if (welcome && review) {
        if (cannotStart) return;
        await welcome(review.token, {
          ...options, autoUpdate: options.autoUpdate && !preview?.isLocal,
          recovery: route === 'automatic' && options.recovery, allowMetered: metered || undefined,
        });
      } else {
        await edit(payload, review?.token);
        if (current()) close();
      }
    } catch (ex) {
      if (!current()) return;
      setReview(null);
      const next = importPrompt(payload, ex);
      setPrompt(next);
      if (!next) fail(ex);
    }
  });

  const pasteLink = () => run(async current => {
    const pasted = await navigator.clipboard?.readText?.().catch(() => '');
    if (!current()) return;
    if (!pasted?.trim()) {
      setOther(true);
      setError(t('start.clipboard'));
      return;
    }
    try { await stage(() => bridge.inspectSource(pasted.trim()), current); }
    catch (ex) {
      if (current()) setOther(true);
      throw ex;
    }
  });

  const submit = () => {
    if (needsPreview) return run(current => stage(() => bridge.inspectSource(source.trim()), current));
    return executeChange({
      action: link ? 'link' : profile ? 'replace' : 'add',
      id: profile?.id,
      title: title.trim(),
      source: preview || link ? undefined : source.trim(),
      importToken: preview?.token,
      matchId: link || undefined,
      enabled: profile?.needsSource ? true : profile?.enabled,
      autoUpdate: review && !profile && !preview?.isLocal ? options.autoUpdate : undefined,
    });
  };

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
    close={() => { if (canCancel) close(); }}>
    <form className="source-form" onKeyDown={e => {
      if (e.key === 'Enter' && e.repeat && e.target instanceof HTMLButtonElement) e.preventDefault();
    }} onSubmit={e => {
      e.preventDefault();
      if (!busy && !camera && !prompt && (source.trim() || link || preview)) void submit();
    }}
      onPaste={e => {
        if (!busy && !camera && !prompt && !review && !preview && e.clipboardData.files[0]?.type.startsWith('image/')) {
          e.preventDefault(); void scan('clipboard');
        }
      }}>
      {prompt ? (
        <ImportConfirmation prompt={prompt} busy={busy} submit={executeChange}
          cancel={() => {
            setPrompt(null);
            setError(prompt.kind === 'identity' ? t('profiles.hwidConsentDeclined') : '');
          }} />
      ) : <>
        <div className="source-fields" key={review?.token ?? preview?.token}>
          {profile?.needsSource && available.length > 0 && <label>{t('sourceDialog.matchLabel')}
            <select value={link} disabled={busy || !!review} onChange={e => { setLink(e.target.value); setError(''); setCamera(false); }}>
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
              <button type="button" className="primary quick-paste" id="paste-link" disabled={busy} onClick={() => void pasteLink()}>
                <Clipboard size={18} />{t('start.paste')}
              </button>
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <button type="button" className="soft" disabled={busy} aria-expanded={other}
                  onClick={() => setOther(!other)}>{t('start.more')}</button>
                {settings && <button type="button" className="soft" data-testid="welcome-settings" disabled={busy}
                  onClick={() => { close(); settings(); }}>{t('settings.title')}</button>}
              </div>
              <details><summary>{t('start.helpTitle')}</summary><p className="muted">{t('start.helpBody')}</p></details>
              {customDataFolder && <p data-testid="custom-data-hint">{t('profiles.customFolder')}</p>}
            </>}
            {!welcome && <label>{t('profiles.nameLabel')} <span className="muted"> · {t('common.optional')}</span>
              <div className="field"><input value={title} autoComplete="off" maxLength={80} disabled={busy || !!review}
                onChange={e => setTitle(e.target.value)} placeholder={t('sourceDialog.titlePlaceholder')} /></div>
            </label>}
            {preview ? (
              <div className="qr-success" role="status" data-testid="import-preview">
                {preview.scheme === 'file' ? <FileCode2 size={21} /> : preview.scheme ? <Link2 size={21} /> : <ScanQrCode size={23} />}<div><strong>
                  {welcome ? t(preview.isLocal ? 'start.config' : 'start.address') : preview.scheme === 'file'
                    ? t('sourceDialog.fileReady')
                    : preview.scheme
                      ? t('sourceDialog.linkReady', { scheme: preview.scheme })
                      : t('sourceDialog.qrRecognized')}
                </strong>
                  <p id={sourceId}>{preview.description}</p></div>
                <button type="button" className="icon-btn" aria-label={preview.scheme ? t('sourceDialog.resetLinkAria') : t('sourceDialog.resetQrAria')}
                  disabled={busy} onClick={() => {
                    forget(preview.token);
                    staged.current = undefined;
                    if (title === preview.suggestedTitle) setTitle(profile?.title || '');
                    setPreview(null); setReview(null); setError('');
                  }}><X size={16} /></button>
              </div>
            ) : camera ? (
              <div className="camera-frame"><video ref={video} muted playsInline />
                <i aria-hidden /><button type="button" className="soft" onClick={() => setCamera(false)}>{t('sourceDialog.stopCamera')}</button>
              </div>
            ) : other && <>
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
                    disabled={busy}
                    value={source}
                    onChange={e => { setError(''); setSource(e.target.value); }}
                    placeholder={t('sourceDialog.textPlaceholder')}
                  />
                ) : (
                  <div className="field"><Link2 size={16} /><input id="source-input-field" type="password" autoComplete="off" spellCheck={false}
                    disabled={busy}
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
            {review && <div id={reviewId} role="status" data-testid="import-result">
              <strong>{t('start.count', { count: review.count })}</strong>
              {review.skipped > 0 && <p>{t('start.skipped', { count: review.skipped })}</p>}
              {review.redirected && <p>{t('start.redirect')}</p>}
              {route !== 'automatic' && <p data-first-route="">{t(route === 'fixed' ? 'start.fixed' :
                route === 'metered' ? 'start.metered' : 'start.unavailable')}</p>}
            </div>}
            {review && route !== 'unavailable' && (setup || !profile && !preview?.isLocal) && <div className="setup-options">
              {route === 'metered' && <label><input type="checkbox" data-allow-metered="" checked={metered} disabled={busy}
                onChange={e => setMeteredToken(e.target.checked ? review.token : null)} />{t('start.allowMetered')}</label>}
              {setup && <p id={coverageId}>{t(options.mode === 'Tun' ? 'start.all' : 'start.proxyOnly')}</p>}
              {setup && <label><input type="checkbox" checked={options.autostart} disabled={busy || !allowStartup}
                onChange={e => setOptions({ ...options, autostart: e.target.checked })} />{t('simple.startup')}</label>}
              {setup && !allowStartup && <p className="muted">{t('start.autostartFailed')}</p>}
              {!preview?.isLocal && <label><input type="checkbox" checked={options.autoUpdate} disabled={busy}
                onChange={e => setOptions({ ...options, autoUpdate: e.target.checked })} />{t('start.updateLink')}</label>}
              {setup && route === 'automatic' && <label><input type="checkbox" data-backup-choice="" checked={options.recovery} disabled={busy}
                onChange={e => setOptions({ ...options, recovery: e.target.checked })} />{t('start.backup')}</label>}
              {setup && <details><summary>{t('start.mode')}</summary>
                <select aria-label={t('start.mode')} disabled={busy} value={options.mode}
                  onChange={e => setOptions({ ...options, mode: e.target.value as ConnectionMode })}>
                  <option value="Tun">{t('settings.connModeTun')}</option>
                  <option value="SystemProxy">{t('settings.connModeProxy')}</option>
                </select>
              </details>}
            </div>}
            {preview && !review && <p id={privacyId} data-testid="import-privacy">
              {t(preview.isLocal ? 'start.local' : 'start.remote')}
            </p>}
            {(!welcome || !!preview && !review || other && !preview) &&
              <p className="privacy-note"><LockKeyhole size={14} />{t('sourceDialog.privacyNote')}</p>}
          </>}
          {link && <p className="muted">{t('sourceDialog.matchNote')}</p>}
          {welcome && !preview && !camera && withoutSubscription &&
            <button type="button" className="soft w-full" disabled={busy}
              onClick={() => { close(); withoutSubscription(); }}>{t('zap.skip')}</button>}
          {error && <><p role="alert" className="error-box" tabIndex={0}>{error}</p><HelpButton /></>}
        </div>
        {(!welcome || other || preview) && <div className="dialog-actions">
          <button type="button" className="soft" disabled={!canCancel} onClick={close}>{t('common.cancel')}</button>
          <button ref={primary} className="primary" type="submit" aria-busy={busy}
            aria-describedby={preview && !link ? [sourceId, review ? reviewId : privacyId, review && setup && route !== 'unavailable' && coverageId].filter(Boolean).join(' ') : undefined}
            onClick={event => { if (event.detail > 1) event.preventDefault(); }}
            disabled={busy || camera || cannotStart || (!source.trim() && !preview && !link)}>
            {busy ? <RefreshGlyph busy /> : <Check size={16} />}
            {busy
              ? t('sourceDialog.checking')
              : needsPreview ? t('start.continue')
              : checking ? t('start.checkLink')
              : welcome ? t('start.enable')
              : link
                ? t('sourceDialog.matchBtn')
                : profile
                  ? t('common.save')
                  : preview?.isLocal
                    ? t('sourceDialog.addServerBtn')
                    : t('common.add')}
          </button>
        </div>}
      </>}
    </form>
  </Dialog>;
}
