import { useCallback, useEffect, useRef, useState } from 'react';
import { Camera, Check, Clipboard, FileImage, Link2, LockKeyhole, ScanLine, ScanQrCode, X } from 'lucide-react';
import { bridge } from '../bridge';
import { RefreshGlyph, usePresentationState } from '../motion';
import type { EditSubscription, ImportPreview, SubscriptionView } from '../types';
import { Dialog } from './Controls';

export function SourceDialog({ edit, profile, close, available = [] }: {
  edit: EditSubscription; profile?: SubscriptionView; close: () => void; available?: SubscriptionView[];
}) {
  const [title, setTitle] = useState(profile?.title || '');
  const [source, setSource] = useState('');
  const [link, setLink] = useState('');
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [camera, setCamera] = useState(false);
  const video = useRef<HTMLVideoElement>(null);
  const live = useRef(true);
  const { visible } = usePresentationState();
  const fail = useCallback((ex: unknown) => setError(ex instanceof Error ? ex.message : 'Не удалось прочитать QR-код.'), []);
  const forget = () => {
    if (bridge.isNativeHost) void bridge.forgetQr().catch(() => {});
  };
  useEffect(() => {
    live.current = true;
    return () => { live.current = false; forget(); };
  }, []);
  const scan = useCallback(async (mode: 'screen' | 'clipboard' | 'file' | 'camera') => {
    setError('');
    if (!bridge.isNativeHost) { setError('Сканирование доступно в приложении CarbonVPN.'); return; }
    if (mode === 'camera') { setCamera(true); return; }
    setBusy(true);
    try {
      const result = await bridge.scanQr(mode);
      if (live.current && result) { setSource(''); setPreview(result); }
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
          setError('Камера недоступна. Проверьте разрешение в Windows или выберите изображение.');
        }
      }
    })();
    const timeout = window.setTimeout(() => { setCamera(false); setError('Сканирование остановлено. Повторите попытку.'); }, 60000);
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

  return <Dialog title={profile ? profile.needsSource ? 'Подключить подписку' : 'Изменить источник' : 'Добавить подписку'}
    close={() => { if (!busy) close(); }}>
    <form className="source-form" onSubmit={e => { e.preventDefault(); if (!busy && !camera && (source.trim() || link || preview)) void submit(); }}
      onPaste={e => {
        if (!busy && !camera && e.clipboardData.files[0]?.type.startsWith('image/')) {
          e.preventDefault(); void scan('clipboard');
        }
      }}>
      {profile?.needsSource && available.length > 0 && <label>Сопоставить с подпиской
        <select value={link} onChange={e => { setLink(e.target.value); setError(''); setCamera(false); }}>
          <option value="">Добавить новую ссылку</option>
          {available.map(p => <option key={p.id} value={p.id}>{p.title}</option>)}
        </select>
      </label>}
      {!link && <>
        <label>Название <span className="muted"> · необязательно</span>
          <div className="field"><input value={title} autoComplete="off" maxLength={80}
            onChange={e => setTitle(e.target.value)} placeholder="Название провайдера" /></div>
        </label>
        {preview ? (
          <div className="qr-success">
            <ScanQrCode size={23} /><div><strong>QR-код распознан</strong>
              <p>{preview.description}</p></div>
            <button type="button" className="icon-btn" aria-label="Сбросить QR-код"
              onClick={() => { forget(); setPreview(null); }}><X size={16} /></button>
          </div>
        ) : camera ? (
          <div className="camera-frame"><video ref={video} muted playsInline />
            <i aria-hidden /><button type="button" className="soft" onClick={() => setCamera(false)}>Остановить камеру</button>
          </div>
        ) : <>
          <label>Ссылка подписки или сервера
            <div className="field"><Link2 size={16} /><input type="password" autoComplete="off" spellCheck={false}
              value={source} onChange={e => {setError(''); setSource(e.target.value);}} placeholder="Вставьте ссылку" /></div>
          </label>
          <div><p className="mb-2">Считать QR-код</p>
            <div className="qr-methods">
              {([['screen', ScanLine, 'Экран'], ['clipboard', Clipboard, 'Буфер'], ['file', FileImage, 'Файл'],
                ['camera', Camera, 'Камера']] as const).map(([mode, Icon, text]) => <button key={mode}
                  type="button" disabled={busy} onClick={() => void scan(mode)}><Icon size={20} strokeWidth={1.6} />{text}</button>)}
            </div>
          </div>
        </>}
        <p className="privacy-note"><LockKeyhole size={14} />Распознавание на устройстве. Ссылки хранятся в зашифрованном виде.</p>
      </>}
      {link && <p className="muted">Туннели и избранное будут сопоставлены по названиям серверов.</p>}
      {error && <p role="alert" className="error-box">{error}</p>}
      <div className="dialog-actions">
        <button type="button" className="soft" disabled={busy} onClick={close}>Отмена</button>
        <button className="primary" type="submit" disabled={busy || camera || (!source.trim() && !preview && !link)}>
          {busy ? <RefreshGlyph busy /> : <Check size={16} />}
          {busy ? 'Проверяем…' : link ? 'Сопоставить' : profile ? 'Сохранить' : preview?.isLocal ? 'Добавить сервер' : 'Добавить'}
        </button>
      </div>
    </form>
  </Dialog>;
}
