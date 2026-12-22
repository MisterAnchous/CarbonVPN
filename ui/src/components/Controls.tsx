import { Check, Power, X } from 'lucide-react';
import { useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { useI18n } from '../i18n';
import { accents, accentSubtitle, usePresentationState, type Accent } from '../motion';

// A drag from a child can generate a click on its common ancestor.
export function useBackdropClick(close: () => void) {
  const start = useRef<number | null>(null);
  return {
    onPointerDownCapture(e: React.PointerEvent) {
      start.current = e.button === 0 && e.target === e.currentTarget ? e.pointerId : null;
    },
    onPointerUpCapture(e: React.PointerEvent) {
      if (e.target !== e.currentTarget || e.pointerId !== start.current) start.current = null;
    },
    onPointerCancelCapture() { start.current = null; },
    onClick(e: React.MouseEvent) {
      const dismiss = start.current !== null && e.target === e.currentTarget;
      start.current = null;
      if (dismiss) close();
    },
  };
}

export function Dialog({
  title,
  children,
  close,
}: {
  title: string;
  children: ReactNode;
  close: () => void;
}) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const el = ref.current!;
    const opener = document.activeElement;
    el.showModal();
    return () => {
      el.close();
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus({ preventScroll: true });
    };
  }, []);
  return (
    <dialog
      className="dialog material"
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      {...useBackdropClick(close)}
    >
      <section>
        <div className="flex items-center justify-between mb-4">
          <h2>{title}</h2>
          <button className="icon-btn" onClick={close} aria-label={t('common.close')}>
            <X size={18} />
          </button>
        </div>
        {children}
      </section>
    </dialog>
  );
}

export function Confirm({
  title,
  body,
  action,
  accept,
  close,
}: {
  title: string;
  body: string;
  action: string;
  accept: () => void;
  close: () => void;
}) {
  const { t } = useI18n();
  return (
    <Dialog title={title} close={close}>
      <p className="muted">{body}</p>
      <div className="mt-6 flex justify-end gap-3">
        <button className="soft" onClick={close}>
          {t('common.cancel')}
        </button>
        <button
          className="soft danger"
          onClick={() => {
            close();
            accept();
          }}
        >
          {action}
        </button>
      </div>
    </Dialog>
  );
}

export function Dial({
  mode,
  busy = false,
  action,
  onClick,
}: {
  mode: string;
  busy?: boolean;
  action?: string;
  onClick?: () => void;
}) {
  const inner = (
    <>
      {action && <span aria-hidden className="power-wave" />}
      <Power strokeWidth={1.7} size="39%" />
      {busy && (
        <svg className="pending-ring" viewBox="0 0 100 100" aria-hidden>
          <circle cx="50" cy="50" r="48" strokeWidth="1.5" pathLength="1" className="power-wait" />
        </svg>
      )}
    </>
  );
  return action ? (
    <button
      type="button"
      className="machine carbon-dial"
      data-power={mode}
      aria-label={action}
      aria-busy={busy}
      disabled={busy}
      onClick={onClick}
      title={action}
    >
      {inner}
    </button>
  ) : (
    <div className="machine" data-power={mode} aria-hidden>
      {inner}
    </div>
  );
}

export function Appearance() {
  const { t, language } = useI18n();
  const { accent, setAccent, saving } = usePresentationState();
  const [preview, setPreview] = useState<Accent | null>(null);
  const selected = preview ?? accent;
  const [name, , color] = accents[selected];
  const label = accentSubtitle(selected, language);
  return (
    <div className="appearance">
      <div
        className="material carbon-surface preview"
        data-light
        style={{ '--accent': color } as CSSProperties}
      >
        <Dial mode="mainOn" />
        <div>
          <small>{t('appearance.previewBadge')}</small>
          <h2>{name}</h2>
          <p>{t('appearance.previewSubtitle', { label })}</p>
        </div>
        <div className="preview-controls" aria-hidden>
          <span className="primary">{t('appearance.previewConnect')}</span>
          <i />
          <Check size={18} />
        </div>
      </div>
      <h2>{t('appearance.accentHeading')}</h2>
      <div
        className="swatches"
        role="group"
        aria-label={t('appearance.accentHeading')}
        onMouseLeave={() => setPreview(null)}
      >
        {(Object.keys(accents) as Accent[]).map((key) => (
          <button
            key={key}
            style={{ '--sample': accents[key][2] } as CSSProperties}
            className="swatch"
            aria-pressed={key === accent}
            aria-disabled={saving}
            onClick={() => void setAccent(key)}
            onFocus={() => setPreview(key)}
            onBlur={() => setPreview(null)}
            onMouseEnter={() => setPreview(key)}
            onKeyDown={(e) => {
              const step = (
                { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -1, ArrowDown: 1 } as Record<string, number>
              )[e.key];
              if (step) {
                e.preventDefault();
                const els = Array.from(e.currentTarget.parentElement!.querySelectorAll('button'));
                els[(els.indexOf(e.currentTarget) + step + els.length) % els.length].focus();
              }
            }}
          >
            <i />
            {key === accent && <Check size={18} />}
            <strong>{accents[key][0]}</strong>
            <span>{accentSubtitle(key, language)}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

export function menuKeys(event: React.KeyboardEvent<HTMLDivElement>) {
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
  if (event.target instanceof HTMLInputElement && ['Home', 'End'].includes(event.key)) return;
  const items = Array.from(
    event.currentTarget.querySelectorAll<HTMLButtonElement>('button:not(:disabled)'),
  );
  if (!items.length) return;
  event.preventDefault();
  const i = items.indexOf(document.activeElement as HTMLButtonElement);
  const next =
    event.key === 'Home'
      ? 0
      : event.key === 'End'
        ? items.length - 1
        : ((i < 0 && event.key === 'ArrowUp' ? 0 : i) +
            (event.key === 'ArrowDown' ? 1 : -1) +
            items.length) %
          items.length;
  items[next].focus();
}
