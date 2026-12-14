import { useRef, useState, type PropsWithChildren } from 'react';
import { ChevronDown, type LucideIcon } from 'lucide-react';
import { Disclosure } from '../motion';

type FoldProps = PropsWithChildren<{
  id: string;
  icon: LucideIcon;
  title: string;
  hint: string;
  status?: string;
  warning?: string | null;
  busy?: boolean;
  onClose?: () => void;
}>;

export function SettingsFold({ id, icon: Icon, title, hint, status, warning, busy, onClose, children }: FoldProps) {
  const heading = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  return (
    <section className="settings-fold material">
      <h2>
        <button ref={heading} type="button" className="fold-heading" data-testid={id + '-toggle'}
          aria-expanded={open} disabled={busy}
          onClick={() => {
            if (open) onClose?.();
            setOpen(!open);
          }}>
          <Icon size={19} aria-hidden />
          <span className="fold-title">
            {title}
            <span className="setting-hint">{hint}</span>
          </span>
          {status && <span className="fold-status">{status}</span>}
          <ChevronDown size={16} aria-hidden />
        </button>
      </h2>
      {!open && warning && <p className="fold-warning" role="status">{warning}</p>}
      <Disclosure open={open} onOpened={() => {
        if (heading.current && heading.current === document.activeElement) {
          heading.current.closest('section')?.scrollIntoView({ block: 'nearest' });
        }
      }}>
        <div className="fold-content">{children}</div>
      </Disclosure>
    </section>
  );
}
