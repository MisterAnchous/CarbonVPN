import { AnimatePresence, motion } from 'motion/react';
import { useI18n } from '../i18n';
import { usePresentationState } from '../motion';
import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  X,
  XCircle,
} from 'lucide-react';
import type { ToastMessage } from '../types';

export interface ToastItem extends ToastMessage {
  id: string;
}

interface ToastStackProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

export const ToastStack: React.FC<ToastStackProps> = React.memo(({ toasts, onDismiss }) => {
  const { t: tr } = useI18n();
  const { enabled } = usePresentationState();

  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none">
      <AnimatePresence mode="popLayout">
      {toasts.map((t) => {
        const tone =
          t.kind === 'warning'
            ? 'bg-[#191612] border-[#3d3222] text-zinc-100'
            : t.kind === 'error'
              ? 'bg-[#1a1314] border-[#3d2528] text-zinc-100'
              : 'bg-[#151519] border-[#303038] text-zinc-100';

        const icon =
          t.kind === 'success' ? (
            <CheckCircle2 className="w-4 h-4 text-zinc-100 shrink-0" />
          ) : t.kind === 'warning' ? (
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          ) : t.kind === 'error' ? (
            <XCircle className="w-4 h-4 text-red-400 shrink-0" />
          ) : (
            <Info className="w-4 h-4 text-zinc-300 shrink-0" />
          );

        const content = (
          <>
            <div className="mt-0.5">{icon}</div>
            <div className="text-xs leading-relaxed flex-1">{t.message}</div>
            <button
              type="button"
              aria-label={tr('common.close')}
              onClick={() => onDismiss(t.id)}
              className="text-zinc-500 hover:text-zinc-100 cursor-pointer shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </>
        );

        const role = t.kind === 'error' ? 'alert' : 'status';
        const ariaLive = t.kind === 'error' ? 'assertive' : 'polite';
        const className = `pointer-events-auto flex items-start gap-2.5 px-3.5 py-2.5 rounded-xl border shadow-2xl ${tone}`;

        if (!enabled) {
          return (
            <div
              role={role}
              aria-live={ariaLive}
              data-toast-kind={t.kind}
              key={t.id}
              className={className}
            >
              {content}
            </div>
          );
        }

        return (
          <motion.div
            layout="position"
            initial={{ y: 16, opacity: 0, scale: 0.97 }}
            animate={{ y: 0, opacity: 1, scale: 1 }}
            exit={{ opacity: 0, x: 10, transition: { duration: 0.13 } }}
            transition={{ type: 'spring', stiffness: 490, damping: 29 }}
            role={role}
            aria-live={ariaLive}
            data-toast-kind={t.kind}
            key={t.id}
            className={className}
          >
            {content}
          </motion.div>
        );
      })}
      </AnimatePresence>
    </div>
  );
});
