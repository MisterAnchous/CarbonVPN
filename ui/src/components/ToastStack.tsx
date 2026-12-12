import { AnimatePresence, motion } from 'motion/react';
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

export const ToastStack: React.FC<ToastStackProps> = ({ toasts, onDismiss }) => {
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

        return (
          <motion.div
            layout={enabled ? 'position' : false}
            initial={enabled && { y: 16, opacity: 0, scale: 0.97 }}
            animate={{ y: 0, opacity: 1, scale: 1 }}
            exit={{ opacity: 0, x: 10, transition: { duration: enabled ? 0.13 : 0 } }}
            transition={enabled ? { type: 'spring', stiffness: 490, damping: 29 } : { duration: 0 }}
            role="alert"
            key={t.id}
            className={`pointer-events-auto flex items-start gap-2.5 px-3.5 py-2.5 rounded-xl border shadow-2xl ${tone}`}
          >
            <div className="mt-0.5">{icon}</div>
            <div className="text-xs leading-relaxed flex-1">{t.message}</div>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className="text-zinc-500 hover:text-zinc-100 cursor-pointer shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </motion.div>
        );
      })}
      </AnimatePresence>
    </div>
  );
};
