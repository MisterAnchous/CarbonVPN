import React, { createContext, useContext, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { Check, Save } from 'lucide-react';
import { bridge, type Presentation } from './bridge';

const media = window.matchMedia('(prefers-reduced-motion: reduce)');
const demoKey = 'carbon.accent';
export const accents = {
  carbon: ['Emerald', 'Изумрудный', '#46DFAB'],
  glacier: ['Glacier', 'Голубой', '#73C7FF'],
  amethyst: ['Amethyst', 'Фиолетовый', '#B49AFF'],
  titanium: ['Titanium', 'Платиновый', '#D3DAE3'],
  arctic: ['Arctic', 'Бирюзовый', '#50DDD9'],
  sakura: ['Sakura', 'Розовый', '#F8A8D0'],
  sunset: ['Sunset', 'Коралловый', '#FF927E'],
  honey: ['Honey', 'Медовый', '#F4CC7A'],
} as const;
export type Accent = keyof typeof accents;
function validAccent(key?: string | null): Accent {
  return key && Object.hasOwn(accents, key) ? (key as Accent) : 'carbon';
}

const spring = { type: 'spring', stiffness: 540, damping: 32, mass: 0.8 } as const;

export function usePresentation(onError: (message: string) => void) {
  const [prefs, setPrefs] = useState<Presentation>(() => ({
    accent: bridge.isNativeHost ? 'carbon' : validAccent(localStorage.getItem(demoKey)),
    systemAllowed: true,
    visible: !bridge.isNativeHost,
  }));
  const [ready, setReady] = useState(!bridge.isNativeHost);
  const [saving, setSaving] = useState(false);
  const [hidden, setHidden] = useState(document.hidden);
  const [reduced, setReduced] = useState(media.matches);
  useEffect(() => {
    const visibility = () => setHidden(document.hidden);
    const system = () => setReduced(media.matches);
    document.addEventListener('visibilitychange', visibility);
    media.addEventListener('change', system);
    let active = true;
    const unsubscribe = bridge.onPresentation(setPrefs);
    if (bridge.isNativeHost) {
      bridge
        .getUiPreferences()
        .then((value) => {
          if (active) {
            setPrefs(value);
            setReady(true);
          }
        })
        .catch(() => {
          if (active) {
            setReady(true);
            onError('Не удалось загрузить параметры интерфейса');
          }
        });
    }
    return () => {
      active = false;
      unsubscribe();
      document.removeEventListener('visibilitychange', visibility);
      media.removeEventListener('change', system);
    };
  }, [onError]);

  const allowed = prefs.systemAllowed && !reduced;
  const visible = prefs.visible && !hidden;
  const enabled = ready && allowed && visible;
  const accent = validAccent(prefs.accent);
  useLayoutEffect(() => {
    document.documentElement.style.setProperty('--accent', accents[accent][2]);
  }, [accent]);
  const restored = useRef(false);
  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.motion = enabled ? 'on' : 'off';
    if (!enabled) {
      document.getAnimations().forEach((a) => {
        if (a.effect?.getTiming().iterations === Infinity) a.cancel();
        else a.finish();
      });
    } else if (restored.current) {
      document.querySelector('main')?.animate([{ opacity: 0.55 }, { opacity: 1 }], 150);
    }
    restored.current = ready && !visible;
  }, [enabled, ready, visible]);

  const setAccent = async (value: Accent) => {
    if (!ready || saving || accent === value) return;
    setSaving(true);
    setPrefs((prev) => ({ ...prev, accent: value }));
    try {
      if (bridge.isNativeHost) await bridge.setAccent(value);
      else localStorage.setItem(demoKey, value);
    } catch {
      setPrefs((prev) => ({ ...prev, accent }));
      onError('Не удалось сохранить цвет акцента');
    } finally {
      setSaving(false);
    }
  };
  return { ready, enabled, allowed, visible, accent, setAccent, saving };
}

export const PresentationContext = createContext<ReturnType<typeof usePresentation> | null>(null);
export const usePresentationState = () => useContext(PresentationContext)!;

export function Digits({ text }: { text: string }) {
  const { enabled } = usePresentationState();
  return (
    <span className="digits" aria-label={text}>
      {Array.from(text).map((c, i) => (
        <span aria-hidden key={i}>
          <i key={enabled ? c : 0}>{c}</i>
        </span>
      ))}
    </span>
  );
}

export function SwitchThumb({ checked, muted = false }: { checked: boolean; muted?: boolean }) {
  const { enabled } = usePresentationState();
  const thumb = useRef<HTMLSpanElement>(null);
  const old = useRef(checked);
  useLayoutEffect(() => {
    const changed = old.current !== checked;
    old.current = checked;
    const node = thumb.current;
    if (!changed || !enabled || !node) return;
    const from = getComputedStyle(node).scale;
    node
      .getAnimations()
      .filter((a) => a.id === 'stretch')
      .forEach((a) => a.cancel());
    node.animate(
      [
        { scale: from === 'none' ? '1' : from },
        { scale: '1.22 .93', offset: 0.26 },
        { scale: '.95 1.04', offset: 0.7 },
        { scale: '1' },
      ],
      { id: 'stretch', duration: 270, easing: 'ease-out' },
    );
  }, [checked, enabled]);
  return (
    <span
      aria-hidden
      ref={thumb}
      className={`inline-block w-4 h-4 rounded-full shadow ${
        checked
          ? 'translate-x-5.5 bg-zinc-950'
          : muted
            ? 'translate-x-1 bg-zinc-400'
            : 'translate-x-1 bg-zinc-300'
      }`}
    />
  );
}

export function Disclosure({ open, children }: React.PropsWithChildren<{ open: boolean }>) {
  const { enabled } = usePresentationState();
  return (
    <AnimatePresence initial={false}>
      {open && (
        <motion.div
          initial={enabled && { height: 0, opacity: 0 }}
          animate={{ height: 'auto', opacity: 1 }}
          exit={{ height: 0, opacity: 0 }}
          transition={
            enabled
              ? { duration: 0.23, ease: [0.2, 0.76, 0.24, 1], opacity: { duration: 0.15 } }
              : { duration: 0 }
          }
          className="overflow-clip"
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export function NavHighlight() {
  const { enabled } = usePresentationState();
  return (
    <motion.span
      aria-hidden
      layoutId={enabled ? 'navigation' : undefined}
      transition={enabled ? spring : { duration: 0 }}
      className="absolute -inset-px rounded-xl bg-[#18181c] border border-[#34343d] -z-10 pointer-events-none"
    />
  );
}

export function RefreshGlyph({ busy = false, size = 16 }: { busy?: boolean; size?: number }) {
  return (
    <svg
      className="refresh-glyph" viewBox="0 0 24 24" fill="none" width={size} height={size}
      stroke="currentColor" strokeWidth="1.85" strokeLinecap="round" strokeLinejoin="round"
      data-spinning={busy || undefined} aria-hidden="true"
    >
      <path d="M3.3 10.1a8.9 8.9 0 0 1 15.5-3.8l1.5 2M20.5 3.7l-.2 4.6-4.6-.3" />
      <path d="M20.7 13.9a8.9 8.9 0 0 1-15.5 3.8l-1.5-2M3.5 20.3l.2-4.6 4.6.3" />
    </svg>
  );
}

export function ActionIcon({ busy, done }: { busy: boolean; done: number }) {
  const [tick, setTick] = useState(false);
  const lastDone = useRef(done);
  useEffect(() => {
    if (!done) { setTick(false); return; }
    if (done === lastDone.current) return;
    lastDone.current = done;
    setTick(true);
    const t = setTimeout(() => setTick(false), 960);
    return () => clearTimeout(t);
  }, [done]);
  return tick && !busy ? (
    <Check aria-hidden className="draw-check w-4 h-4 text-emerald-400" />
  ) : (
    <RefreshGlyph busy={busy} />
  );
}

// Keep hit boxes stable. The press survives a very short click and is interruptible.
export function usePressFeedback(enabled: boolean) {
  useLayoutEffect(() => {
    if (!enabled) return;
    let down: HTMLButtonElement | null = null;
    const animations = new WeakMap<Element, Animation>();
    const press = (e: PointerEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.repeat || ![' ', 'Enter'].includes(e.key) : e.button !== 0)
        return;
      const button =
        e.target instanceof Element && e.target.closest<HTMLButtonElement>('button:not(:disabled)');
      if (!button || button.matches('[role=switch], [data-nav], [data-caption], .carbon-dial')) return;
      release();
      down = button;
      const from = getComputedStyle(button).scale;
      animations.get(button)?.cancel();
      const pressAnim = button.animate([{ scale: from === 'none' ? '1' : from }, { scale: '0.966' }], {
        duration: 65,
        fill: 'forwards',
        easing: 'ease-out',
      });
      animations.set(button, pressAnim);
    };
    const release = () => {
      if (!down) return;
      const button = down;
      down = null;
      const from = getComputedStyle(button).scale;
      animations.get(button)?.cancel();
      animations.set(
        button,
        button.animate(
          [
            { scale: from === 'none' ? '1' : from },
            { scale: '0.966', offset: 0.1 },
            { scale: '1.012', offset: 0.52 },
            { scale: '1' },
          ],
          { duration: 270, easing: 'ease-out' },
        ),
      );
    };
    let frame = 0;
    const shine = (e: PointerEvent) => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const surface = e.target instanceof Element && e.target.closest<HTMLElement>('[data-light]');
        if (surface) {
          const rect = surface.getBoundingClientRect();
          const x = (e.clientX - rect.left) / rect.width,
            y = (e.clientY - rect.top) / rect.height;
          surface.style.setProperty('--x', x * 100 + '%');
          surface.style.setProperty('--y', y * 100 + '%');
          surface.style.setProperty('--tilt-x', (0.5 - y) * 3 + 'deg');
          surface.style.setProperty('--tilt-y', (x - 0.5) * 3 + 'deg');
        }
        if (e.buttons || !(e.target instanceof Element)) return;
        const button = e.target.closest(
          'button:not(:disabled, [role=switch], [data-caption], [data-nav], .carbon-dial)',
        );
        if (!(button instanceof HTMLButtonElement)) return;
        const rect = button.getBoundingClientRect();
        button.style.setProperty('--beam-x', e.clientX - rect.left + 'px');
        button.style.setProperty('--beam-y', e.clientY - rect.top + 'px');
      });
    };
    const ac = new AbortController();
    const opts = { capture: true, signal: ac.signal };
    window.addEventListener('pointermove', shine, opts);
    window.addEventListener('pointerdown', press, opts);
    window.addEventListener('keydown', press, opts);
    for (const type of ['pointerup', 'pointercancel', 'keyup', 'blur'])
      window.addEventListener(type, release, opts);
    return () => {
      cancelAnimationFrame(frame);
      ac.abort();
      if (down) animations.get(down)?.cancel();
    };
  }, [enabled]);
}

export function useValueFlash<T>(value: T, significant = true) {
  const ref = useRef<HTMLSpanElement>(null);
  const last = useRef(value);
  const { enabled } = usePresentationState();
  useLayoutEffect(() => {
    const el = ref.current;
    if (
      enabled &&
      significant &&
      value !== last.current &&
      el &&
      el.getBoundingClientRect().top < innerHeight &&
      el.getBoundingClientRect().bottom > 0
    ) {
      el.animate(
        [
          { opacity: 0.45, translate: '0 2px' },
          { opacity: 1, translate: '0 0' },
        ],
        { duration: 180, easing: 'ease-out' },
      );
    }
    last.current = value;
  }, [enabled, significant, value]);
  return ref;
}

export function LiveValue({ value, children }: React.PropsWithChildren<{ value: number }>) {
  const previous = useRef(value);
  const ref = useValueFlash(
    value,
    Math.abs(previous.current - value) > Math.max(1024, previous.current * 0.15),
  );
  useLayoutEffect(() => {
    previous.current = value;
  }, [value]);
  return (
    <span ref={ref} className="inline-block tabular-nums">
      {children}
    </span>
  );
}

export function PingResult({ children }: React.PropsWithChildren) {
  const ref = useValueFlash(children);
  return (
    <span ref={ref} className="inline-block">
      {children}
    </span>
  );
}

export function SaveLabel({ busy, children }: React.PropsWithChildren<{ busy: boolean }>) {
  return (
    <span className="inline-flex items-center gap-1.5">
      {busy ? <RefreshGlyph busy size={14} /> : <Save className="w-3.5 h-3.5" />}
      {children}
    </span>
  );
}
