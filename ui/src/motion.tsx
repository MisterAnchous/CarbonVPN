import React, { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { Check, Save } from 'lucide-react';
import { bridge, type Presentation, type UiSessionState } from './bridge';
import {
  LANGUAGE_META,
  detectBrowserLanguage,
  normalizeLanguage,
  setActiveLanguage,
  translate,
  tryNormalizeLanguage,
  type Language,
  type TranslationKey,
} from './i18n';
import type { AppStateSnapshot } from './types';

const media = window.matchMedia('(prefers-reduced-motion: reduce)');
const demoKey = 'carbon.accent';
const demoLanguageKey = 'carbon.language';
export const accents = {
  carbon: ['Emerald', 'accent.carbon', '#46DFAB'],
  glacier: ['Glacier', 'accent.glacier', '#73C7FF'],
  amethyst: ['Amethyst', 'accent.amethyst', '#B49AFF'],
  titanium: ['Titanium', 'accent.titanium', '#D3DAE3'],
  arctic: ['Arctic', 'accent.arctic', '#50DDD9'],
  sakura: ['Sakura', 'accent.sakura', '#F8A8D0'],
  sunset: ['Sunset', 'accent.sunset', '#FF927E'],
  honey: ['Honey', 'accent.honey', '#F4CC7A'],
} as const satisfies Record<string, readonly [string, TranslationKey, string]>;
export type Accent = keyof typeof accents;
function validAccent(key?: string | null): Accent {
  return key && Object.hasOwn(accents, key) ? (key as Accent) : 'carbon';
}
export function accentSubtitle(key: Accent, lang?: Language): string {
  return translate(accents[key][1], undefined, lang);
}

const spring = { type: 'spring', stiffness: 540, damping: 32, mass: 0.8 } as const;

export function usePresentation(
  onError: (message: string) => void,
  onStateSnapshot?: (snapshot: AppStateSnapshot) => void,
) {
  const onStateSnapshotRef = useRef(onStateSnapshot);
  onStateSnapshotRef.current = onStateSnapshot;
  const [prefs, setPrefs] = useState<Presentation>(() => ({
    accent: bridge.isNativeHost ? 'carbon' : validAccent(localStorage.getItem(demoKey)),
    language: bridge.isNativeHost
      ? detectBrowserLanguage()
      : normalizeLanguage(localStorage.getItem(demoLanguageKey), detectBrowserLanguage()),
    systemAllowed: true,
    visible: !bridge.isNativeHost,
  }));
  const [ready, setReady] = useState(!bridge.isNativeHost);
  const [initialSession, setInitialSession] = useState<UiSessionState | null>(null);
  const [supportsSessionSync, setSupportsSessionSync] = useState(false);
  const [saving, setSaving] = useState(false);
  const [savingLanguage, setSavingLanguage] = useState(false);
  const [hidden, setHidden] = useState(document.hidden);
  const [reduced, setReduced] = useState(media.matches);
  useEffect(() => {
    const visibility = () => setHidden(document.hidden);
    const system = () => setReduced(media.matches);
    document.addEventListener('visibilitychange', visibility);
    media.addEventListener('change', system);
    let active = true;
    const mergePrefs = (incoming: Presentation) => {
      const incomingLang = tryNormalizeLanguage(incoming.language);
      if (incomingLang) setActiveLanguage(incomingLang);
      setPrefs((prev) => ({
        ...prev,
        ...incoming,
        language: incomingLang ?? prev.language,
      }));
    };
    const unsubscribe = bridge.onPresentation(mergePrefs);
    if (bridge.isNativeHost) {
      bridge
        .getUiPreferences()
        .then((value) => {
          if (active) {
            mergePrefs(value);
            if (value.session && typeof value.session === 'object') {
              setInitialSession(value.session);
              setSupportsSessionSync(true);
            }
            setReady(true);
          }
        })
        .catch(() => {
          if (active) {
            setReady(true);
            onError(translate('app.loadUiPrefsFailed'));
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
  const language = normalizeLanguage(prefs.language, detectBrowserLanguage());
  setActiveLanguage(language);
  useLayoutEffect(() => {
    document.documentElement.style.setProperty('--accent', accents[accent][2]);
  }, [accent]);
  useLayoutEffect(() => {
    document.documentElement.lang = LANGUAGE_META[language].htmlLang;
  }, [language]);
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

  const setAccent = useCallback(async (value: Accent) => {
    if (!ready || saving || accent === value) return;
    setSaving(true);
    setPrefs((prev) => ({ ...prev, accent: value }));
    try {
      if (bridge.isNativeHost) await bridge.setAccent(value);
      else localStorage.setItem(demoKey, value);
    } catch {
      setPrefs((prev) => ({ ...prev, accent }));
      onError(translate('app.saveAccentFailed'));
    } finally {
      setSaving(false);
    }
  }, [accent, onError, ready, saving]);

  const syncLanguage = useCallback((lang?: string | null) => {
    const normalized = tryNormalizeLanguage(lang);
    if (!normalized) return;
    setActiveLanguage(normalized);
    setPrefs((prev) => (prev.language === normalized ? prev : { ...prev, language: normalized }));
  }, []);

  const setLanguage = useCallback(
    async (value: Language) => {
      const normalized = normalizeLanguage(value, 'en');
      if (savingLanguage || language === normalized) return;
      const previous = language;
      setSavingLanguage(true);
      setActiveLanguage(normalized);
      setPrefs((prev) => ({ ...prev, language: normalized }));
      try {
        if (bridge.isNativeHost) {
          const snapshot = await bridge.setLanguage(normalized);
          if (snapshot) onStateSnapshotRef.current?.(snapshot);
        } else {
          localStorage.setItem(demoLanguageKey, normalized);
        }
      } catch {
        setActiveLanguage(previous);
        setPrefs((prev) => ({ ...prev, language: previous }));
        onError(translate('app.saveLanguageFailed', undefined, previous));
      } finally {
        setSavingLanguage(false);
      }
    },
    [language, onError, savingLanguage],
  );

  return useMemo(
    () => ({
      ready,
      initialSession,
      supportsSessionSync,
      enabled,
      allowed,
      visible,
      accent,
      setAccent,
      saving,
      language,
      setLanguage,
      savingLanguage,
      syncLanguage,
    }),
    [ready, initialSession, supportsSessionSync, enabled, allowed, visible, accent, setAccent, saving, language, setLanguage, savingLanguage, syncLanguage],
  );
}

export const PresentationContext = createContext<ReturnType<typeof usePresentation> | null>(null);
export const usePresentationState = () => useContext(PresentationContext)!;

export const DeepSleepBlockerContext = createContext<((delta: number) => void) | null>(null);

export function useDeepSleepBlocker(active: boolean) {
  const register = useContext(DeepSleepBlockerContext);
  useEffect(() => {
    if (!active || !register) return;
    register(1);
    return () => register(-1);
  }, [active, register]);
}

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

export function Disclosure({ open, children, trackHeight = false }: React.PropsWithChildren<{
  open: boolean;
  trackHeight?: boolean;
}>) {
  const { enabled } = usePresentationState();
  const content = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState<number>();
  const measure = trackHeight && enabled;
  useLayoutEffect(() => {
    if (trackHeight && !open) setHeight(undefined);
    const node = content.current;
    if (!measure || !open || !node) return;
    // Motion resolves 'auto' once. A late service reply can change the
    // destination mid-animation, so observe the unconstrained inner box.
    const observer = new ResizeObserver(([entry]) => setHeight(entry.borderBoxSize[0].blockSize));
    observer.observe(node);
    return () => observer.disconnect();
  }, [open, measure, trackHeight]);
  return (
    <AnimatePresence initial={false}>
      {open && (
        <motion.div
          initial={enabled && { height: 0, opacity: 0 }}
          animate={{ height: measure ? height ?? 0 : 'auto', opacity: 1 }}
          exit={{ height: 0, opacity: 0 }}
          transition={
            enabled
              ? { duration: 0.23, ease: [0.2, 0.76, 0.24, 1], opacity: { duration: 0.15 } }
              : { duration: 0 }
          }
          className="overflow-clip"
        >
          {trackHeight ? <div ref={content}>{children}</div> : children}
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
    if (busy || !done) { setTick(false); return; }
    if (done === lastDone.current) return;
    lastDone.current = done;
    setTick(true);
    const t = setTimeout(() => setTick(false), 960);
    return () => clearTimeout(t);
  }, [busy, done]);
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
      if (!button || button.matches('[role=switch], [data-nav], [data-caption], .carbon-dial, .fold-heading')) return;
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

export function useValueFlash<T>(value: T) {
  const ref = useRef<HTMLSpanElement>(null);
  const last = useRef(value);
  const { enabled } = usePresentationState();
  useLayoutEffect(() => {
    const el = ref.current;
    if (
      enabled &&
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
  }, [enabled, value]);
  return ref;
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
