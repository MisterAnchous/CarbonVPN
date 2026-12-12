import { useLayoutEffect, useRef } from 'react';
import { Star } from 'lucide-react';
import { usePresentationState } from './motion';

export function Favorite({ active }: { active: boolean }) {
  const ref = useRef<HTMLSpanElement>(null);
  const was = useRef(active);
  const { enabled } = usePresentationState();
  useLayoutEffect(() => {
    const el = ref.current;
    const added = active && !was.current;
    was.current = active;
    if (!el || !enabled || !added) return;
    el.animate(
      [
        { transform: 'scale(.68) rotate(-23deg)' },
        { transform: 'scale(1.34) rotate(12deg)', offset: 0.4 },
        { transform: 'scale(1) rotate(0)' },
      ],
      { duration: 355, easing: 'ease-out' },
    );
    for (let i = 0; i < 6; i++) {
      const spark = document.createElement('i');
      spark.className = 'gold-spark';
      el.appendChild(spark);
      const angle = 'rotate(' + i * 60 + 'deg)';
      const effect = spark.animate(
        [
          { opacity: 1, transform: angle + ' translateY(-6px)' },
          { opacity: 0, transform: angle + ' translateY(-20px) scale(.3)' },
        ],
        { duration: 395, easing: 'ease-out' },
      );
      effect.oncancel = effect.onfinish = () => spark.remove();
    }
  }, [active, enabled]);
  return (
    <span ref={ref} className="relative inline-flex">
      <Star className={`w-3.5 h-3.5 ${active ? 'fill-amber-300' : ''}`} />
    </span>
  );
}

// The outer wrapper remains in normal flow for hit-testing and drop targets.
// Only the inner surface moves. Measure on reorder, never on a telemetry tick.
export function useMovingRows(keys: string[], dragging: string | null, search = '') {
  const { enabled } = usePresentationState();
  const list = useRef<HTMLDivElement>(null);
  const previous = useRef(new Map<string, number>());
  const previousQuery = useRef(search);
  const grab = useRef<{ y: number; offset: number } | null>(null);
  const order = JSON.stringify(keys);

  const follow = (y: number) => {
    const pointer = grab.current;
    if (!enabled || !pointer || !list.current) return;
    pointer.y = y;
    const slot = list.current.querySelector<HTMLElement>('[data-moving="true"]');
    const card = slot?.firstElementChild as HTMLElement | null;
    if (slot && card) {
      card.style.translate = '0 ' + (y - pointer.offset - slot.getBoundingClientRect().top) + 'px';
    }
  };

  useLayoutEffect(() => {
    const root = list.current;
    if (!root) return;
    const filtering = previousQuery.current !== search;
    previousQuery.current = search;
    if (enabled && filtering) fadeResults(root);
    const next = new Map<string, number>();
    const top = root.getBoundingClientRect().top;
    const changes: { card: HTMLElement; delta: number }[] = [];
    for (const slot of root.querySelectorAll<HTMLElement>('[data-slot]')) {
      const id = slot.dataset.slot!;
      const card = slot.firstElementChild as HTMLElement;
      const pos = slot.offsetTop;
      next.set(id, pos);
      const before = previous.current.get(id);
      if (filtering) {
        card
          .getAnimations()
          .filter((a) => a.id === 'reorder')
          .forEach((a) => a.cancel());
      }
      if (
        enabled &&
        !filtering &&
        before !== undefined &&
        id !== dragging &&
        (before !== pos || card.style.translate)
      ) {
        const inView = top + pos < innerHeight && top + pos + slot.offsetHeight > 0;
        const delta = inView
          ? card.getBoundingClientRect().top - slot.getBoundingClientRect().top + before - pos
          : 0;
        changes.push({ card, delta });
      }
    }
    previous.current = next;
    for (const { card, delta } of changes) {
      card
        .getAnimations()
        .filter((a) => a.id === 'reorder')
        .forEach((a) => a.cancel());
      card.style.translate = '';
      if (Math.abs(delta) > 0.5)
        card.animate(
          [
            { translate: '0 ' + Math.max(-innerHeight, Math.min(innerHeight, delta)) + 'px' },
            { translate: '0 0' },
          ],
          { duration: 295, easing: 'cubic-bezier(.2,.82,.22,1.05)', id: 'reorder' },
        );
    }
    if (dragging && grab.current && enabled) {
      const card = root.querySelector<HTMLElement>('[data-moving="true"] > :first-child');
      card
        ?.getAnimations()
        .filter((a) => a.id === 'reorder')
        .forEach((a) => a.cancel());
      follow(grab.current.y);
    } else {
      grab.current = null;
      if (!enabled)
        for (const el of root.querySelectorAll<HTMLElement>('[data-slot] > :first-child'))
          el.style.translate = '';
    }
  }, [order, dragging, enabled, search]);

  const start = (e: React.PointerEvent) => {
    const slot = e.currentTarget.closest<HTMLElement>('[data-slot]');
    if (!slot || !enabled) return;
    grab.current = { y: e.clientY, offset: e.clientY - slot.getBoundingClientRect().top };
  };
  return { list, start, follow };
}

function fadeResults(root: HTMLElement) {
  root
    .getAnimations()
    .filter((a) => a.id === 'filter')
    .forEach((a) => a.cancel());
  root.animate([{ opacity: 0.45 }, { opacity: 1 }], { duration: 155, easing: 'ease-out', id: 'filter' });
}

export function useRadarRows(items: { key: string }[], query: string) {
  const ref = useRef<HTMLDivElement>(null);
  const { enabled } = usePresentationState();
  const previous = useRef<{ keys: Set<string>; query: string } | null>(null);
  useLayoutEffect(() => {
    const before = previous.current;
    previous.current = { keys: new Set(items.map((item) => item.key)), query };
    const list = ref.current;
    if (!enabled || !list || !before) return;
    if (before.query !== query) {
      fadeResults(list);
      return;
    }
    for (let i = 0; i < items.length; i++) {
      if (before.keys.has(items[i].key)) continue;
      const row = list.children[i];
      if (!row) continue;
      const rect = row.getBoundingClientRect();
      if (rect.top >= innerHeight) break;
      if (rect.bottom > 0) row.animate([{ opacity: 0.4 }, { opacity: 1 }], 185);
    }
  }, [enabled, items, query]);
  return ref;
}
