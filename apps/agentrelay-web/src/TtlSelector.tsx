import { useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent } from 'react';
import { triggerHaptic } from './haptics';
import type { Translations } from './i18n';
import { TTL_OPTIONS, type TtlMinutes } from './types';

interface TtlSelectorProps {
  value: TtlMinutes;
  onChange: (value: TtlMinutes) => void;
  labels: Pick<Translations, 'ttlGroupLabel' | 'ttlButtonAria' | 'ttlShort'>;
}

const lastIndex = TTL_OPTIONS.length - 1;

export function TtlSelector({ value, onChange, labels }: TtlSelectorProps) {
  const radios = useRef<Array<HTMLButtonElement | null>>([]);
  const gesture = useRef<{ id: number; startX: number; moved: boolean; index: number } | null>(null);
  const [dragging, setDragging] = useState(false);
  const [dragTrackIndex, setDragTrackIndex] = useState<number | null>(null);
  const selectedIndex = Math.max(0, TTL_OPTIONS.findIndex((option) => option.minutes === value));
  const trackPos = dragTrackIndex ?? selectedIndex;

  const select = (index: number) => {
    const option = TTL_OPTIONS[index];
    if (!option) return;
    onChange(option.minutes);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number;
    switch (event.key) {
      case 'ArrowRight':
      case 'ArrowDown':
        nextIndex = (index + 1) % TTL_OPTIONS.length;
        break;
      case 'ArrowLeft':
      case 'ArrowUp':
        nextIndex = (index + lastIndex) % TTL_OPTIONS.length;
        break;
      case 'Home':
        nextIndex = 0;
        break;
      case 'End':
        nextIndex = lastIndex;
        break;
      default:
        return;
    }
    event.preventDefault();
    select(nextIndex);
    radios.current[nextIndex]?.focus({ preventScroll: true });
    triggerHaptic('tap', { target: radios.current[nextIndex] });
  };

  const pointerTrackIndex = (clientX: number) => {
    // Use the radio centers so the snap points match the grid at every track width.
    const first = radios.current[0]?.getBoundingClientRect();
    const last = radios.current[lastIndex]?.getBoundingClientRect();
    if (!first || !last) return null;
    const start = first.left + first.width / 2;
    const end = last.left + last.width / 2;
    if (end <= start) return null;
    const offset = Math.min(1, Math.max(0, (clientX - start) / (end - start)));
    return offset * lastIndex;
  };

  const handlePointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (gesture.current || event.isPrimary === false || event.button !== 0) return;
    // Selection commits through the pointer handlers, without native button focus.
    event.preventDefault();
    // Canceling the default also preserves an existing keyboard focus ring.
    const focusedRadio = radios.current.find((radio) => radio === event.currentTarget.ownerDocument.activeElement);
    focusedRadio?.blur();
    gesture.current = { id: event.pointerId, startX: event.clientX, moved: false, index: selectedIndex };
    try {
      event.currentTarget.setPointerCapture?.(event.pointerId);
    } catch {
      // If capture is unavailable, leaving the track ends the gesture.
    }
  };

  const handlePointerMove = (event: PointerEvent<HTMLDivElement>) => {
    const active = gesture.current;
    if (!active || active.id !== event.pointerId) return;
    if (!active.moved) {
      if (Math.abs(event.clientX - active.startX) < 4) return;
      active.moved = true;
      setDragging(true);
    }
    const trackIndex = pointerTrackIndex(event.clientX);
    if (trackIndex === null) return;
    setDragTrackIndex(trackIndex);
    const nearest = Math.round(trackIndex);
    if (nearest !== active.index) {
      active.index = nearest;
      select(nearest);
    }
  };

  const endGesture = (event: PointerEvent<HTMLDivElement>) => {
    if (gesture.current?.id !== event.pointerId) return;
    gesture.current = null;
    setDragTrackIndex(null);
    setDragging(false);
    try {
      if (event.currentTarget.hasPointerCapture?.(event.pointerId)) {
        event.currentTarget.releasePointerCapture?.(event.pointerId);
      }
    } catch {
      // The browser may already have released the pointer after cancellation.
    }
  };

  const handlePointerUp = (event: PointerEvent<HTMLDivElement>) => {
    const active = gesture.current;
    if (!active || active.id !== event.pointerId) return;

    const trackIndex = pointerTrackIndex(event.clientX);
    let index = active.index;
    if (trackIndex !== null) {
      index = Math.round(trackIndex);
    } else if (!active.moved && event.target instanceof Element) {
      const button = event.target.closest<HTMLButtonElement>('button[data-testid]');
      index = button ? radios.current.indexOf(button) : -1;
    }
    if (index >= 0) {
      select(index);
      triggerHaptic('tap', { target: radios.current[index] });
    }
    endGesture(event);
  };

  return (
    <div
      className={`switcher-track${dragging ? ' is-dragging' : ''}`}
      role="radiogroup"
      aria-label={labels.ttlGroupLabel}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerUp}
      onPointerCancel={endGesture}
      onLostPointerCapture={endGesture}
      onPointerLeave={(event) => {
        if (!event.currentTarget.hasPointerCapture?.(event.pointerId)) endGesture(event);
      }}
    >
      <div
        className="segment-thumb"
        style={{ transform: `translateX(${trackPos * 100}%)` }}
        aria-hidden="true"
      >
        <span className="segment-edge-left" />
        <span className="segment-edge-right" />
      </div>
      {TTL_OPTIONS.map((option, index) => {
        const active = index === selectedIndex;
        const proximity = Math.max(0, 1 - Math.abs(trackPos - index));
        return (
          <button
            key={option.id}
            ref={(element) => { radios.current[index] = element; }}
            type="button"
            role="radio"
            aria-checked={active}
            tabIndex={active ? 0 : -1}
            aria-label={labels.ttlButtonAria(option.minutes)}
            className={`segment-btn${active ? ' is-active' : ''}`}
            style={{ '--segment-proximity': proximity } as CSSProperties}
            onKeyDown={(event) => handleKeyDown(event, index)}
            onClick={(event) => {
              // Pointer gestures already commit on pointerup. Keep keyboard and AT clicks.
              if (event.detail !== 0) return;
              select(index);
              triggerHaptic('tap', { target: event.currentTarget });
            }}
            data-testid={`ttl-${option.id}-btn`}
          >
            {labels.ttlShort(option.minutes)}
          </button>
        );
      })}
    </div>
  );
}
