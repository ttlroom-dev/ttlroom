// @vitest-environment happy-dom
import { act, createElement, useState } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getTranslations } from '../src/i18n';
import { TtlSelector } from '../src/TtlSelector';
import type { TtlMinutes } from '../src/types';

describe('TTL selector', () => {
  let container: HTMLDivElement;
  let root: Root;
  let track: HTMLDivElement;
  let radios: HTMLButtonElement[];
  const changed = vi.fn<(value: TtlMinutes) => void>();

  beforeEach(async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    changed.mockClear();
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);

    function Harness() {
      const [value, setValue] = useState<TtlMinutes>(30);
      return createElement(TtlSelector, {
        value,
        onChange: (next) => {
          changed(next);
          setValue(next);
        },
        labels: getTranslations('en'),
      });
    }

    await act(async () => root.render(createElement(Harness)));
    track = container.querySelector('[role="radiogroup"]')!;
    radios = Array.from(track.querySelectorAll('[role="radio"]'));
    radios.forEach((radio, index) => {
      vi.spyOn(radio, 'focus');
      vi.spyOn(radio, 'getBoundingClientRect').mockReturnValue(new DOMRect(100 + 40 * index, 0, 40, 40));
    });
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  async function firePointer(
    target: HTMLElement,
    type: string,
    clientX: number,
    pointerType = 'mouse',
    pointerId = 1,
    isPrimary = true,
  ) {
    await act(async () => {
      target.dispatchEvent(new PointerEvent(type, {
        bubbles: true, cancelable: true, pointerId, pointerType, clientX, isPrimary, button: 0,
      }));
    });
    for (const radio of radios) expect(radio.focus).not.toHaveBeenCalled();
  }

  function expectSelected(index: number) {
    expect(radios.map((radio) => radio.getAttribute('aria-checked')))
      .toEqual(radios.map((_, i) => String(i === index)));
    expect(radios.map((radio) => radio.tabIndex))
      .toEqual(radios.map((_, i) => i === index ? 0 : -1));
  }

  function expectProximities(expected: number[]) {
    radios.forEach((radio, index) => {
      const proximity = radio.style.getPropertyValue('--segment-proximity');
      expect(proximity).not.toBe('');
      expect(Number(proximity)).toBeCloseTo(expected[index]!, 8);
    });
  }

  function expectThumb(percentage: number, dragging = false) {
    expect(track.classList.contains('is-dragging')).toBe(dragging);
    const transform = track.querySelector<HTMLElement>('.segment-thumb')!.style.transform;
    if (dragging) {
      const position = transform.match(/^translateX\(([\d.]+)%\)$/);
      expect(position).not.toBeNull();
      expect(Number(position?.[1])).toBeCloseTo(percentage, 8);
    } else {
      expect(transform).toBe(`translateX(${percentage}%)`);
    }
  }

  it('tracks mouse stops live, clamps outside both ends, and releases capture on pointerup', async () => {
    let captured: number | null = null;
    const capture = vi.fn((id: number) => { captured = id; });
    const release = vi.fn(() => { captured = null; });
    track.setPointerCapture = capture;
    track.hasPointerCapture = (id) => captured === id;
    track.releasePointerCapture = release;

    await firePointer(radios[1]!, 'pointerdown', 160);
    expect(capture).toHaveBeenCalledWith(1);
    expectSelected(2);
    expectThumb(200);
    await firePointer(track, 'pointermove', 164); // Exactly 4px crosses the threshold.
    expectSelected(1);
    expectThumb(110, true);

    await firePointer(track, 'pointermove', 245);
    expectSelected(3);
    expectThumb(312.5, true);
    await firePointer(track, 'pointermove', 250); // Same stop: no second activation.
    expectThumb(325, true);
    expect(changed.mock.calls.map(([ttl]) => ttl)).toEqual([15, 60]);
    await firePointer(track, 'pointermove', 60);
    expectSelected(0);
    expectThumb(0, true);
    await firePointer(track, 'pointermove', 365);
    expectSelected(5);
    expectThumb(500, true);
    await firePointer(track, 'pointermove', 311);
    expectThumb(477.5, true);
    await firePointer(track, 'pointerup', 311);
    expect(release).toHaveBeenCalledWith(1);
    expectThumb(500);
    await firePointer(track, 'pointermove', 120);
    expectSelected(5);
    expect(changed.mock.calls.map(([ttl]) => ttl)).toEqual([15, 60, 5, 240, 240]);
  });

  it.each([
    ['mouse', 'pointerup'],
    ['touch', 'pointercancel'],
  ])('interpolates adjacent labels during %s drag and resets on %s', async (pointerType, endEvent) => {
    expectProximities([0, 0, 1, 0, 0, 0]);
    await firePointer(radios[2]!, 'pointerdown', 200, pointerType);
    for (const offset of [0.25, 0.5, 0.75]) {
      await firePointer(track, 'pointermove', 200 + 40 * offset, pointerType);
      expectSelected(offset < 0.5 ? 2 : 3);
      expectProximities([0, 0, 1 - offset, offset, 0, 0]);
    }
    await firePointer(track, endEvent, 230, pointerType);
    expectSelected(3);
    expectProximities([0, 0, 0, 1, 0, 0]);
  });

  it.each(['pointercancel', 'lostpointercapture', 'pointerout'])(
    'ends tracking after %s and accepts a new gesture even without working capture',
    async (endEvent) => {
      track.setPointerCapture = () => { throw new Error('No capture'); };
      await firePointer(track, 'pointerdown', 255);
      await firePointer(track, 'pointermove', 250);
      expectSelected(3);
      expectThumb(325, true);
      await firePointer(track, endEvent, 300);
      expectThumb(300);
      await firePointer(track, 'pointermove', 120);
      await firePointer(track, 'pointerup', 120);
      expectSelected(3);
      await firePointer(track, 'pointerdown', 120, 'mouse', 2);
      await firePointer(track, 'pointerup', 120, 'mouse', 2);
      expectSelected(0);
      expect(changed.mock.calls.map(([ttl]) => ttl)).toEqual([60, 5]);
    },
  );

  it('tracks a single finger and handles a subsequent tap or track click without duplicate activation', async () => {
    await firePointer(radios[4]!, 'pointerdown', 290, 'touch', 8);
    expectSelected(2);
    await firePointer(track, 'pointerdown', 120, 'touch', 9, false);
    await firePointer(track, 'pointermove', 120, 'touch', 9, false);
    await firePointer(track, 'pointercancel', 120, 'touch', 9, false);
    expectSelected(2);
    await firePointer(track, 'pointermove', 280, 'touch', 8);
    expectSelected(4);
    await firePointer(track, 'pointermove', 200, 'touch', 8);
    expectSelected(2);
    await firePointer(track, 'pointerup', 160, 'touch', 8);
    expectSelected(1);
    expectThumb(100);

    await firePointer(radios[5]!, 'pointerdown', 320, 'touch', 10);
    expectSelected(1);
    expectThumb(100);
    await firePointer(radios[5]!, 'pointerup', 320, 'touch', 10);
    expectSelected(5);
    expectThumb(500);
    await act(async () => {
      radios[5]!.dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 1 }));
    });
    await firePointer(track, 'pointerdown', 105);
    expectSelected(5);
    await firePointer(track, 'pointerup', 105);
    expectSelected(0);
    expect(changed.mock.calls.map(([ttl]) => ttl)).toEqual([120, 30, 15, 240, 5]);
  });

  it.each([false, true])('treats sub-4px movement as a plain tap (no layout: %s)', async (noLayout) => {
    if (noLayout) {
      for (const radio of radios) vi.mocked(radio.getBoundingClientRect).mockReturnValue(new DOMRect());
    }
    const target = radios[4]!;
    const x = noLayout ? 0 : 280;
    await firePointer(target, 'pointerdown', x);
    expectThumb(200);
    await firePointer(target, 'pointermove', x + 3);
    expectThumb(200);
    expect(changed).not.toHaveBeenCalled();

    await firePointer(target, 'pointerup', x + 3);
    expectSelected(4);
    expectThumb(400);
    expect(changed).toHaveBeenCalledExactlyOnceWith(120);

    await act(async () => radios[1]!.click()); // detail === 0, as for keyboard/AT clicks.
    expectSelected(1);
    expectThumb(100);
  });

  it('clears existing radio focus when switching from keyboard to pointer', async () => {
    radios[2]!.focus();
    vi.mocked(radios[2]!.focus).mockClear();
    await firePointer(radios[2]!, 'pointerdown', 200);
    expect(document.activeElement).not.toBe(radios[2]);
    await firePointer(radios[2]!, 'pointerup', 200);
    expectSelected(2);
  });

  it('keeps localized ARIA labels, roving focus, keyboard navigation and non-pointer clicks', async () => {
    expect(track.getAttribute('aria-label')).toBe('Room lifetime');
    expect(radios[2]!.getAttribute('aria-label')).toBe(getTranslations('en').ttlButtonAria(30));
    radios[2]!.focus();
    expectSelected(2);
    expect(document.activeElement).toBe(radios[2]);
    for (const [key, index] of [
      ['ArrowRight', 3], ['ArrowLeft', 2], ['End', 5], ['ArrowDown', 0], ['ArrowUp', 5], ['Home', 0],
    ] as const) {
      await act(async () => {
        document.activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
      });
      expectSelected(index);
      expect(document.activeElement).toBe(radios[index]);
      expect(radios[index]!.focus).toHaveBeenLastCalledWith({ preventScroll: true });
    }
    await act(async () => radios[4]!.click());
    expectSelected(4);
  });
});
