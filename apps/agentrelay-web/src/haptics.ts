export type HapticEvent = 'tap' | 'success' | 'burn';

export type HapticChannel = 'ios-switch' | 'vibrate' | 'desktop-fallback' | 'none';

export interface HapticResult {
  triggered: boolean;
  channel: HapticChannel;
}

export interface HapticOptions {
  target?: HTMLElement | null;
  forceIosSwitch?: boolean;
}

const IOS_SWITCH_CONTAINER_ID = 'ttl-ios-haptic-host';
const IOS_SWITCH_INPUT_ID = 'ttl-ios-haptic-switch';
const RECOIL_CLASS = 'ttl-haptic-recoil';

const VIBRATE_PATTERNS: Record<HapticEvent, number | number[]> = {
  tap: 10,
  success: [12, 24, 18],
  burn: [24, 30, 42],
};

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

export function isCoarsePointerEnvironment(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  try {
    return window.matchMedia('(pointer: coarse)').matches;
  } catch {
    return false;
  }
}

export function isIosSafariEnvironment(): boolean {
  if (typeof navigator === 'undefined') {
    return false;
  }
  try {
    const ua = navigator.userAgent || '';
    const isAppleMobile =
      /iP(hone|od|ad)/i.test(ua) ||
      (/Macintosh/i.test(ua) && typeof navigator.maxTouchPoints === 'number' && navigator.maxTouchPoints > 1);
    const isWebKit = /AppleWebKit/i.test(ua) && !/CriOS|FxiOS|EdgiOS/i.test(ua);
    return isAppleMobile && isWebKit;
  } catch {
    return false;
  }
}

/**
 * Triggers iOS Safari 17.4+/18+ Taptic Engine via a visually hidden
 * `<input type="checkbox" switch>` + `<label>` synthetic click on direct user interaction.
 * Zero visible DOM flicker, inaccessible to screen readers/tabbing, safely guarded.
 */
export function triggerIosSwitchHaptic(doc?: Document): boolean {
  const targetDoc = doc ?? (typeof document !== 'undefined' ? document : null);
  if (!targetDoc || !targetDoc.body) {
    return false;
  }

  try {
    let container = targetDoc.getElementById(IOS_SWITCH_CONTAINER_ID);
    let label: HTMLLabelElement | null = null;

    if (!container) {
      container = targetDoc.createElement('div');
      container.id = IOS_SWITCH_CONTAINER_ID;
      container.setAttribute('aria-hidden', 'true');
      container.style.position = 'fixed';
      container.style.top = '-9999px';
      container.style.left = '-9999px';
      container.style.width = '1px';
      container.style.height = '1px';
      container.style.opacity = '0';
      container.style.overflow = 'hidden';
      container.style.pointerEvents = 'none';

      const input = targetDoc.createElement('input');
      input.id = IOS_SWITCH_INPUT_ID;
      input.type = 'checkbox';
      input.setAttribute('switch', '');
      input.tabIndex = -1;
      input.setAttribute('aria-hidden', 'true');

      label = targetDoc.createElement('label');
      label.htmlFor = IOS_SWITCH_INPUT_ID;
      label.setAttribute('aria-hidden', 'true');

      container.appendChild(input);
      container.appendChild(label);
      targetDoc.body.appendChild(container);
    } else {
      label = container.querySelector('label');
    }

    if (!label) {
      return false;
    }

    label.click();
    return true;
  } catch {
    return false;
  }
}

function applyMicroRecoil(target: HTMLElement | null | undefined): boolean {
  if (!target) {
    return false;
  }
  try {
    target.classList.remove(RECOIL_CLASS);
    // Force a reflow only when offsetWidth exists so rapid clicks re-trigger smoothly
    void target.offsetWidth;
    target.classList.add(RECOIL_CLASS);
    if (typeof window !== 'undefined' && typeof window.setTimeout === 'function') {
      window.setTimeout(() => {
        try {
          target.classList.remove(RECOIL_CLASS);
        } catch {
          // ignore
        }
      }, 190);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * User-gesture-safe tactile feedback across iOS Safari, Android Chrome, and Desktop/macOS.
 * Respects `prefers-reduced-motion` and never throws in headless or JSDOM/happy-dom environments.
 */
export function triggerHaptic(event: HapticEvent, options?: HapticOptions): HapticResult {
  if (prefersReducedMotion()) {
    return { triggered: false, channel: 'none' };
  }

  const target = options?.target ?? null;

  // 1. iOS Safari 17.4+/18+ Taptic Engine via hidden <input type="checkbox" switch> + <label> click
  if (options?.forceIosSwitch || isIosSafariEnvironment()) {
    if (triggerIosSwitchHaptic()) {
      if (target) {
        applyMicroRecoil(target);
      }
      return { triggered: true, channel: 'ios-switch' };
    }
  }

  // 2. Android Chrome / Vibration API (gated behind pointer: coarse so desktop Chromium does not swallow desktop recoil)
  if (
    isCoarsePointerEnvironment() &&
    typeof navigator !== 'undefined' &&
    typeof navigator.vibrate === 'function'
  ) {
    try {
      const ok = navigator.vibrate(VIBRATE_PATTERNS[event]);
      if (ok) {
        if (target) {
          applyMicroRecoil(target);
        }
        return { triggered: true, channel: 'vibrate' };
      }
    } catch {
      // fall through to desktop fallback
    }
  }

  // 3. Desktop/macOS fallback: silent CSS spring micro-recoil
  const recoiled = applyMicroRecoil(target);

  if (recoiled) {
    return { triggered: true, channel: 'desktop-fallback' };
  }

  return { triggered: false, channel: 'none' };
}

export function cleanupHapticsForTesting(): void {
  if (typeof document === 'undefined') {
    return;
  }
  try {
    const existing = document.getElementById(IOS_SWITCH_CONTAINER_ID);
    if (existing) {
      existing.remove();
    }
  } catch {
    // ignore
  }
}
