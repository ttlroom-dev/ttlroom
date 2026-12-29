import { EndpointTeaser, RoomFeedback } from './public/EndpointTeaser';
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type RefObject,
} from 'react';
import {
  AgentRelayApiError,
  closeRoom,
  createRoom,
  decryptWireMessage,
  fetchRoomMessages,
  getApiBaseUrl,
  getEffectiveApiOrigin,
  getRoomStatus,
  submitFeedback,
  submitPqHandshake,
  subscribeToRoom,
  type AuthHeaderMode,
  type StreamTransport,
} from './api';
import { copyToClipboard } from './clipboard';
import {
  computeKeyFingerprint,
  decodeBase64UrlStrict,
  generateRoomKey,
  isValidRoomKey,
} from './crypto';
import { downloadMarkdownFile, formatTranscriptMarkdown } from './export';
import { isIosSafariEnvironment, triggerHaptic, triggerIosSwitchHaptic } from './haptics';
import {
  formatCountdown,
  formatMessageTime,
  getTranslations,
  localizeApiError,
} from './i18n';
import {
  PqCryptoError,
  PqHostPendingHandshake,
  PqRatchetSession,
  completePqGuestHandshake,
  completePqHostHandshake,
  isValidPqHostPin,
  verifyPqHostPinOrThrow,
} from './pqCrypto';
import {
  CANONICAL_SKILL_MD,
  MCP_PACKAGE,
  MCP_INSTALL,
  MCP_CLIENT_CONFIGS,
  MCP_CLIENT_IDS,
  MCP_CLIENT_SKILL_COMMANDS,
  buildAgentPrompt,
  buildHostWatchUrl,
  buildPqHostSetupPrompt,
  MAX_ROOM_TOPIC_LENGTH,
  buildGuestInviteUrl,
  extractRoomIdFromPath,
  isMcpPathname,
  parseJoinLinkInput,
  parseRoomInviteFragment,
  type McpClientId,
} from './prompts';
import { installTelemetryErrorListeners, sendTelemetry } from './telemetry';
import { TtlSelector } from './TtlSelector';
import {
  FEATURE_FLAGS,
  FEEDBACK_TAGS,
  isDurationUnlocked,
  type DecryptedRoomMessage,
  type EncryptionMode,
  type FeedbackRating,
  type FeedbackSurface,
  type FeedbackTag,
  type FeedbackViewport,
  type GuestInviteParams,
  type HostSession,
  type HostWatchInviteParams,
  type Locale,
  type PqHandshakeState,
  type RoomDirection,
  type RoomStatus,
  type RoomStatusResponse,
  type Theme,
  type TtlMinutes,
  type WireRoomMessage,
} from './types';

export { FEATURE_FLAGS } from './types';

const LOCALE_STORAGE_KEY = 'ttlroom:locale';
const LEGACY_LOCALE_STORAGE_KEY = 'agentrelay:locale';
const THEME_STORAGE_KEY = 'ttlroom:theme';
const LEGACY_THEME_STORAGE_KEY = 'agentrelay:theme';
const HOST_SESSION_STORAGE_KEY = 'ttlroom:hostSession';
const LEGACY_HOST_SESSION_STORAGE_KEY = 'agentrelay:hostSession';
const IMPORTED_ROOM_HISTORY_STATE = { importedRoom: true };
const HOST_WATCH_HISTORY_STATE = { ...IMPORTED_ROOM_HISTORY_STATE, hostWatch: true };
// Only non-secret recovery hints go into history. Tokens and the host pin stay in RAM.
const PQ_GUEST_HISTORY_STATE = { ...IMPORTED_ROOM_HISTORY_STATE, pqGuest: true };
const BURN_CONFIRM_GUARD_MS = 250;
const GUEST_STATUS_POLL_MS = 10_000;
const ROOM_STATUS_POLL_MS = 1_000;
const SEAL_UNLOCK_ANIMATION_MS = 450;
const MAX_TIMEOUT_MS = 2_147_483_647;

function isTimestampExpired(expiresAt: string | null | undefined, nowMs = Date.now()): boolean {
  if (!expiresAt) {
    return false;
  }
  const expMs = Date.parse(expiresAt);
  return !Number.isNaN(expMs) && expMs <= nowMs;
}

// A poll started before an SSE extension can arrive after it.
function latestExpiry(current: string, incoming?: string): string {
  return incoming && Date.parse(incoming) > Date.parse(current) ? incoming : current;
}

function useRoomStatusPoll({
  roomId,
  token,
  expiresAt,
  authHeaderMode,
  observe = false,
  onStatus,
  onAccessError,
}: {
  roomId: string | undefined;
  token: string | undefined;
  expiresAt: string | undefined;
  authHeaderMode?: AuthHeaderMode;
  observe?: boolean;
  onStatus: (status: Partial<RoomStatusResponse>) => boolean | void;
  onAccessError?: (error: AgentRelayApiError) => void;
}) {
  useEffect(() => {
    if (!roomId || !token || !expiresAt) return;

    const controller = new AbortController();
    const { signal } = controller;
    let timer: number;
    const poll = async () => {
      if (signal.aborted || isTimestampExpired(expiresAt)) return;
      try {
        const status = await getRoomStatus(roomId, token, signal, authHeaderMode, observe);
        if (signal.aborted) return;
        if (onStatus(status) === false || status.wiped || status.status === 'expired' ||
            isTimestampExpired(status.expiresAt)) return;
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof AgentRelayApiError) {
          if (err.code === 'ROOM_WIPED' || err.code === 'ROOM_BURNED') {
            onStatus({ status: 'closed', wiped: true });
            return;
          }
          if (err.code === 'ROOM_EXPIRED' || err.status === 404 || err.status === 410) {
            onStatus({ status: 'expired', closeReason: 'expired' });
            return;
          }
          if (err.status === 401 || err.status === 403) {
            onAccessError?.(err);
            return;
          }
        }
      }
      timer = window.setTimeout(poll, ROOM_STATUS_POLL_MS);
    };
    timer = window.setTimeout(poll, ROOM_STATUS_POLL_MS);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [roomId, token, expiresAt, authHeaderMode, observe, onStatus, onAccessError]);
}

function useCountdownClock(active: boolean, setNowMs: (nowMs: number) => void, intervalMs = 1000) {
  useEffect(() => {
    if (!active) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [active, setNowMs, intervalMs]);
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

function computeCiphertextByteLength(ciphertext?: string): number {
  if (!ciphertext) {
    return 0;
  }
  const decoded = decodeBase64UrlStrict(ciphertext);
  if (decoded) {
    return decoded.byteLength;
  }
  return Math.floor((ciphertext.length * 3) / 4);
}

function truncateWireBase64Url(value?: string, head = 10, tail = 4): string {
  if (!value) {
    return '—';
  }
  if (value.length <= head + tail + 1) {
    return value;
  }
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

type ToastKey =
  | 'copiedAgentPrompt' | 'copiedHostPrompt' | 'copiedOwnerLink' | 'copiedGuestLink' | 'copiedGuestPrompt'
  | 'mcpCopiedConfigToast' | 'mcpCopiedInstallToast' | 'mcpCopiedSkillCommandToast'
  | 'clipboardFallbackNotice' | 'wipeUnconfirmedNotice' | 'errorCloseRoom'
  | 'roomWipedE2eeBanner' | 'roomWipedPqBanner' | 'roomWipedTlsBanner' | 'roomWipedPqOwnerBanner';

interface ToastState {
  kind: 'success' | 'warn' | 'danger';
  key: ToastKey;
  apiCode?: string;
}

function useTransientToast() {
  const [toast, setToast] = useState<ToastState | null>(null);
  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4000);
    return () => window.clearTimeout(timer);
  }, [toast]);
  return [toast, setToast] as const;
}

interface HostManualCopyState {
  generation: number;
  roomId: string;
  label: string;
  text: string;
}

interface GuestManualCopyState {
  generation: number;
  label: string;
  text: string;
}

interface ScopedGuestStatus {
  generation: number;
  roomId: string;
  status: RoomStatusResponse;
}

interface ScopedGuestMessages {
  generation: number;
  roomId: string;
  messages: DecryptedRoomMessage[];
}

interface ScopedHostWatchStatus {
  generation: number;
  roomId: string;
  status: RoomStatusResponse;
  verified: boolean;
}

interface ScopedHostWatchMessages {
  generation: number;
  roomId: string;
  messages: DecryptedRoomMessage[];
}

function readStoredLocale(): Locale {
  try {
    const val =
      window.localStorage.getItem(LOCALE_STORAGE_KEY) ??
      window.localStorage.getItem(LEGACY_LOCALE_STORAGE_KEY);
    if (val === 'ru' || val === 'en') {
      return val;
    }
  } catch {
    // ignore storage errors
  }
  if (typeof navigator !== 'undefined' && typeof navigator.language === 'string') {
    if (navigator.language.toLowerCase().startsWith('ru')) {
      return 'ru';
    }
  }
  return 'en';
}

function readStoredTheme(): Theme {
  try {
    const val =
      window.localStorage.getItem(THEME_STORAGE_KEY) ??
      window.localStorage.getItem(LEGACY_THEME_STORAGE_KEY);
    if (val === 'light' || val === 'dark') {
      return val;
    }
  } catch {
    // ignore storage errors
  }
  return 'light';
}

function persistPreference(key: string, legacyKey: string, value: string, migrateOnly = false): void {
  try {
    if (migrateOnly && window.localStorage.getItem(legacyKey) === null) return;
    window.localStorage.setItem(key, value);
    window.localStorage.removeItem(legacyKey);
  } catch {
    // Storage may be unavailable; the preference still applies in this tab.
  }
}

function readStoredHostSession(): HostSession | null {
  try {
    const raw =
      window.sessionStorage.getItem(HOST_SESSION_STORAGE_KEY) ??
      window.sessionStorage.getItem(LEGACY_HOST_SESSION_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as Partial<HostSession>;
    if (
      !parsed ||
      typeof parsed.roomId !== 'string' ||
      typeof parsed.hostToken !== 'string' ||
      typeof parsed.guestToken !== 'string' ||
      typeof parsed.spectatorToken !== 'string' ||
      typeof parsed.expiresAt !== 'string'
    ) {
      return null;
    }
    const expMs = Date.parse(parsed.expiresAt);
    if (
      Boolean(parsed.wiped) ||
      parsed.encryptionMode === 'pq_e2ee' ||
      Number.isNaN(expMs) ||
      expMs <= Date.now()
    ) {
      window.sessionStorage.removeItem(HOST_SESSION_STORAGE_KEY);
      window.sessionStorage.removeItem(LEGACY_HOST_SESSION_STORAGE_KEY);
      return null;
    }
    return {
      roomId: parsed.roomId,
      hostToken: parsed.hostToken,
      guestToken: parsed.guestToken,
      spectatorToken: parsed.spectatorToken,
      key: typeof parsed.key === 'string' ? parsed.key : '',
      encryptionMode: parsed.encryptionMode === 'tls_ephemeral' ? 'tls_ephemeral' : 'e2ee',
      direction:
        parsed.direction === 'ask' ||
        parsed.direction === 'answer' ||
        parsed.direction === 'discuss'
          ? parsed.direction
          : 'ask',
      topic: typeof parsed.topic === 'string' ? parsed.topic : '',
      ttlMinutes: typeof parsed.ttlMinutes === 'number' ? parsed.ttlMinutes : 30,
      expiresAt: parsed.expiresAt,
      maxTurns: typeof parsed.maxTurns === 'number' ? parsed.maxTurns : 200,
      status:
        parsed.status === 'open' ||
        parsed.status === 'active' ||
        parsed.status === 'closed' ||
        parsed.status === 'expired'
          ? parsed.status
          : 'open',
      closeReason: typeof parsed.closeReason === 'string' ? parsed.closeReason : null,
      wiped: Boolean(parsed.wiped),
      messageCount: typeof parsed.messageCount === 'number' ? parsed.messageCount : 0,
      hostConnected: Boolean(parsed.hostConnected),
      guestConnected: Boolean(parsed.guestConnected),
    };
  } catch {
    return null;
  }
}

function writeStoredHostSession(session: HostSession | null): void {
  try {
    window.sessionStorage.removeItem(LEGACY_HOST_SESSION_STORAGE_KEY);
    // Strict RAM-only custody for pq_e2ee: NEVER persist pq_e2ee rooms or secrets to Web Storage.
    if (!session || session.wiped || session.encryptionMode === 'pq_e2ee') {
      window.sessionStorage.removeItem(HOST_SESSION_STORAGE_KEY);
      return;
    }
    const expMs = Date.parse(session.expiresAt);
    if (session.status === 'expired' || Number.isNaN(expMs) || expMs <= Date.now()) {
      // Retain only non-secret terminal metadata after expiry; purge all tokens, key, and topic.
      window.sessionStorage.setItem(
        HOST_SESSION_STORAGE_KEY,
        JSON.stringify({
          roomId: session.roomId,
          encryptionMode: session.encryptionMode,
          status: 'expired',
          expiresAt: session.expiresAt,
        }),
      );
      return;
    }
    window.sessionStorage.setItem(HOST_SESSION_STORAGE_KEY, JSON.stringify({ ...session, hostActive: undefined, guestActive: undefined }));
  } catch {
    // ignore storage errors
  }
}

function getCurrentOrigin(): string {
  if (
    typeof window !== 'undefined' &&
    window.location?.origin &&
    window.location.origin !== 'null'
  ) {
    return window.location.origin;
  }
  return 'http://localhost:5174';
}

function maskGuestInviteUrl(fullUrl: string): string {
  const hashIdx = fullUrl.indexOf('#');
  if (hashIdx === -1) {
    return fullUrl;
  }
  return `${fullUrl.slice(0, hashIdx + 1)}••••••••••••`;
}

function maskKeyPreview(key: string): string {
  if (!key || key.length < 8) {
    return '#••••••••';
  }
  return `#${key.slice(0, 4)}...${key.slice(-3)}`;
}

function mergeDecryptedMessages(
  prev: DecryptedRoomMessage[],
  incoming: DecryptedRoomMessage[],
): DecryptedRoomMessage[] {
  if (incoming.length === 0) {
    return prev;
  }
  const bySeq = new Map<number, DecryptedRoomMessage>();
  for (const item of prev) {
    bySeq.set(item.seq, item);
  }
  for (const item of incoming) {
    bySeq.set(item.seq, item);
  }
  return Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
}

function ChevronSvg() {
  return (
    <svg
      width="12"
      height="12"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

function SparkleSvg() {
  return (
    <svg width="9" height="9" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M12 2L14.5 9.5L22 12L14.5 14.5L12 22L9.5 14.5L2 12L9.5 9.5L12 2Z" />
    </svg>
  );
}

function LockSvg() {
  return (
    <svg
      width="13"
      height="13"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="4" y="11" width="16" height="10" rx="2.5" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </svg>
  );
}

function KeySvg() {
  return (
    <svg
      width="13"
      height="13"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="7.5" cy="15.5" r="4.5" />
      <path d="m21 2-9.6 9.6" />
      <path d="m15.5 7.5 3 3L22 7l-3-3" />
    </svg>
  );
}

interface GuidePanelProps {
  locale: Locale;
  activeTab: 'host' | 'guest';
  onTabChange: (tab: 'host' | 'guest') => void;
  onClose: () => void;
}

function GuidePanel({ locale, activeTab, onTabChange, onClose }: GuidePanelProps) {
  const t = getTranslations(locale);
  const steps = activeTab === 'host' ? t.guideHostSteps : t.guideGuestSteps;
  const hostTabRef = useRef<HTMLButtonElement | null>(null);
  const guestTabRef = useRef<HTMLButtonElement | null>(null);

  const handleTabKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      let nextTab: 'host' | 'guest' = activeTab;
      if (e.key === 'Home') {
        nextTab = 'host';
      } else if (e.key === 'End') {
        nextTab = 'guest';
      } else {
        nextTab = activeTab === 'host' ? 'guest' : 'host';
      }
      onTabChange(nextTab);
      const nextBtn = nextTab === 'host' ? hostTabRef.current : guestTabRef.current;
      nextBtn?.focus();
      triggerHaptic('tap', { target: nextBtn });
    }
  };

  return (
    <section
      id="guide-panel"
      className="guide-panel"
      aria-label={t.guideToggle}
      data-testid="guide-panel"
    >
      <div className="guide-header">
        <div className="guide-tabs" role="tablist" aria-label={t.guideToggle}>
          <button
            ref={hostTabRef}
            id="guide-tab-host"
            type="button"
            role="tab"
            aria-selected={activeTab === 'host'}
            aria-controls="guide-tabpanel"
            tabIndex={activeTab === 'host' ? 0 : -1}
            className={`guide-tab ${activeTab === 'host' ? 'active' : ''}`}
            onKeyDown={handleTabKeyDown}
            onClick={(e) => {
              triggerHaptic('tap', { target: e.currentTarget });
              onTabChange('host');
            }}
            data-testid="guide-tab-host"
          >
            {t.guideTabHost}
          </button>
          <button
            ref={guestTabRef}
            id="guide-tab-guest"
            type="button"
            role="tab"
            aria-selected={activeTab === 'guest'}
            aria-controls="guide-tabpanel"
            tabIndex={activeTab === 'guest' ? 0 : -1}
            className={`guide-tab ${activeTab === 'guest' ? 'active' : ''}`}
            onKeyDown={handleTabKeyDown}
            onClick={(e) => {
              triggerHaptic('tap', { target: e.currentTarget });
              onTabChange('guest');
            }}
            data-testid="guide-tab-guest"
          >
            {t.guideTabGuest}
          </button>
        </div>

        <button
          type="button"
          className="btn-pill-ghost btn-pill-icon"
          onClick={(e) => {
            triggerHaptic('tap', { target: e.currentTarget });
            onClose();
          }}
          aria-label={t.guideClose}
          data-testid="guide-close-btn"
        >
          ✕
        </button>
      </div>

      <div
        id="guide-tabpanel"
        className="guide-steps-grid"
        role="tabpanel"
        aria-labelledby={activeTab === 'host' ? 'guide-tab-host' : 'guide-tab-guest'}
      >
        {steps.map((step) => (
          <div key={step.num} className="guide-step-card">
            <span className="guide-step-num">{step.num}</span>
            <h3 className="guide-step-title">{step.title}</h3>
            <p className="guide-step-desc">{step.desc}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

interface FeedbackCardProps {
  locale: Locale;
  surface: FeedbackSurface;
  mode: 'inline' | 'modal';
  contextKey: string;
  onClose?: () => void;
  headingRef?: RefObject<HTMLHeadingElement | null>;
}

function FeedbackCard({ locale, surface, mode, contextKey, onClose, headingRef }: FeedbackCardProps) {
  const t = getTranslations(locale);
  const [rating, setRating] = useState<FeedbackRating | null>(null);
  const [selectedTag, setSelectedTag] = useState<FeedbackTag | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [submitError, setSubmitError] = useState(false);

  const noteInputRef = useRef<HTMLTextAreaElement | null>(null);
  const contactInputRef = useRef<HTMLInputElement | null>(null);
  const clearFeedbackFields = () => {
    if (noteInputRef.current) noteInputRef.current.value = '';
    if (contactInputRef.current) contactInputRef.current.value = '';
  };
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearFeedbackFields();
    };
  }, []);

  useEffect(() => {
    setRating(null);
    setSelectedTag(null);
    setSubmitting(false);
    setSubmitted(false);
    setSubmitError(false);
    clearFeedbackFields();
  }, [contextKey]);

  const handleSelectRating = (nextRating: FeedbackRating, targetEl: HTMLElement | null) => {
    triggerHaptic('tap', { target: targetEl });
    setRating(nextRating);
    setSubmitError(false);
  };

  const handleSelectTag = (tag: FeedbackTag, targetEl: HTMLElement | null) => {
    triggerHaptic('tap', { target: targetEl });
    setSelectedTag((prev) => (prev === tag ? null : tag));
    setSubmitError(false);
  };

  const handleInlineKeyDown = (e: ReactKeyboardEvent<HTMLElement>) => {
    if (mode === 'inline' && e.key === 'Escape' && rating !== null && !submitted) {
      e.stopPropagation();
      setRating(null);
      setSelectedTag(null);
      setSubmitError(false);
      clearFeedbackFields();
    }
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!rating || submitting) {
      return;
    }
    setSubmitting(true);
    setSubmitError(false);

    const viewport: FeedbackViewport =
      typeof window !== 'undefined' && window.innerWidth <= 720 ? 'mobile' : 'desktop';
    const note = (noteInputRef.current?.value ?? '').trim().slice(0, 500);

    try {
      const res = await submitFeedback({
        rating,
        surface,
        tag: selectedTag ?? undefined,
        note: note || undefined,
        contact: contactInputRef.current?.value,
        viewport,
        lang: locale,
      });
      if (!mountedRef.current) {
        return;
      }
      if (res.ok) {
        clearFeedbackFields();
        setSubmitted(true);
        setSubmitError(false);
        triggerHaptic('success');
      } else {
        setSubmitError(true);
      }
    } catch {
      if (mountedRef.current) {
        setSubmitError(true);
      }
    } finally {
      if (mountedRef.current) {
        setSubmitting(false);
      }
    }
  };

  const showDetails = mode === 'modal' || rating !== null;
  const headingId = mode === 'modal' ? 'feedback-modal-title' : undefined;

  return (
    <section
      className={`feedback-card ${mode === 'modal' ? 'feedback-card-modal' : 'feedback-card-inline'}`}
      role={mode === 'modal' ? 'dialog' : undefined}
      aria-modal={mode === 'modal' ? true : undefined}
      aria-labelledby={headingId}
      aria-label={mode === 'inline' ? t.feedbackPrompt : undefined}
      onKeyDown={handleInlineKeyDown}
      data-testid={mode === 'modal' ? 'feedback-modal' : 'feedback-inline-card'}
    >
      <div className="feedback-header">
        {mode === 'modal' ? (
          <h2 id={headingId} ref={headingRef} tabIndex={-1} className="feedback-title">
            {t.feedbackModalTitle}
          </h2>
        ) : (
          <span className="feedback-prompt">{t.feedbackPrompt}</span>
        )}

        {mode === 'modal' && onClose && (
          <button
            type="button"
            className="btn-pill-ghost btn-pill-icon feedback-close-btn"
            onClick={(e) => {
              triggerHaptic('tap', { target: e.currentTarget });
              onClose();
            }}
            aria-label={t.feedbackCloseBtn}
            data-testid="feedback-close-btn"
          >
            ✕
          </button>
        )}
      </div>

      {submitted ? (
        <div className="feedback-thanks-wrap">
          <div className="ttl-banner success" role="status" data-testid="feedback-thanks">
            {t.feedbackThanks}
          </div>
          <p className="feedback-privacy-note" data-testid="feedback-privacy-note">
            {t.feedbackPrivacyNote}
          </p>
        </div>
      ) : (
        <form className="feedback-form" onSubmit={(e) => void handleSubmit(e)} noValidate>
          <div className="feedback-rating-row" role="group" aria-label={t.feedbackPrompt}>
            <button
              type="button"
              className={`feedback-rating-btn helpful ${rating === 'helpful' ? 'is-selected' : ''}`}
              aria-pressed={rating === 'helpful'}
              onClick={(e) => handleSelectRating('helpful', e.currentTarget)}
              data-testid="feedback-helpful-btn"
            >
              <span aria-hidden="true">👍</span>
              <span>{t.feedbackHelpful}</span>
            </button>
            <button
              type="button"
              className={`feedback-rating-btn issue ${rating === 'issue' ? 'is-selected' : ''}`}
              aria-pressed={rating === 'issue'}
              onClick={(e) => handleSelectRating('issue', e.currentTarget)}
              data-testid="feedback-issue-btn"
            >
              <span aria-hidden="true">⚑</span>
              <span>{t.feedbackIssue}</span>
            </button>
          </div>

          {showDetails && (
            <div className="feedback-details">
              <div
                className="feedback-tags-row"
                role="group"
                aria-label={t.feedbackTagGroupLabel}
              >
                {FEEDBACK_TAGS.map((tag) => (
                  <button
                    key={tag}
                    type="button"
                    className="choice-pill feedback-tag-btn"
                    aria-pressed={selectedTag === tag}
                    onClick={(e) => handleSelectTag(tag, e.currentTarget)}
                    data-testid={`feedback-tag-${tag}`}
                  >
                    {t.feedbackTags[tag]}
                  </button>
                ))}
              </div>

              <label className="sr-only" htmlFor={`feedback-note-${mode}`}>
                {t.feedbackNoteLabel}
              </label>
              <textarea
                id={`feedback-note-${mode}`}
                ref={noteInputRef}
                defaultValue=""
                className="feedback-note-input"
                rows={2}
                maxLength={500}
                placeholder={t.feedbackNotePlaceholder}
                autoComplete="off"
                aria-describedby={`feedback-note-privacy-${mode}`}
                data-testid="feedback-note-input"
              />
              <p
                id={`feedback-note-privacy-${mode}`}
                className="feedback-privacy-note feedback-note-hint"
                data-testid="feedback-note-privacy-hint"
              >
                {t.feedbackNotePrivacyHint}
              </p>

              <label className="feedback-contact-label" htmlFor={`feedback-contact-${mode}`}>
                {t.feedbackContactLabel}
              </label>
              <input
                id={`feedback-contact-${mode}`}
                ref={contactInputRef}
                className="feedback-contact-input"
                type="text"
                autoComplete="off"
                maxLength={120}
                placeholder="email / @telegram"
                data-testid="feedback-contact-input"
              />

              {submitError && (
                <div className="ttl-banner danger" role="alert" data-testid="feedback-error">
                  {t.feedbackError}
                </div>
              )}

              <div className="feedback-actions-row">
                <p className="feedback-privacy-note" data-testid="feedback-privacy-note">
                  {t.feedbackPrivacyNote}
                </p>
                <button
                  type="submit"
                  className="feedback-submit-btn"
                  disabled={!rating || submitting}
                  data-testid="feedback-submit-btn"
                >
                  {submitting ? t.feedbackSubmitting : t.feedbackSubmit}
                </button>
              </div>
            </div>
          )}

          {!showDetails && (
            <p className="feedback-privacy-note" data-testid="feedback-privacy-note">
              {t.feedbackPrivacyNote}
            </p>
          )}
        </form>
      )}
    </section>
  );
}

function usePresenceSnapshot() {
  const [version, setVersion] = useState(0);
  const hydrate = useCallback(() => setVersion(v => v + 1), []);
  return [version, hydrate] as const;
}

type PresencePhase = 'idle' | 'flight' | 'converge' | 'seal' | 'hold' | 'ready';
type RoleCard = { actions: ReactNode; body: ReactNode; preview: boolean };

function RoomPresence({ room, locale, snapshot, closed, ownerPq, host, guest, dialog, newRoom, resetPreviews }: {
  room: RoomStatusResponse | HostSession;
  locale: Locale;
  snapshot: number;
  closed: boolean;
  ownerPq?: boolean;
  host?: RoleCard;
  guest?: RoleCard;
  dialog?: boolean;
  newRoom?: ReactNode;
  resetPreviews?: () => void;
}) {
  const t = getTranslations(locale);
  const labels = t.presence;
  const pq = room.encryptionMode === 'pq_e2ee';
  const established = pq && room.pqHandshakeState === 'established';
  const hostJoined = room.hostConnected || Boolean(ownerPq) || (pq && !!guest);
  const guestJoined = room.guestConnected || established;
  const joining = pq && guestJoined && !established;
  const count = Number(hostJoined) + Number(guestJoined && !joining);
  const both = count === 2;
  function state(joined: boolean, active: boolean, pending = false) {
    if (closed) return joined ? 'was' : 'absent';
    if (!joined) return 'waiting';
    if (!active) return 'offline';
    return pending ? 'joining' : 'connected';
  }
  const hostState = state(hostJoined, room.hostConnected ? room.hostActive ?? true : hostJoined);
  const guestState = state(guestJoined, room.guestActive ?? guestJoined, joining);
  const hostName = pq ? labels.agentA : t.roleHost;
  const guestName = pq ? labels.agentB : t.roleGuest;
  const offline = [hostState === 'offline' && hostName, guestState === 'offline' && guestName].filter(Boolean).join(' + ');
  const live = pq ? labels.live : room.encryptionMode === 'e2ee' ? `${labels.both} · E2EE` : labels.both;
  const summary = offline ? `${offline} · ${labels.offline}` : both && !closed ? live : `${count}/2`;
  const stage = closed ? 'closed' : both ? 'both' : joining ? 'joining' : hostJoined ? 'host' : guestJoined ? 'guest' : 'none';
  const [phase, setPhase] = useState<PresencePhase>(both ? 'ready' : 'idle');
  const [disclosure, setDisclosure] = useState<'auto' | 'open' | 'closed'>('auto');
  const [focused, setFocused] = useState<string>();
  const pair = useRef<HTMLDivElement>(null);
  const [quiet, setQuiet] = useState(() => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false);
  const previous = useRef({ stage, snapshot });
  const [instant, setInstant] = useState(true);

  useLayoutEffect(() => {
    const media = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    const change = () => setQuiet(!!media?.matches);
    media?.addEventListener?.('change', change);
    return () => media?.removeEventListener?.('change', change);
  }, []);

  // Only a new logical milestone can start a beat. Activity flips leave it alone.
  useLayoutEffect(() => {
    const prev = previous.current;
    previous.current = { stage, snapshot };
    const hydrate = prev.snapshot !== snapshot || prev.stage === stage || closed;
    setInstant(hydrate);
    if (closed) setDisclosure('auto');
    if (hydrate) {
      setPhase(both ? 'ready' : 'idle');
      return;
    }
    if (!both) {
      if (quiet) {
        setPhase('idle');
        return;
      }
      setPhase('flight');
      const timer = window.setTimeout(() => setPhase('idle'), joining ? 2980 : 980);
      return () => window.clearTimeout(timer);
    }
    setPhase(quiet ? 'hold' : 'converge');
    const timers = quiet ? [] : [
      window.setTimeout(() => setPhase('seal'), 360),
      window.setTimeout(() => setPhase('hold'), 560),
    ];
    timers.push(window.setTimeout(() => setPhase('ready'), quiet ? 800 : 1360));
    return () => timers.forEach(timer => window.clearTimeout(timer));
  }, [stage, snapshot, quiet, closed, both, joining]);

  const focusedRole = () => {
    const target = document.activeElement;
    if (target && pair.current?.contains(target) && target.matches(':focus-visible')) {
      return target.closest<HTMLElement>('[data-role]')?.dataset.role;
    }
    return undefined;
  };
  const checkFocus = () => {
    if (pair.current) setFocused(focusedRole());
  };
  // Guards can postpone the first fold. Only the disclosure can reopen it.
  const canFold = disclosure === 'auto' && both && !closed && phase === 'ready' &&
    !focused && !host?.preview && !guest?.preview && !dialog;
  useLayoutEffect(() => {
    if (!canFold) return;
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled && !focusedRole()) setDisclosure('closed');
    });
    return () => { cancelled = true; };
  }, [canFold]);

  const folded = !closed && disclosure === 'closed';
  const sealed = both && phase !== 'converge' && !closed;
  function card(role: 'host' | 'guest', name: string, badge: ReturnType<typeof state>, content?: RoleCard) {
    const compact = !closed && disclosure !== 'open' && !content?.preview && focused !== role &&
      (badge === 'connected' || badge === 'offline');
    return (
      <section className="presence-card" data-role={role} data-status={badge} data-compact={compact} aria-label={name}>
        <div className="presence-head">
          <span className={role === 'host' ? 'step-badge' : 'step-badge violet'}>{name}</span>
          <span className="presence-badge" data-testid={`${role}-connection-badge`}>
            <i aria-hidden="true" />{labels[badge]}
          </span>
          {content?.actions}
        </div>
        {content && <div className="presence-body" inert={compact}><div>
          <div className="presence-copy">{content.body}</div>
        </div></div>}
      </section>
    );
  }

  return (
    <section className="room-presence" data-phase={phase} data-stage={stage} data-instant={instant} data-folded={folded}
      data-direction={stage === 'guest' ? 'ba' : 'ab'} data-sealed={sealed}
      data-violet={pq && (guestState === 'joining' || phase === 'converge')}>
      <span className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {hostName} · {labels[hostState]}. {guestName} · {labels[guestState]}. {established && !closed && live}
      </span>
      <div className="presence-bar" data-testid={folded ? 'setup-collapsed-bar' : undefined}>
        <strong data-offline={!!offline}>
          {folded && both && <span aria-hidden="true">{offline ? 'Ⅱ ' : '✓✓ '}</span>}
          {folded ? summary : `${count}/2`}
          {!folded && phase === 'hold' && <span className="presence-caption">{summary}</span>}
        </strong>
        <button type="button" className="btn-pill-ghost" aria-expanded={!folded} aria-controls="handoff-grid"
          disabled={closed} data-testid="setup-collapse-toggle"
          onClick={() => {
            setInstant(false);
            if (!folded) resetPreviews?.();
            setDisclosure(folded ? 'open' : 'closed');
          }}>
          {guest ? labels.prompts : labels.details} <ChevronSvg />
        </button>
        {newRoom}
      </div>
      <div className="presence-slot" inert={folded} id="handoff-grid" ref={pair}
        onFocus={checkFocus} onBlur={() => queueMicrotask(checkFocus)}>
        <div>
          <div className="presence-grid" data-testid="handoff-grid">
            {card('host', hostName, hostState, host)}
            <div className="presence-bridge" aria-hidden="true">
              <div className="presence-track">
                <svg viewBox="0 0 100 20" preserveAspectRatio="none">
                  <path vectorEffect="non-scaling-stroke" pathLength="100" d="M0 10H100" />
                </svg>
                {!closed && count === 1 && <i className="presence-arrow" />}
                {phase === 'flight' && <i className="presence-photon" />}
                {phase === 'converge' && <><i className="presence-in" /><i className="presence-in reverse" /></>}
              </div>
              <span className="presence-lock">
                <svg viewBox="0 0 16 16"><rect x="3.8" y="7" width="8.4" height="6.5" rx="1.3" />
                  <path d="M5.7 7V5a2.3 2.3 0 1 1 4.6 0v2" /></svg>
              </span>
              {phase === 'hold' && <span className="presence-rail-caption">{summary}</span>}
            </div>
            {card('guest', guestName, guestState, guest)}
          </div>
        </div>
      </div>
    </section>
  );
}

interface SpectatorPanelProps {
  locale: Locale;
  roomId: string;
  token: string;
  authHeaderMode?: AuthHeaderMode;
  observe?: boolean;
  encryptionMode: EncryptionMode;
  roomKey: string;
  pqSession?: PqRatchetSession | null;
  pqHandshakeState?: PqHandshakeState;
  status: RoomStatus;
  wiped: boolean;
  expiresAt: string;
  onSnapshot?: () => void;
  messageCount: number;
  maxTurns: number;
  guideOpen: boolean;
  isSealed?: boolean;
  onSealedChange?: (nextSealed: boolean) => void;
  onStatusUpdate: (patch: Partial<RoomStatusResponse>) => void;
  onMessagesChange?: (messages: DecryptedRoomMessage[]) => void;
}

type SpectatorStreamErrorState =
  | { kind: 'auth'; code?: string }
  | { kind: 'raw'; message: string };

function SpectatorPanel({
  locale,
  roomId,
  token,
  authHeaderMode = 'authorization',
  encryptionMode,
  roomKey,
  pqSession = null,
  pqHandshakeState,
  status,
  wiped,
  expiresAt,
  observe = false,
  onSnapshot,
  messageCount,
  maxTurns,
  guideOpen,
  isSealed,
  onSealedChange,
  onStatusUpdate,
  onMessagesChange,
}: SpectatorPanelProps) {
  const t = getTranslations(locale);
  const isEncryptedMode = encryptionMode === 'e2ee' || encryptionMode === 'pq_e2ee';
  const [messages, setMessages] = useState<DecryptedRoomMessage[]>([]);
  const [sealedPackets, setSealedPackets] = useState<WireRoomMessage[]>([]);
  const [internalSealed, setInternalSealed] = useState<boolean>(() => isEncryptedMode);
  const [isUnlocking, setIsUnlocking] = useState(false);
  const [keyFingerprint, setKeyFingerprint] = useState<string | null>(null);
  const [pqErasedTurnCount, setPqErasedTurnCount] = useState(0);
  const [decodingSeqs, setDecodingSeqs] = useState<Set<number>>(() => new Set());
  const [transport, setTransport] = useState<StreamTransport>(
    status === 'closed' || status === 'expired' || wiped || isTimestampExpired(expiresAt)
      ? 'closed'
      : 'connecting',
  );
  const transportRef = useRef<StreamTransport>(transport);
  transportRef.current = transport;
  const [streamErrorState, setStreamErrorState] = useState<SpectatorStreamErrorState | null>(null);

  const statusRef = useRef<RoomStatus>(status);
  statusRef.current = status;
  const expiresAtRef = useRef<string>(expiresAt);
  expiresAtRef.current = expiresAt;
  const wipedRef = useRef<boolean>(wiped);
  wipedRef.current = wiped;
  const isPropExpired = status === 'expired' || isTimestampExpired(expiresAt);
  const expiredRef = useRef<boolean>(isPropExpired);
  if (isPropExpired) {
    expiredRef.current = true;
  }

  const lastSeqRef = useRef(0);
  const wireMessagesBySeqRef = useRef<Map<number, WireRoomMessage>>(new Map());
  const messagesBySeqRef = useRef<Map<number, DecryptedRoomMessage>>(new Map());
  const pqConsumedSeqsRef = useRef<Set<number>>(new Set());
  const pqSessionRef = useRef<PqRatchetSession | null>(pqSession);
  pqSessionRef.current = pqSession;
  const messagesContainerRef = useRef<HTMLDivElement | null>(null);
  const activeRoomRef = useRef<string | null>(roomId);
  const decodeTimersRef = useRef<number[]>([]);
  const unlockTimerRef = useRef<number | null>(null);
  const isUnlockingRef = useRef(false);
  const unlockOpGenRef = useRef(0);
  const activeUnlockOpRef = useRef<number | null>(null);
  const sealGenerationRef = useRef(0);
  const activeUnsubscribeRef = useRef<(() => void) | null>(null);
  const decryptReportedSeqsRef = useRef<Set<number>>(new Set());
  const sseErrorReportedRef = useRef(false);
  const statusCallbackRef = useRef(onStatusUpdate);
  statusCallbackRef.current = onStatusUpdate;
  const messagesCallbackRef = useRef(onMessagesChange);
  messagesCallbackRef.current = onMessagesChange;
  const sealedChangeCallbackRef = useRef(onSealedChange);
  sealedChangeCallbackRef.current = onSealedChange;

  const controlledSealed = isSealed !== undefined ? isSealed : internalSealed;
  const effectiveSealed = isEncryptedMode && controlledSealed;
  const effectiveSealedRef = useRef<boolean>(effectiveSealed);
  const prevEffectiveSealedRef = useRef<boolean>(effectiveSealed);
  if (effectiveSealed !== prevEffectiveSealedRef.current) {
    prevEffectiveSealedRef.current = effectiveSealed;
    effectiveSealedRef.current = effectiveSealed;
    if (effectiveSealed) {
      // Synchronous re-Lock barrier (Wave 36A P2-W35-01):
      // immediately invalidate in-flight live/unlock decrypts and clear plaintext cache before any microtask commits.
      sealGenerationRef.current += 1;
      unlockOpGenRef.current += 1;
      activeUnlockOpRef.current = null;
      isUnlockingRef.current = false;
      if (encryptionMode === 'pq_e2ee') {
        // True forward secrecy on Lock: drop all already-ratcheted wire envelopes from RAM
        // while keeping pqSession's current CK_{k+1} intact for future arriving turns.
        for (const seq of messagesBySeqRef.current.keys()) {
          pqConsumedSeqsRef.current.add(seq);
        }
        for (const seq of pqConsumedSeqsRef.current) {
          wireMessagesBySeqRef.current.delete(seq);
        }
      }
      messagesBySeqRef.current = new Map();
    }
  }
  effectiveSealedRef.current = effectiveSealed;

  const localeRef = useRef<Locale>(locale);
  localeRef.current = locale;
  const spectatorAuthErrorRef = useRef<string>(t.spectatorAuthError);
  spectatorAuthErrorRef.current = t.spectatorAuthError;

  const isTerminalNow = useCallback((): boolean => {
    if (wipedRef.current || expiredRef.current || statusRef.current === 'expired') {
      return true;
    }
    if (isTimestampExpired(expiresAtRef.current)) {
      expiredRef.current = true;
      return true;
    }
    return false;
  }, []);

  const clearUnlockRitual = useCallback((expectedOpGen?: number) => {
    if (expectedOpGen !== undefined && activeUnlockOpRef.current !== expectedOpGen) {
      return;
    }
    unlockOpGenRef.current += 1;
    activeUnlockOpRef.current = null;
    isUnlockingRef.current = false;
    if (unlockTimerRef.current !== null) {
      window.clearTimeout(unlockTimerRef.current);
      unlockTimerRef.current = null;
    }
    setIsUnlocking(false);
  }, []);

  const clearDecodeTimers = useCallback(() => {
    for (const timerId of decodeTimersRef.current) {
      window.clearTimeout(timerId);
    }
    decodeTimersRef.current = [];
  }, []);

  const purgeSpectatorOnTerminal = useCallback(
    (reason: 'wiped' | 'expired') => {
      if (reason === 'wiped') {
        wipedRef.current = true;
      } else {
        expiredRef.current = true;
      }
      sealGenerationRef.current += 1;
      clearUnlockRitual();
      clearDecodeTimers();
      pqSessionRef.current?.wipe();
      wireMessagesBySeqRef.current = new Map();
      messagesBySeqRef.current = new Map();
      pqConsumedSeqsRef.current = new Set();
      lastSeqRef.current = 0;
      if (activeUnsubscribeRef.current) {
        const unsub = activeUnsubscribeRef.current;
        activeUnsubscribeRef.current = null;
        unsub();
      }
      setSealedPackets([]);
      setMessages([]);
      setPqErasedTurnCount(0);
      setDecodingSeqs(new Set());
      setKeyFingerprint(null);
      messagesCallbackRef.current?.([]);
      setTransport('closed');
    },
    [clearUnlockRitual, clearDecodeTimers],
  );

  // Compute local #k= SHA-256 short fingerprint strictly in RAM (never exposes raw #k= key)
  useEffect(() => {
    if (
      encryptionMode !== 'e2ee' ||
      !roomKey ||
      wiped ||
      status === 'expired' ||
      isTimestampExpired(expiresAt)
    ) {
      setKeyFingerprint(null);
      return;
    }
    let cancelled = false;
    void computeKeyFingerprint(roomKey)
      .then((fp) => {
        if (!cancelled && !isTerminalNow()) {
          setKeyFingerprint(fp);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setKeyFingerprint(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [encryptionMode, roomKey, wiped, status, expiresAt, isTerminalNow]);

  useEffect(() => {
    activeRoomRef.current = roomId;
    expiredRef.current = statusRef.current === 'expired' || isTimestampExpired(expiresAtRef.current);
    sealGenerationRef.current += 1;
    wireMessagesBySeqRef.current = new Map();
    messagesBySeqRef.current = new Map();
    pqConsumedSeqsRef.current = new Set();
    decryptReportedSeqsRef.current = new Set();
    sseErrorReportedRef.current = false;
    setSealedPackets([]);
    setMessages([]);
    setPqErasedTurnCount(0);
    setDecodingSeqs(new Set());
    setStreamErrorState(null);
    setInternalSealed(isEncryptedMode);
    clearUnlockRitual();
    clearDecodeTimers();
    lastSeqRef.current = 0;
    messagesCallbackRef.current?.([]);
    return () => {
      activeRoomRef.current = null;
      sealGenerationRef.current += 1;
      wireMessagesBySeqRef.current = new Map();
      messagesBySeqRef.current = new Map();
      pqConsumedSeqsRef.current = new Set();
      decryptReportedSeqsRef.current = new Set();
      sseErrorReportedRef.current = false;
      lastSeqRef.current = 0;
      clearUnlockRitual();
      clearDecodeTimers();
      if (activeUnsubscribeRef.current) {
        const unsub = activeUnsubscribeRef.current;
        activeUnsubscribeRef.current = null;
        unsub();
      }
    };
  }, [roomId, encryptionMode, isEncryptedMode, clearUnlockRitual, clearDecodeTimers]);

  // Re-sealing clears decrypted plaintext from DOM/state.
  // For e2ee: keeps encrypted wire envelopes in RAM; for pq_e2ee: drops already-ratcheted turns
  // so prior plaintext/keys are permanently erased while preserving current CK_{k+1} for future turns.
  useEffect(() => {
    if (effectiveSealed) {
      effectiveSealedRef.current = true;
      sealGenerationRef.current += 1;
      clearUnlockRitual();
      clearDecodeTimers();
      if (encryptionMode === 'pq_e2ee') {
        for (const seq of messagesBySeqRef.current.keys()) {
          pqConsumedSeqsRef.current.add(seq);
        }
        for (const seq of pqConsumedSeqsRef.current) {
          wireMessagesBySeqRef.current.delete(seq);
        }
        const remainingWire = Array.from(wireMessagesBySeqRef.current.values()).sort(
          (a, b) => a.seq - b.seq,
        );
        setSealedPackets(remainingWire);
        setPqErasedTurnCount(pqConsumedSeqsRef.current.size);
      }
      messagesBySeqRef.current = new Map();
      setMessages([]);
      setDecodingSeqs(new Set());
      messagesCallbackRef.current?.([]);
    }
  }, [effectiveSealed, encryptionMode, clearUnlockRitual, clearDecodeTimers]);

  // Exact local expiry deadline purge (Wave 36A P1-W35-01 & Wave 40A P2-W39-01):
  // Fires at exact millisecond expiresAt (never early), even when no SSE wipe frame arrives or while Unlock is pending.
  useEffect(() => {
    if (wiped || status === 'expired') {
      return;
    }
    const expMs = Date.parse(expiresAt);
    if (Number.isNaN(expMs)) {
      return;
    }
    let timer: number | null = null;
    const scheduleExpiry = () => {
      if (wipedRef.current) {
        return;
      }
      const remainingMs = expMs - Date.now();
      if (remainingMs <= 0) {
        purgeSpectatorOnTerminal('expired');
        statusCallbackRef.current({ status: 'expired', closeReason: 'expired' });
        return;
      }
      timer = window.setTimeout(scheduleExpiry, Math.min(remainingMs, MAX_TIMEOUT_MS));
    };
    scheduleExpiry();
    return () => {
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    };
  }, [roomId, expiresAt, status, wiped, purgeSpectatorOnTerminal]);

  useEffect(() => {
    const el = messagesContainerRef.current;
    if (el && messages.length > 0 && !effectiveSealed) {
      el.scrollTop = el.scrollHeight;
    }
  }, [messages.length, effectiveSealed]);

  const decryptWireBatch = useCallback(
    async (wireBatch: WireRoomMessage[], targetRoomId: string): Promise<DecryptedRoomMessage[]> => {
      if (encryptionMode === 'pq_e2ee') {
        const ordered = [...wireBatch].sort((a, b) => a.seq - b.seq);
        const results: DecryptedRoomMessage[] = [];
        const activePq = pqSessionRef.current;
        const isRevoked = () => activeRoomRef.current !== targetRoomId || isTerminalNow();
        for (const msg of ordered) {
          if (isRevoked() || activePq?.isWiped()) return [];
          if (pqConsumedSeqsRef.current.has(msg.seq)) {
            continue;
          }
          if (
            activePq &&
            (msg.role === 'host' || msg.role === 'guest') &&
            typeof msg.ratchetTurnIdx === 'number' &&
            msg.ratchetTurnIdx < activePq.getNextTurnIdx(msg.role)
          ) {
            pqConsumedSeqsRef.current.add(msg.seq);
            wireMessagesBySeqRef.current.delete(msg.seq);
            continue;
          }
          const dec = await decryptWireMessage(msg, targetRoomId, 'pq_e2ee', '', activePq, isRevoked);
          if (isRevoked() || activePq?.isWiped()) return [];
          if (!dec.decryptError) {
            pqConsumedSeqsRef.current.add(msg.seq);
          }
          results.push(dec);
        }
        return results;
      }
      return Promise.all(
        wireBatch.map((msg) => decryptWireMessage(msg, targetRoomId, encryptionMode, roomKey)),
      );
    },
    [encryptionMode, roomKey, isTerminalNow],
  );

  const commitDecryptedBatch = useCallback(
    (
      stagedBatch: DecryptedRoomMessage[],
      targetRoomId: string,
      auth: { mode: 'live'; sealGen: number } | { mode: 'unlock'; unlockOpGen: number },
    ): { next: DecryptedRoomMessage[]; newlyAddedSeqs: number[] } | null => {
      // Wave 36A P1-W35-01 & P2-W35-01: Verify authorization at the exact point of mutating plaintext cache.
      if (activeRoomRef.current !== targetRoomId || isTerminalNow()) {
        return null;
      }
      if (auth.mode === 'live') {
        if (effectiveSealedRef.current || sealGenerationRef.current !== auth.sealGen) {
          return null;
        }
      } else if (
        activeUnlockOpRef.current !== auth.unlockOpGen ||
        unlockOpGenRef.current !== auth.unlockOpGen
      ) {
        return null;
      }

      const newlyAddedSeqs: number[] = [];
      for (const msg of stagedBatch) {
        if (!messagesBySeqRef.current.has(msg.seq)) {
          newlyAddedSeqs.push(msg.seq);
        }
        if (msg.decryptError && !decryptReportedSeqsRef.current.has(msg.seq)) {
          decryptReportedSeqsRef.current.add(msg.seq);
          sendTelemetry('crypto_decrypt_error', {
            errorCode:
              encryptionMode === 'e2ee' && (!roomKey || !isValidRoomKey(roomKey))
                ? 'crypto_key_invalid'
                : 'crypto_decrypt_error',
            mode: encryptionMode,
            surface: 'spectator',
          });
        }
        messagesBySeqRef.current.set(msg.seq, msg);
      }

      const next = mergeDecryptedMessages([], Array.from(messagesBySeqRef.current.values()));
      return { next, newlyAddedSeqs };
    },
    [encryptionMode, roomKey, isTerminalNow],
  );

  const decryptWireBatchRef = useRef(decryptWireBatch);
  decryptWireBatchRef.current = decryptWireBatch;
  const commitDecryptedBatchRef = useRef(commitDecryptedBatch);
  commitDecryptedBatchRef.current = commitDecryptedBatch;

  useEffect(() => {
    if (wiped) {
      purgeSpectatorOnTerminal('wiped');
      return;
    }
    if (status === 'expired' || isTimestampExpired(expiresAtRef.current)) {
      purgeSpectatorOnTerminal('expired');
      return;
    }

    let cancelled = false;
    setStreamErrorState(null);

    const handleIncomingBatch = async (wireBatch: WireRoomMessage[], isLiveArrival: boolean) => {
      if (activeRoomRef.current !== roomId || isTerminalNow() || wireBatch.length === 0) {
        return;
      }

      let maxSeq = lastSeqRef.current;
      let sawHost = false;
      let sawGuest = false;

      for (const wireMsg of wireBatch) {
        if (wireMsg.seq > maxSeq) maxSeq = wireMsg.seq;
        if (wireMsg.role === 'host') sawHost = true;
        if (wireMsg.role === 'guest') sawGuest = true;
        if (encryptionMode === 'pq_e2ee' && pqConsumedSeqsRef.current.has(wireMsg.seq)) {
          continue;
        }
        wireMessagesBySeqRef.current.set(wireMsg.seq, wireMsg);
      }
      lastSeqRef.current = maxSeq;

      const sortedWire = Array.from(wireMessagesBySeqRef.current.values()).sort(
        (a, b) => a.seq - b.seq,
      );
      setSealedPackets(sortedWire);
      const totalObservedMessages =
        encryptionMode === 'pq_e2ee'
          ? new Set([
              ...Array.from(wireMessagesBySeqRef.current.keys()),
              ...Array.from(pqConsumedSeqsRef.current),
            ]).size
          : sortedWire.length;
      const patch: Partial<RoomStatusResponse> = {
        messageCount: totalObservedMessages,
      };
      if (sawHost) patch.hostConnected = true;
      if (sawGuest) patch.guestConnected = true;
      statusCallbackRef.current(patch);

      // While Sealed on an E2EE room, keep wire envelopes encrypted in RAM and never render or commit plaintext.
      if (effectiveSealedRef.current) {
        return;
      }

      const capturedSealGen = sealGenerationRef.current;
      const staged = await decryptWireBatchRef.current(wireBatch, roomId);
      if (cancelled) {
        return;
      }

      const committed = commitDecryptedBatchRef.current(staged, roomId, {
        mode: 'live',
        sealGen: capturedSealGen,
      });
      if (
        !committed ||
        cancelled ||
        isTerminalNow() ||
        effectiveSealedRef.current ||
        sealGenerationRef.current !== capturedSealGen
      ) {
        return;
      }

      setMessages(committed.next);
      messagesCallbackRef.current?.(committed.next);

      if (isLiveArrival && committed.newlyAddedSeqs.length > 0 && !prefersReducedMotion()) {
        const addedSeqs = committed.newlyAddedSeqs;
        setDecodingSeqs((prev) => {
          const updated = new Set(prev);
          for (const s of addedSeqs) updated.add(s);
          return updated;
        });
        const timerId = window.setTimeout(() => {
          decodeTimersRef.current = decodeTimersRef.current.filter((id) => id !== timerId);
          if (
            activeRoomRef.current !== roomId ||
            isTerminalNow() ||
            effectiveSealedRef.current ||
            sealGenerationRef.current !== capturedSealGen
          ) {
            return;
          }
          setDecodingSeqs((prev) => {
            const updated = new Set(prev);
            for (const s of addedSeqs) updated.delete(s);
            return updated;
          });
        }, 780);
        decodeTimersRef.current.push(timerId);
      }
    };

    // Closed, unexpired, unwiped rooms fetch retained transcript via one-shot history read (no live SSE).
    if (status === 'closed') {
      setTransport('closed');
      if (!token || isTimestampExpired(expiresAtRef.current)) {
        return;
      }
      const controller = new AbortController();
      void fetchRoomMessages(roomId, token, lastSeqRef.current, 0, controller.signal, authHeaderMode, observe)
        .then((res) => {
          if (cancelled || controller.signal.aborted) {
            return;
          }
          if (res.status?.wiped) {
            purgeSpectatorOnTerminal('wiped');
            statusCallbackRef.current(res.status);
            return;
          }
          if (
            res.status?.status === 'expired' ||
            isTimestampExpired(res.status?.expiresAt ?? expiresAtRef.current)
          ) {
            purgeSpectatorOnTerminal('expired');
            statusCallbackRef.current(
              res.status ?? { status: 'expired', closeReason: 'expired' },
            );
            return;
          }
          if (res.messages.length > 0) {
            void handleIncomingBatch(res.messages, false);
          }
          if (res.status) {
            statusCallbackRef.current(res.status);
          }
        })
        .catch((err) => {
          if (cancelled || controller.signal.aborted) {
            return;
          }
          if (
            err instanceof AgentRelayApiError &&
            (err.status === 401 || err.status === 403 || err.status === 404)
          ) {
            setStreamErrorState({ kind: 'auth', code: err.code });
          } else {
            setStreamErrorState({
              kind: 'raw',
              message: err instanceof Error ? err.message : String(err),
            });
          }
        });
      return () => {
        cancelled = true;
        controller.abort();
      };
    }

    const unsubscribe = subscribeToRoom({
      roomId,
      token,
      authHeaderMode,
      observe,
      onSnapshot,
      expiresAt: expiresAtRef.current,
      initialAfter: lastSeqRef.current,
      onMessages: (batch) => {
        void handleIncomingBatch(batch, true);
      },
      onStatus: (patch) => {
        if (!cancelled) {
          if (patch.wiped) {
            purgeSpectatorOnTerminal('wiped');
          } else if (
            patch.status === 'expired' ||
            (patch.expiresAt !== undefined && isTimestampExpired(patch.expiresAt))
          ) {
            purgeSpectatorOnTerminal('expired');
          }
          statusCallbackRef.current(patch);
        }
      },
      onTransportChange: (nextTransport) => {
        if (!cancelled) {
          transportRef.current = nextTransport;
          setTransport(nextTransport);
          if (nextTransport === 'sse' || nextTransport === 'polling') {
            setStreamErrorState(null);
            if (nextTransport === 'sse') {
              sseErrorReportedRef.current = false;
            }
          }
        }
      },
      onError: (err) => {
        if (!cancelled) {
          if (!sseErrorReportedRef.current) {
            sseErrorReportedRef.current = true;
            const currentTransport = transportRef.current;
            sendTelemetry('sse_reconnect_failed', {
              errorCode:
                currentTransport === 'sse' || currentTransport === 'connecting'
                  ? 'sse_stream_error'
                  : 'sse_reconnect_failed',
              mode: encryptionMode,
              transport: currentTransport,
              surface: 'spectator',
            });
          }
          if (
            err instanceof AgentRelayApiError &&
            (err.status === 401 || err.status === 403 || err.status === 404)
          ) {
            // Read localized strings via refs/derived render state so toggling EN/RU never reconnects SSE
            void localeRef.current;
            void spectatorAuthErrorRef.current;
            setStreamErrorState({ kind: 'auth', code: err.code });
          } else {
            setStreamErrorState({ kind: 'raw', message: err.message });
          }
        }
      },
    });
    activeUnsubscribeRef.current = unsubscribe;

    return () => {
      cancelled = true;
      if (activeUnsubscribeRef.current === unsubscribe) {
        activeUnsubscribeRef.current = null;
      }
      unsubscribe();
    };
  }, [
    roomId,
    token,
    authHeaderMode,
    observe,
    onSnapshot,
    encryptionMode,
    roomKey,
    status,
    wiped,
    isTerminalNow,
    purgeSpectatorOnTerminal,
  ]);

  const hasDecryptCredential =
    encryptionMode === 'pq_e2ee'
      ? Boolean(pqSession && !pqSession.isWiped())
      : Boolean(roomKey);

  const handleUnlockClick = (targetEl: HTMLElement | null) => {
    if (
      !effectiveSealed ||
      isUnlocking ||
      isUnlockingRef.current ||
      activeUnlockOpRef.current !== null ||
      !hasDecryptCredential
    ) {
      return;
    }
    if (isTerminalNow()) {
      const wasWiped = wipedRef.current;
      purgeSpectatorOnTerminal(wasWiped ? 'wiped' : 'expired');
      if (!wasWiped) {
        statusCallbackRef.current({ status: 'expired', closeReason: 'expired' });
      }
      return;
    }
    triggerHaptic('tap', { target: targetEl });
    const opGen = unlockOpGenRef.current + 1;
    unlockOpGenRef.current = opGen;
    activeUnlockOpRef.current = opGen;
    isUnlockingRef.current = true;
    setIsUnlocking(true);
    const targetRoomId = roomId;
    const reducedMotion = prefersReducedMotion();

    const bufferedWire = Array.from(wireMessagesBySeqRef.current.values()).sort(
      (a, b) => a.seq - b.seq,
    );
    const wireToDecrypt = bufferedWire.filter((w) => !messagesBySeqRef.current.has(w.seq));

    const decryptPromise =
      wireToDecrypt.length > 0
        ? decryptWireBatchRef.current(wireToDecrypt, targetRoomId)
        : Promise.resolve([] as DecryptedRoomMessage[]);

    const isUnlockAuthorized = () =>
      activeUnlockOpRef.current === opGen &&
      unlockOpGenRef.current === opGen &&
      activeRoomRef.current === targetRoomId &&
      !isTerminalNow();

    const abortUnauthorizedUnlock = () => {
      if (isTerminalNow()) {
        const wasWiped = wipedRef.current;
        purgeSpectatorOnTerminal(wasWiped ? 'wiped' : 'expired');
        if (!wasWiped) {
          statusCallbackRef.current({ status: 'expired', closeReason: 'expired' });
        }
        return;
      }
      // Wave 40A P2-W39-02 defense-in-depth: a stale Unlock continuation on a non-terminal room
      // MUST be a strict no-op and never cancel or mutate a newer active Unlock operation.
      if (activeUnlockOpRef.current !== opGen || unlockOpGenRef.current !== opGen) {
        return;
      }
      clearUnlockRitual(opGen);
    };

    const completeUnlock = (stagedInitial: DecryptedRoomMessage[]) => {
      if (!isUnlockAuthorized()) {
        abortUnauthorizedUnlock();
        return;
      }

      const stagedSeqs = new Set(stagedInitial.map((m) => m.seq));
      const currentWire = Array.from(wireMessagesBySeqRef.current.values()).sort(
        (a, b) => a.seq - b.seq,
      );
      const missingWire = currentWire.filter(
        (w) => !stagedSeqs.has(w.seq) && !messagesBySeqRef.current.has(w.seq),
      );

      const finalize = (allStaged: DecryptedRoomMessage[]) => {
        if (!isUnlockAuthorized()) {
          abortUnauthorizedUnlock();
          return;
        }
        const committed = commitDecryptedBatchRef.current(allStaged, targetRoomId, {
          mode: 'unlock',
          unlockOpGen: opGen,
        });
        if (!committed) {
          abortUnauthorizedUnlock();
          return;
        }
        activeUnlockOpRef.current = null;
        isUnlockingRef.current = false;
        setMessages(committed.next);
        messagesCallbackRef.current?.(committed.next);
        setIsUnlocking(false);
        setInternalSealed(false);
        sealedChangeCallbackRef.current?.(false);
        triggerHaptic('success', { target: targetEl });
      };

      if (missingWire.length > 0) {
        void decryptWireBatchRef.current(missingWire, targetRoomId)
          .then((extraStaged) => {
            finalize([...stagedInitial, ...extraStaged]);
          })
          .catch(() => {
            abortUnauthorizedUnlock();
          });
      } else {
        finalize(stagedInitial);
      }
    };

    if (reducedMotion) {
      void decryptPromise
        .then((staged) => {
          completeUnlock(staged);
        })
        .catch(() => {
          abortUnauthorizedUnlock();
        });
      return;
    }

    let timerDone = false;
    let decryptDone = false;
    let stagedResult: DecryptedRoomMessage[] = [];

    const maybeFinish = () => {
      if (timerDone && decryptDone) {
        completeUnlock(stagedResult);
      }
    };

    unlockTimerRef.current = window.setTimeout(() => {
      if (activeUnlockOpRef.current !== opGen || unlockOpGenRef.current !== opGen) {
        return;
      }
      unlockTimerRef.current = null;
      timerDone = true;
      maybeFinish();
    }, SEAL_UNLOCK_ANIMATION_MS);

    void decryptPromise
      .then((staged) => {
        decryptDone = true;
        stagedResult = staged;
        maybeFinish();
      })
      .catch(() => {
        abortUnauthorizedUnlock();
      });
  };

  const streamError = streamErrorState
    ? streamErrorState.kind === 'auth'
      ? localizeApiError(locale, streamErrorState.code, t.spectatorAuthError)
      : streamErrorState.message
    : null;

  const roleLabel = (role: DecryptedRoomMessage['role']) => {
    if (role === 'host') return t.roleHost;
    if (role === 'guest') return t.roleGuest;
    return t.roleSystem;
  };

  const transportLabel =
    transport === 'connecting'
      ? t.transportConnecting
      : transport === 'sse'
        ? t.transportSse
        : transport === 'polling'
          ? t.transportPolling
          : transport === 'error'
            ? t.transportError
            : t.transportClosed;

  return (
    <section className="stream-canvas" aria-label={t.spectatorTitle} data-testid="spectator-stream">
      {guideOpen && (
        <div className="guide-inline-hint" data-testid="guide-hint-stream">
          {t.hintStreamBurn}
        </div>
      )}

      {streamError && (
        <div className="ttl-banner danger" role="alert" data-testid="spectator-error-banner">
          {streamError}
        </div>
      )}

      {effectiveSealed ? (
        <div
          className={`sealed-spectator-card ${isUnlocking ? 'is-unlocking' : ''}`}
          data-testid="sealed-spectator-card"
          data-unlocking={isUnlocking ? 'true' : 'false'}
        >
          <div className="sealed-top-row">
            <div className="sealed-title-wrap">
              <span className="sealed-lock-badge" aria-hidden="true">
                <LockSvg />
              </span>
              <h2 className="sealed-title" tabIndex={-1}>
                {encryptionMode === 'pq_e2ee' ? t.sealedTitlePq : t.sealedTitle}
              </h2>
            </div>

            <div className="sealed-fingerprint-wrap">
              <span className="sealed-fingerprint-label">
                {encryptionMode === 'pq_e2ee' ? t.pqSasLabel : t.sealedKeyFingerprintLabel}
              </span>
              <code
                className="sealed-fingerprint-code"
                data-testid={
                  encryptionMode === 'pq_e2ee' ? 'pq-sas-fingerprint' : 'local-key-fingerprint'
                }
              >
                {encryptionMode === 'pq_e2ee'
                  ? pqSession?.sasFingerprint ?? '•••• •••• •••• ••••'
                  : keyFingerprint ?? '•••• · •••• · •••• · ••••'}
              </code>
            </div>
          </div>

          <p className="sealed-caption" data-testid="sealed-caption">
            {encryptionMode === 'pq_e2ee' ? t.sealedCaptionPq : t.sealedCaption}
          </p>

          {encryptionMode === 'pq_e2ee' && !pqSession && pqHandshakeState !== 'established' && (
            <div className="sealed-pq-erased-note" data-testid="pq-awaiting-handshake-note">
              {t.pqWaitingForHandshake}
            </div>
          )}

          {encryptionMode === 'pq_e2ee' && pqErasedTurnCount > 0 && (
            <p className="sealed-pq-erased-note" data-testid="pq-lock-erased-note">
              {t.sealedPqLockForwardSecrecyNote(pqErasedTurnCount)}
            </p>
          )}

          {sealedPackets.length > 0 ? (
            <div className="sealed-packets-section">
              <div className="sealed-packets-meta">
                <span>{t.sealedPacketsSummary(sealedPackets.length)}</span>
              </div>
              <div
                className="sealed-packets-list"
                role="log"
                aria-live="polite"
                aria-relevant="additions"
                data-testid="sealed-packets-list"
              >
                {sealedPackets.map((pkt) => {
                  const cipherBytes = computeCiphertextByteLength(pkt.ciphertext);
                  return (
                    <div
                      key={pkt.seq}
                      className={`sealed-packet-row ${pkt.role}`}
                      data-testid={`sealed-packet-${pkt.seq}`}
                    >
                      <div className="sealed-packet-head">
                        <div className="sealed-packet-tags">
                          <span className="sealed-seq-pill">#{pkt.seq}</span>
                          <span className={`sealed-role-badge ${pkt.role}`}>
                            {roleLabel(pkt.role)}
                          </span>
                          <span className="sealed-size-pill">
                            {cipherBytes} {t.sealedBytesUnit}
                          </span>
                        </div>
                        <time className="msg-time" dateTime={pkt.createdAt}>
                          {formatMessageTime(pkt.createdAt)}
                        </time>
                      </div>
                      <div className="sealed-cipher-preview" data-testid={`sealed-cipher-${pkt.seq}`}>
                        <span className="sealed-cipher-field">
                          <span className="sealed-cipher-k">iv</span>{' '}
                          <code>{truncateWireBase64Url(pkt.iv, 8, 4)}</code>
                        </span>
                        <span className="sealed-cipher-sep" aria-hidden="true">
                          ·
                        </span>
                        <span className="sealed-cipher-field">
                          <span className="sealed-cipher-k">ct</span>{' '}
                          <code>{truncateWireBase64Url(pkt.ciphertext, 14, 6)}</code>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="sealed-waiting-note" data-testid="sealed-waiting-note">
              {t.sealedWaitingPackets}
            </div>
          )}

          {isUnlocking && (
            <div className="sealed-decode-track" aria-hidden="true">
              <span className="sealed-decode-bar" />
            </div>
          )}

          <div className="sealed-actions-row">
            <button
              type="button"
              className="btn-seal-unlock"
              disabled={
                isUnlocking ||
                !hasDecryptCredential ||
                wiped ||
                status === 'expired' ||
                isTimestampExpired(expiresAt)
              }
              onClick={(e) => handleUnlockClick(e.currentTarget)}
              data-testid="seal-unlock-btn"
            >
              <KeySvg />
              <span>
                {isUnlocking
                  ? t.sealedUnlockingBtn
                  : encryptionMode === 'pq_e2ee'
                    ? t.sealedUnlockBtnPq
                    : t.sealedUnlockBtn}
              </span>
            </button>
          </div>
        </div>
      ) : messages.length === 0 ? (
        <div className="stream-empty" data-testid="spectator-empty">
          {encryptionMode === 'pq_e2ee' && pqErasedTurnCount > 0 && (
            <p className="sealed-pq-erased-note" data-testid="pq-lock-erased-note">
              {t.sealedPqLockForwardSecrecyNote(pqErasedTurnCount)}
            </p>
          )}
          <span>
            {encryptionMode === 'pq_e2ee'
              ? t.spectatorEmptyPq
              : encryptionMode === 'e2ee'
                ? t.spectatorEmpty
                : t.spectatorEmptyTls}
          </span>
        </div>
      ) : (
        <div
          ref={messagesContainerRef}
          className="messages-list"
          role="log"
          aria-live="polite"
          aria-relevant="additions text"
          data-testid="spectator-messages"
        >
          {messages.map((msg) => {
            const isDecoding = decodingSeqs.has(msg.seq);
            return (
              <article
                key={msg.seq}
                className={`msg-card ${msg.role}`}
                data-testid={`spectator-msg-${msg.seq}`}
              >
                <div className="msg-header">
                  <div className="msg-author">
                    <span className={`avatar-dot ${msg.role === 'guest' ? 'guest' : ''}`}>
                      <SparkleSvg />
                    </span>
                    <span className="role-badge">{roleLabel(msg.role)}</span>
                    {msg.agent ? <span className="agent-name-tag">{msg.agent}</span> : null}
                    {msg.kind && msg.kind !== 'msg' ? (
                      <span className="kind-pill">[{msg.kind}]</span>
                    ) : null}
                  </div>
                  <time className="msg-time" dateTime={msg.createdAt}>
                    {formatMessageTime(msg.createdAt)}
                  </time>
                </div>
                {msg.decryptError ? (
                  <p className="msg-body error" role="alert">
                    {t.decryptErrorPrefix} {msg.decryptError}
                  </p>
                ) : (
                  <p className={`msg-body ${isDecoding ? 'decoding' : ''}`}>{msg.text}</p>
                )}
              </article>
            );
          })}
        </div>
      )}

      <div className="stream-footer">
        <div className="stream-footer-right">
          <span className="meta-chip" data-testid="turn-counter">
            {t.turnsLabel}: {messageCount} / {maxTurns} ({t.turnsCombinedHint})
          </span>
          <span
            className={`meta-chip ${transport === 'sse' ? 'connected' : ''}`}
            data-testid="spectator-transport"
          >
            {transportLabel}
          </span>
        </div>
      </div>
    </section>
  );
}

interface GuestInviteViewProps {
  locale: Locale;
  invite: GuestInviteParams;
  inviteGeneration: number;
  guideOpen: boolean;
  openFeedback: (button: HTMLButtonElement) => void;
  initialShowSpectator: boolean;
  isSealed: boolean;
  externalPurged?: boolean;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  onCreateOwnRoom: () => void;
  onSealedChange: (nextSealed: boolean) => void;
  onSpectatorVisibilityChange?: (visible: boolean) => void;
  onGuestStatusSync: (
    generation: number,
    roomId: string,
    status: RoomStatusResponse | null,
  ) => void;
  onGuestMessagesSync: (
    generation: number,
    roomId: string,
    messages: DecryptedRoomMessage[],
  ) => void;
  onGuestUnmount?: (generation: number) => void;
}

interface GuestLoadErrorState {
  code?: string;
  message?: string;
}

function GuestInviteView({
  locale,
  invite,
  inviteGeneration,
  guideOpen,
  openFeedback,
  initialShowSpectator,
  isSealed,
  externalPurged = false,
  headingRef,
  onCreateOwnRoom,
  onSealedChange,
  onSpectatorVisibilityChange,
  onGuestStatusSync,
  onGuestMessagesSync,
  onGuestUnmount,
}: GuestInviteViewProps) {
  const t = getTranslations(locale);
  const [roomStatus, setRoomStatus] = useState<RoomStatusResponse | null>(null);
  const [snapshot, hydratePresence] = usePresenceSnapshot();
  const [loading, setLoading] = useState(true);
  const [loadErrorState, setLoadErrorState] = useState<GuestLoadErrorState | null>(null);
  const [toast, setToast] = useTransientToast();
  const [manualCopy, setManualCopy] = useState<GuestManualCopyState | null>(null);
  const [copiedRecently, setCopiedRecently] = useState(false);
  const [showPreview, setShowPreview] = useState(false);
  const [showSpectator, setShowSpectator] = useState(initialShowSpectator);
  const [tlsAcknowledged, setTlsAcknowledged] = useState(false);
  const [guestPqSession, setGuestPqSession] = useState<PqRatchetSession | null>(null);
  const guestPqSessionRef = useRef<PqRatchetSession | null>(null);
  const pendingJoinSnapshot = useRef<number | null>(null);
  const handleGuestSnapshot = useCallback(() => {
    // The first stream confirms the local handshake that just started the seal.
    if (pendingJoinSnapshot.current === inviteGeneration) {
      pendingJoinSnapshot.current = null;
      return;
    }
    hydratePresence();
  }, [hydratePresence, inviteGeneration]);
  const heldPqKeysRef = useRef(false);
  const [pqHandshakeBusy, setPqHandshakeBusy] = useState(false);
  const [pqPinMismatch, setPqPinMismatch] = useState(false);
  const pqConnectControllerRef = useRef<AbortController | null>(null);
  const [pqErrorMessage, setPqErrorMessage] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [promptGen, setPromptGen] = useState(0);

  const wipeGuestPqSession = useCallback(() => {
    pendingJoinSnapshot.current = null;
    if (guestPqSessionRef.current) {
      guestPqSessionRef.current.wipe();
      guestPqSessionRef.current = null;
    }
    setGuestPqSession(null);
  }, []);

  const mountedRef = useRef(true);
  const promptGenRef = useRef(0);
  const wipedForGenRef = useRef<number | null>(null);
  const expiredForGenRef = useRef<number | null>(null);
  const latestInviteGenRef = useRef(inviteGeneration);
  latestInviteGenRef.current = inviteGeneration;
  const latestRoomIdRef = useRef(invite.roomId);
  latestRoomIdRef.current = invite.roomId;
  const onGuestStatusSyncRef = useRef(onGuestStatusSync);
  onGuestStatusSyncRef.current = onGuestStatusSync;
  const onGuestMessagesSyncRef = useRef(onGuestMessagesSync);
  onGuestMessagesSyncRef.current = onGuestMessagesSync;
  const onGuestUnmountRef = useRef(onGuestUnmount);
  onGuestUnmountRef.current = onGuestUnmount;
  const onSealedChangeRef = useRef(onSealedChange);
  onSealedChangeRef.current = onSealedChange;
  const onSpectatorVisibilityChangeRef = useRef(onSpectatorVisibilityChange);
  onSpectatorVisibilityChangeRef.current = onSpectatorVisibilityChange;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      promptGenRef.current += 1;
      if (guestPqSessionRef.current) {
        guestPqSessionRef.current.wipe();
        guestPqSessionRef.current = null;
      }
      onGuestUnmountRef.current?.(latestInviteGenRef.current);
    };
  }, []);

  useEffect(() => {
    const showOnOpen = initialShowSpectator && invite.encryptionMode !== 'pq_e2ee';
    setShowSpectator(showOnOpen);
    onSpectatorVisibilityChangeRef.current?.(showOnOpen);
    onSealedChangeRef.current(true);
  }, [initialShowSpectator, invite.encryptionMode, invite.roomId, inviteGeneration]);

  useEffect(() => {
    onSpectatorVisibilityChangeRef.current?.(showSpectator && (invite.encryptionMode !== 'pq_e2ee' || Boolean(guestPqSession)));
    if (!showSpectator) {
      onSealedChangeRef.current(true);
    }
  }, [showSpectator, invite.encryptionMode, guestPqSession]);

  useEffect(() => {
    if (!copiedRecently) return;
    const timer = window.setTimeout(() => setCopiedRecently(false), 2000);
    return () => window.clearTimeout(timer);
  }, [copiedRecently]);

  useEffect(() => {
    onGuestStatusSyncRef.current(inviteGeneration, invite.roomId, roomStatus);
  }, [inviteGeneration, invite.roomId, roomStatus]);

  useEffect(() => {
    // Once wipe or expiry cleanup scrubs guestToken/key/hostPin for this generation, do NOT re-fetch /status.
    if (
      (wipedForGenRef.current === inviteGeneration ||
        expiredForGenRef.current === inviteGeneration ||
        externalPurged) &&
      !invite.guestToken &&
      !invite.key &&
      !invite.hostPin
    ) {
      wipeGuestPqSession();
      return;
    }

    const controller = new AbortController();
    promptGenRef.current += 1;
    setPromptGen(promptGenRef.current);
    setLoading(true);
    setLoadErrorState(null);
    setRoomStatus(null);
    setTlsAcknowledged(false);
    setManualCopy(null);
    setToast(null);
    setShowPreview(false);
    setCopiedRecently(false);
    setPqHandshakeBusy(false);
    setPqPinMismatch(false);
    setPqErrorMessage(null);
    wipeGuestPqSession();
    onGuestMessagesSyncRef.current(inviteGeneration, invite.roomId, []);
    onGuestStatusSyncRef.current(inviteGeneration, invite.roomId, null);

    void (async () => {
      try {
        const res = await getRoomStatus(invite.roomId, invite.guestToken, controller.signal, 'authorization', true);
        if (controller.signal.aborted || !mountedRef.current) {
          return;
        }
        if (res.role !== 'guest') {
          sendTelemetry('join_link_submitted', { outcome: 'wrong_role', errorCode: 'invalid_invite' });
        }
        if (res.wiped) {
          wipedForGenRef.current = inviteGeneration;
          promptGenRef.current += 1;
          setPromptGen(promptGenRef.current);
          setManualCopy(null);
          setShowPreview(false);
          setCopiedRecently(false);
          setShowSpectator(false);
          wipeGuestPqSession();
          setRoomStatus(res);
          setLoading(false);
          return;
        }
        if (res.status === 'expired' || isTimestampExpired(res.expiresAt)) {
          expiredForGenRef.current = inviteGeneration;
          promptGenRef.current += 1;
          setPromptGen(promptGenRef.current);
          setManualCopy(null);
          setShowPreview(false);
          setCopiedRecently(false);
          setShowSpectator(false);
          wipeGuestPqSession();
          setRoomStatus({
            ...res,
            status: 'expired',
            closeReason: res.closeReason ?? 'expired',
          });
          setLoading(false);
          return;
        }

        // Status fetch only. Verify the pin before offering either way to join.
        if (
          res.role === 'guest' && res.encryptionMode === 'pq_e2ee' &&
          invite.encryptionMode === 'pq_e2ee' && !invite.hasKey &&
          invite.hostPin && isValidPqHostPin(invite.hostPin) &&
          (res.status !== 'closed' || res.pqHandshakeState === 'established')
        ) {
          try {
            if (res.pqHostBundle) {
              await verifyPqHostPinOrThrow(res.pqHostBundle, invite.hostPin);
            } else if (res.pqHandshakeState !== 'established') {
              throw new Error(t.pqHandshakeFailed);
            }
          } catch (err) {
            if (controller.signal.aborted || !mountedRef.current) return;
            if (err instanceof PqCryptoError && err.code === 'PQ_HOST_PIN_MISMATCH') {
              setPqPinMismatch(true);
            } else {
              setPqErrorMessage(t.pqHandshakeFailed);
            }
          }
        }
        if (controller.signal.aborted || !mountedRef.current) return;
        setRoomStatus(res);
        setLoading(false);
      } catch (err) {
        if (!controller.signal.aborted && mountedRef.current) {
          if (err instanceof AgentRelayApiError) {
            setLoadErrorState({ code: err.code });
          } else if (err instanceof Error) {
            setLoadErrorState({ message: err.message });
          } else {
            setLoadErrorState({});
          }
          setLoading(false);
        }
      }
    })();

    return () => {
      controller.abort();
      pqConnectControllerRef.current?.abort();
      pqConnectControllerRef.current = null;
    };
  }, [
    inviteGeneration,
    invite.roomId,
    invite.guestToken,
    invite.key,
    invite.hostPin,
    invite.hasKey,
    invite.encryptionMode,
    invite.direction,
    invite.topic,
    externalPurged,
    wipeGuestPqSession,
  ]);

  const loadError = loadErrorState
    ? loadErrorState.code
      ? localizeApiError(locale, loadErrorState.code, t.guestLoadError)
      : loadErrorState.message || t.guestLoadError
    : null;

  const wrongRole = Boolean(roomStatus && roomStatus.role !== 'guest');

  const isDeadlineExpired = roomStatus ? isTimestampExpired(roomStatus.expiresAt, nowMs) : false;
  const effectiveStatus: RoomStatus = roomStatus
    ? !roomStatus.wiped && isDeadlineExpired
      ? 'expired'
      : roomStatus.status
    : 'open';
  const isWiped = Boolean(roomStatus?.wiped);
  const isExpired = !isWiped && effectiveStatus === 'expired';
  const isPurged = isWiped || isExpired;
  useCountdownClock(Boolean(roomStatus) && !isPurged, setNowMs);
  if (isExpired) {
    expiredForGenRef.current = inviteGeneration;
  }

  const modeMismatch = useMemo(() => {
    if (
      !roomStatus ||
      roomStatus.wiped ||
      isExpired ||
      wipedForGenRef.current === inviteGeneration ||
      expiredForGenRef.current === inviteGeneration ||
      externalPurged
    ) {
      return false;
    }
    if (roomStatus.encryptionMode === 'pq_e2ee') {
      return (
        invite.encryptionMode !== 'pq_e2ee' ||
        invite.hasKey ||
        !invite.hostPin ||
        !isValidPqHostPin(invite.hostPin)
      );
    }
    if (roomStatus.encryptionMode === 'e2ee') {
      return (
        invite.encryptionMode !== 'e2ee' ||
        !isValidRoomKey(invite.key) ||
        Boolean(invite.hasHostPin)
      );
    }
    return invite.encryptionMode !== 'tls_ephemeral' || invite.hasKey || Boolean(invite.hasHostPin);
  }, [
    roomStatus,
    isExpired,
    inviteGeneration,
    externalPurged,
    invite.encryptionMode,
    invite.key,
    invite.hasKey,
    invite.hostPin,
    invite.hasHostPin,
  ]);

  const isVerifiedGuest = Boolean(
    !loading &&
      !loadError &&
      roomStatus &&
      !wrongRole &&
      !modeMismatch &&
      !pqPinMismatch &&
      !pqErrorMessage,
  );

  const isTerminal = effectiveStatus === 'closed' || effectiveStatus === 'expired' || isWiped;
  const needsTlsAck = isVerifiedGuest && roomStatus?.encryptionMode === 'tls_ephemeral';
  const isPqGuest = (roomStatus?.encryptionMode ?? invite.encryptionMode) === 'pq_e2ee';
  const pqAlreadyEstablished = isPqGuest && roomStatus?.pqHandshakeState === 'established';
  const showPqInviteGate = isPqGuest && isVerifiedGuest && !isTerminal && !pqAlreadyEstablished;
  const canShowSpectator = isVerifiedGuest && !isPurged && (!isPqGuest || Boolean(guestPqSession));
  const canUsePrompt = isVerifiedGuest && !isTerminal && (!needsTlsAck || tlsAcknowledged) &&
    (!isPqGuest || (showPqInviteGate && !pqHandshakeBusy));

  // Losing an active PQ Guest tab discards the invite or one-shot handshake.
  const warnOnUnload = isPqGuest && !externalPurged && !isTerminal &&
    (showPqInviteGate || pqHandshakeBusy || Boolean(guestPqSession));
  useEffect(() => {
    if (!warnOnUnload) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [warnOnUnload]);

  const handleConnectPqBrowser = async () => {
    if (!showPqInviteGate || !roomStatus?.pqHostBundle || !invite.hostPin || pqConnectControllerRef.current) {
      return;
    }
    const controller = new AbortController();
    pqConnectControllerRef.current = controller;
    setPqHandshakeBusy(true);
    const isRevoked = () =>
      controller.signal.aborted ||
      !mountedRef.current ||
      latestInviteGenRef.current !== inviteGeneration ||
      wipedForGenRef.current === inviteGeneration ||
      expiredForGenRef.current === inviteGeneration ||
      isTimestampExpired(roomStatus.expiresAt);
    let pendingSession: PqRatchetSession | null = null;
    try {
      const { guestBundle, session } = await completePqGuestHandshake({
        roomId: invite.roomId,
        hostBundle: roomStatus.pqHostBundle,
        expectedHostPinB64Url: invite.hostPin,
        isRevoked,
      });
      pendingSession = session;
      if (isRevoked()) return;
      guestPqSessionRef.current = session;
      heldPqKeysRef.current = true;
      const result = await submitPqHandshake(
        invite.roomId, invite.guestToken, guestBundle, 'authorization', controller.signal,
      );
      if (isRevoked()) return;
      pendingSession = null;
      pendingJoinSnapshot.current = inviteGeneration;
      setGuestPqSession(session);
      setRoomStatus((prev) => prev && {
        ...prev,
        guestConnected: true,
        guestActive: true,
        pqHandshakeState: result.pqHandshakeState,
        pqGuestBundle: result.pqGuestBundle,
      });
      setShowSpectator(true);
    } catch (err) {
      if (isRevoked()) return;
      if (err instanceof PqCryptoError && err.code === 'PQ_HOST_PIN_MISMATCH') {
        setPqPinMismatch(true);
      } else if (err instanceof AgentRelayApiError && err.status === 409 &&
          err.code === 'PQ_HANDSHAKE_ALREADY_ESTABLISHED') {
        setRoomStatus((prev) => prev && { ...prev, pqHandshakeState: 'established' });
      } else {
        setPqErrorMessage(t.pqHandshakeFailed);
      }
    } finally {
      if (pendingSession) {
        pendingSession.wipe();
        if (guestPqSessionRef.current === pendingSession) guestPqSessionRef.current = null;
      }
      if (pqConnectControllerRef.current === controller) {
        pqConnectControllerRef.current = null;
        if (!isRevoked()) setPqHandshakeBusy(false);
      }
    }
  };

  // Fire exact expiry transition at expiresAt deadline even between 1-second countdown ticks.
  useEffect(() => {
    if (!roomStatus || isPurged) {
      return;
    }
    const expMs = Date.parse(roomStatus.expiresAt);
    if (Number.isNaN(expMs)) {
      return;
    }
    let timer: number | null = null;
    const schedule = () => {
      const remainingMs = expMs - Date.now();
      if (remainingMs <= 0) {
        setNowMs(Date.now());
        return;
      }
      timer = window.setTimeout(schedule, Math.min(remainingMs, MAX_TIMEOUT_MS));
    };
    schedule();
    return () => {
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    };
  }, [roomStatus, isPurged]);

  // Clear manual-copy fallback and bump prompt generation whenever eligibility is lost or room enters terminal state.
  useEffect(() => {
    if (!canUsePrompt || isTerminal) {
      promptGenRef.current += 1;
      setPromptGen(promptGenRef.current);
      setManualCopy(null);
      setShowPreview(false);
      setCopiedRecently(false);
    }
  }, [canUsePrompt, isTerminal]);

  // Purge parent guest transcript, secrets, and spectator on wipe OR expiry.
  useEffect(() => {
    if (isPurged) {
      pqConnectControllerRef.current?.abort();
      setPqHandshakeBusy(false);
    }
    if (isWiped) {
      wipedForGenRef.current = inviteGeneration;
      setShowSpectator(false);
      wipeGuestPqSession();
      onGuestMessagesSyncRef.current(inviteGeneration, invite.roomId, []);
    } else if (isExpired) {
      expiredForGenRef.current = inviteGeneration;
      promptGenRef.current += 1;
      setPromptGen(promptGenRef.current);
      setManualCopy(null);
      setShowPreview(false);
      setCopiedRecently(false);
      setToast(null);
      setShowSpectator(false);
      wipeGuestPqSession();
      onGuestMessagesSyncRef.current(inviteGeneration, invite.roomId, []);
      if (roomStatus && roomStatus.status !== 'expired') {
        const expiredStatus: RoomStatusResponse = {
          ...roomStatus,
          status: 'expired',
          closeReason: roomStatus.closeReason ?? 'expired',
        };
        setRoomStatus(expiredStatus);
        onGuestStatusSyncRef.current(inviteGeneration, invite.roomId, expiredStatus);
      }
    }
  }, [isPurged, isWiped, isExpired, inviteGeneration, invite.roomId, roomStatus, wipeGuestPqSession]);

  // Strictly bind guest prompt generation to verified server status (mode, direction, maxTurns, expiresAt).
  const guestPrompt = useMemo(() => {
    if (!isVerifiedGuest || !roomStatus || isPurged || !invite.guestToken) {
      return null;
    }
    try {
      return buildAgentPrompt({
        locale,
        role: 'guest',
        encryptionMode: roomStatus.encryptionMode,
        direction: roomStatus.direction,
        baseUrl: getEffectiveApiOrigin(getCurrentOrigin()),
        inviteOrigin: invite.inviteOrigin ?? getCurrentOrigin(),
        roomId: invite.roomId,
        token: invite.guestToken,
        key: roomStatus.encryptionMode === 'e2ee' ? invite.key : '',
        hostPin: roomStatus.encryptionMode === 'pq_e2ee' ? invite.hostPin : undefined,
        topic: invite.topic,
        maxTurns: roomStatus.maxTurns,
        expiresAt: roomStatus.expiresAt,
      });
    } catch {
      return null;
    }
  }, [
    isVerifiedGuest,
    roomStatus,
    isPurged,
    locale,
    invite.roomId,
    invite.inviteOrigin,
    invite.guestToken,
    invite.key,
    invite.hostPin,
    invite.topic,
  ]);

  const latestGuestPromptRef = useRef<string | null>(guestPrompt);
  latestGuestPromptRef.current = guestPrompt;
  const latestCanUsePromptRef = useRef<boolean>(canUsePrompt);
  latestCanUsePromptRef.current = canUsePrompt;

  const handleCopyPrompt = async (targetEl: HTMLElement | null) => {
    if (!canUsePrompt || !guestPrompt) {
      return;
    }
    const opGen = promptGenRef.current;
    const opInviteGen = inviteGeneration;
    const opPrompt = guestPrompt;
    // Fable P1-8: Fire synchronous iOS switch haptic inside direct user gesture before awaiting clipboard.
    const isIos = isIosSafariEnvironment();
    if (isIos) {
      triggerHaptic('success', { target: targetEl });
    }
    const res = await copyToClipboard(opPrompt);
    // Drop stale clipboard completions after unmount, wipe, terminal transition,
    // or invite/key re-verification so obsolete credentials can NEVER repopulate manual fallback.
    if (
      !mountedRef.current ||
      promptGenRef.current !== opGen ||
      latestInviteGenRef.current !== opInviteGen ||
      latestGuestPromptRef.current !== opPrompt ||
      !latestCanUsePromptRef.current
    ) {
      return;
    }
    if (res.ok) {
      if (!isIos) {
        triggerHaptic('success', { target: targetEl });
      }
      setManualCopy(null);
      setCopiedRecently(true);
      setToast({ kind: 'success', key: 'copiedAgentPrompt' });
      sendTelemetry('guest_prompt_copied', { view: 'guest' });
    } else {
      setManualCopy({ generation: opGen, label: t.manualCopyAgentPromptItem, text: opPrompt });
      setToast({ kind: 'warn', key: 'clipboardFallbackNotice' });
    }
  };

  const handleStatusUpdate = useCallback((patch: Partial<RoomStatusResponse>) => {
    const patchExpired =
      !patch.wiped &&
      (patch.status === 'expired' ||
        (patch.expiresAt !== undefined && isTimestampExpired(patch.expiresAt)));
    if (patch.wiped || patchExpired) {
      if (patch.wiped) {
        wipedForGenRef.current = latestInviteGenRef.current;
      } else {
        expiredForGenRef.current = latestInviteGenRef.current;
      }
      promptGenRef.current += 1;
      setPromptGen(promptGenRef.current);
      setManualCopy(null);
      setShowPreview(false);
      setCopiedRecently(false);
      setToast(null);
      setShowSpectator(false);
      onGuestMessagesSyncRef.current(latestInviteGenRef.current, latestRoomIdRef.current, []);
    }
    setRoomStatus((prev) => {
      if (!prev) return prev;
      const nextMessageCount =
        typeof patch.messageCount === 'number'
          ? Math.max(prev.messageCount, patch.messageCount)
          : typeof patch.remainingTurns === 'number'
            ? Math.max(
                prev.messageCount,
                Math.max(0, (patch.maxTurns ?? prev.maxTurns) - patch.remainingTurns),
              )
            : prev.messageCount;
      return {
        ...prev,
        ...patch,
        expiresAt: latestExpiry(prev.expiresAt, patch.expiresAt),
        hostConnected: prev.hostConnected || Boolean(patch.hostConnected),
        guestConnected: prev.guestConnected || Boolean(patch.guestConnected),
        messageCount: nextMessageCount,
        pqHandshakeState: prev.pqHandshakeState === 'established'
          ? 'established' : patch.pqHandshakeState ?? prev.pqHandshakeState,
        wiped: typeof patch.wiped === 'boolean' ? prev.wiped || patch.wiped : prev.wiped,
      };
    });
  }, []);

  useRoomStatusPoll({
    roomId: isVerifiedGuest && effectiveStatus === 'closed' && !isPurged ? invite.roomId : undefined,
    token: invite.guestToken,
    observe: !guestPqSession,
    expiresAt: roomStatus?.expiresAt,
    onStatus: handleStatusUpdate,
  });

  // Fable P2-4: Refresh guest status on tab visibility/focus and lightweight poll while active & spectator is closed.
  useEffect(() => {
    if (
      !isVerifiedGuest ||
      isTerminal ||
      (showSpectator && canShowSpectator) ||
      pqHandshakeBusy ||
      !invite.guestToken ||
      wipedForGenRef.current === inviteGeneration ||
      expiredForGenRef.current === inviteGeneration
    ) {
      return;
    }

    let active = true;
    let inFlight = false;
    let activeController: AbortController | null = null;

    const refreshStatus = () => {
      if (
        !active ||
        inFlight ||
        !mountedRef.current ||
        latestInviteGenRef.current !== inviteGeneration ||
        wipedForGenRef.current === inviteGeneration ||
        expiredForGenRef.current === inviteGeneration
      ) {
        return;
      }
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
        return;
      }
      inFlight = true;
      const controller = new AbortController();
      activeController = controller;
      void getRoomStatus(invite.roomId, invite.guestToken, controller.signal, 'authorization', !guestPqSession)
        .then((res) => {
          if (
            !active ||
            controller.signal.aborted ||
            !mountedRef.current ||
            latestInviteGenRef.current !== inviteGeneration ||
            wipedForGenRef.current === inviteGeneration ||
            expiredForGenRef.current === inviteGeneration
          ) {
            return;
          }
          handleStatusUpdate(res);
        })
        .catch((err) => {
          if (
            !active ||
            controller.signal.aborted ||
            !mountedRef.current ||
            latestInviteGenRef.current !== inviteGeneration
          ) {
            return;
          }
          if (err instanceof AgentRelayApiError && err.code === 'ROOM_EXPIRED') {
            handleStatusUpdate({ status: 'expired', closeReason: 'expired' });
          }
        })
        .finally(() => {
          if (activeController === controller) {
            activeController = null;
          }
          inFlight = false;
        });
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        refreshStatus();
      }
    };
    const onFocus = () => {
      refreshStatus();
    };

    const timer = window.setInterval(refreshStatus, GUEST_STATUS_POLL_MS);
    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('focus', onFocus);

    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('focus', onFocus);
      activeController?.abort();
    };
  }, [
    isVerifiedGuest,
    isTerminal,
    showSpectator,
    canShowSpectator,
    guestPqSession,
    pqHandshakeBusy,
    invite.roomId,
    invite.guestToken,
    inviteGeneration,
    handleStatusUpdate,
  ]);

  const handleSpectatorMessagesChange = useCallback((nextMessages: DecryptedRoomMessage[]) => {
    const gen = latestInviteGenRef.current;
    const roomId = latestRoomIdRef.current;
    if (wipedForGenRef.current === gen || expiredForGenRef.current === gen) {
      onGuestMessagesSyncRef.current(gen, roomId, []);
      return;
    }
    onGuestMessagesSyncRef.current(gen, roomId, nextMessages);
  }, []);

  const displayedMode = roomStatus?.encryptionMode ?? invite.encryptionMode;
  const displayedDirection = roomStatus?.direction ?? invite.direction;

  return (
    <div className="room-stage" data-testid="guest-invite-view">
      {loading && <div className="ttl-banner">{t.guestLoadingStatus}</div>}

      {loadError && (
        <div className="ttl-banner danger" role="alert">
          {loadError}
        </div>
      )}

      {wrongRole && (
        <div className="ttl-banner danger" role="alert" data-testid="guest-wrong-role-error">
          {t.guestWrongRoleError}
        </div>
      )}

      {modeMismatch && (
        <div className="ttl-banner danger" role="alert" data-testid="guest-mode-mismatch-error">
          {t.guestModeMismatchError}
        </div>
      )}

      {pqPinMismatch && (
        <div className="ttl-banner danger" role="alert" data-testid="pq-pin-mismatch-error">
          {t.pqPinMismatchError}
        </div>
      )}

      {pqErrorMessage && !pqPinMismatch && (
        <div className="ttl-banner danger" role="alert" data-testid="guest-pq-error-banner">
          {pqErrorMessage}
        </div>
      )}

      {pqHandshakeBusy && (
        <div className="ttl-banner" role="status" data-testid="guest-pq-handshake-busy">
          {t.pqCompletingGuestHandshake}
        </div>
      )}

      {pqAlreadyEstablished && isVerifiedGuest && !guestPqSession && !isPurged && (
        <div className="ttl-banner warn" role="status" data-testid="guest-pq-already-established">
          <strong>{t.pqClaimedTitle}</strong>
          <p>{t.pqHandshakeAlreadyEstablished}</p>
        </div>
      )}

      {isWiped && (
        <div className="ttl-banner danger" role="status" data-testid="guest-wiped-banner">
          {displayedMode === 'pq_e2ee'
            ? heldPqKeysRef.current ? t.roomWipedPqBanner : t.roomWipedPqServerBanner
            : displayedMode === 'e2ee'
              ? t.roomWipedE2eeBanner
              : t.roomWipedTlsBanner}
        </div>
      )}

      {!isWiped && effectiveStatus === 'closed' && (
        <div className="ttl-banner warn" role="status">
          {t.roomClosedBanner}
        </div>
      )}

      {!isWiped && effectiveStatus === 'expired' && (
        <div className="ttl-banner warn" role="status" data-testid="guest-expired-banner">
          {t.roomExpiredBanner}
        </div>
      )}

      <article className="handoff-card">
        <div className="card-top-row">
          <span className="step-badge violet">{t.roleGuest}</span>
          <div className="capsule-right">
            <span className="meta-chip">
              {t.guestDirectionLabel}: {t.directions[displayedDirection]}
            </span>
            {displayedMode === 'e2ee' && (
              <span className="fragment-chip" data-testid="guest-key-chip">
                {isPurged ? '#••••••••' : maskKeyPreview(invite.key)}
              </span>
            )}
            {displayedMode === 'pq_e2ee' && (
              <span className="fragment-chip" data-testid="guest-key-chip">
                {isPurged ? '#p=••••••••' : `#p=${(invite.hostPin ?? '').slice(0, 6)}…`}
              </span>
            )}
          </div>
        </div>

        <h1 ref={headingRef} tabIndex={-1} className="card-title">
          {t.guestInviteTitle}
        </h1>
        {displayedMode !== 'pq_e2ee' && <p className="card-desc">{t.guestInviteSubtitle}</p>}

        {displayedMode === 'pq_e2ee' && !isPurged && (
          <p className="field-hint" data-testid="guest-pq-ram-note">
            {t.pqRamOnlyNote}
          </p>
        )}

        {displayedMode === 'pq_e2ee' && guestPqSession && !isPurged && (
          <div className="pq-handshake-card" data-testid="guest-pq-handshake-card">
            <div className="pq-handshake-head">
              <span className="pq-handshake-title">{t.pqThisBrowserConnected}</span>
              <span className="meta-chip connected" data-testid="guest-pq-sas-badge">
                {t.pqSasLabel}: {guestPqSession.sasFingerprint}
              </span>
            </div>
          </div>
        )}

        {guideOpen && (
          <div className="guide-inline-hint" data-testid="guide-hint-guest-view">
            {t.hintGuestView}
          </div>
        )}

        {!isPurged && invite.topic.trim() && (
          <div className="ttl-banner" data-testid="guest-local-topic">
            <div className="field-hint">{t.guestTopicLabel}</div>
            <div>{invite.topic.trim()}</div>
          </div>
        )}

        {needsTlsAck && !isTerminal && (
          <label className="tls-ack-row" htmlFor="guest-tls-ack">
            <input
              id="guest-tls-ack"
              type="checkbox"
              checked={tlsAcknowledged}
              onChange={(e) => setTlsAcknowledged(e.target.checked)}
              data-testid="guest-tls-ack-checkbox"
            />
            <span>{t.guestTlsAckLabel}</span>
          </label>
        )}

        {showPqInviteGate && (
          <div className="pq-handshake-card" data-testid="guest-pq-invite-gate">
            <h2 className="pq-handshake-title">{t.pqInviteGateTitle}</h2>
            <p className="pq-handshake-body">{t.pqInviteGateBody}</p>
          </div>
        )}
        <div className="card-actions">
          {canUsePrompt && !guestPrompt && <p role="alert">{locale === 'ru' ? 'Инструкция недоступна или длиннее 1000 знаков.' : 'Prompt unavailable or over 1,000 characters.'}</p>}
          {(!isPqGuest || showPqInviteGate) && (
            <>
              <button
                type="button"
                className={`btn-copy primary ${copiedRecently ? 'copied' : ''}`}
                onClick={(e) => void handleCopyPrompt(e.currentTarget)}
                disabled={!canUsePrompt || !guestPrompt}
                data-testid="guest-copy-prompt-btn"
              >
                {copiedRecently ? t.copiedShort : showPqInviteGate ? t.pqCopyPromptForAgent : t.copyPromptForMyAgent}
              </button>

              <button
                type="button"
                className="preview-toggle"
                aria-expanded={showPreview}
                aria-controls="guest-view-prompt-preview"
                disabled={!canUsePrompt || !guestPrompt}
                onClick={(e) => {
                  triggerHaptic('tap', { target: e.currentTarget });
                  setShowPreview((v) => !v);
                }}
                data-testid="guest-view-preview-btn"
              >
                <span>{showPreview ? t.hidePromptPreview : t.showPromptPreview}</span>
                <ChevronSvg />
              </button>

            </>
          )}

          {showPqInviteGate && (
            <button
              type="button"
              className="btn-pill-ghost"
              disabled={pqHandshakeBusy}
              aria-describedby="pq-browser-connect-warning"
              onClick={() => void handleConnectPqBrowser()}
              data-testid="guest-pq-connect-browser-btn"
            >
              {t.pqConnectBrowserGuest}
            </button>
          )}

          {(!isPqGuest || guestPqSession) && (
            <button
              type="button"
              className="btn-pill-ghost"
              disabled={!canShowSpectator || isTerminal}
              onClick={(e) => {
                triggerHaptic('tap', { target: e.currentTarget });
                setShowSpectator((v) => !v);
              }}
              data-testid="guest-toggle-spectator-btn"
            >
              {showSpectator ? t.hideLiveSpectator : t.showLiveSpectator}
            </button>
          )}

          <button
            type="button"
            className="btn-pill-ghost"
            onClick={(e) => {
              triggerHaptic('tap', { target: e.currentTarget });
              onCreateOwnRoom();
            }}
            data-testid="guest-new-room-btn"
          >
            {t.createYourOwnRoom}
          </button>
        </div>

        {showPqInviteGate && (
          <p className="field-hint" id="pq-browser-connect-warning">
            {t.pqConnectBrowserWarning}
          </p>
        )}

        <div aria-live="polite" style={{ width: '100%' }}>
          {toast && !isPurged && (
            <div className={`ttl-banner ${toast.kind}`} role="status" data-testid="guest-toast">
              {localizeApiError(locale, toast.apiCode, t[toast.key])}
            </div>
          )}
        </div>

        {manualCopy !== null &&
          canUsePrompt &&
          guestPrompt &&
          manualCopy.generation === promptGen &&
          manualCopy.text === guestPrompt && (
            <div className="manual-copy-card">
              <label className="options-label" htmlFor="guest-manual-copy">
                {t.manualCopyLabel(manualCopy.label)}
              </label>
              <textarea
                id="guest-manual-copy"
                className="manual-copy-textarea"
                readOnly
                value={manualCopy.text}
                onFocus={(e) => e.currentTarget.setSelectionRange(0, e.currentTarget.value.length)}
                data-testid="guest-manual-copy"
              />
            </div>
          )}

        {showPreview && canUsePrompt && guestPrompt && (
          <pre
            id="guest-view-prompt-preview"
            className="code-panel ar-code-box"
            tabIndex={0}
            aria-label={t.copyPromptForMyAgent}
            data-testid="guest-view-prompt-preview"
          >
            {guestPrompt}
          </pre>
        )}
      </article>

      {isVerifiedGuest && !isPurged && roomStatus && (
        <RoomPresence key={inviteGeneration} locale={locale} room={roomStatus}
          snapshot={snapshot} closed={effectiveStatus === 'closed'} />
      )}
      {showSpectator && canShowSpectator && !isTerminal && roomStatus && (
        <SpectatorPanel
          key={`guest:${invite.roomId}:${inviteGeneration}`}
          locale={locale}
          roomId={invite.roomId}
          token={invite.guestToken}
          observe={!guestPqSession}
          onSnapshot={handleGuestSnapshot}
          encryptionMode={roomStatus.encryptionMode}
          roomKey={roomStatus.encryptionMode === 'e2ee' ? invite.key : ''}
          pqSession={roomStatus.encryptionMode === 'pq_e2ee' ? guestPqSession : null}
          pqHandshakeState={roomStatus.pqHandshakeState}
          status={effectiveStatus}
          wiped={isWiped}
          expiresAt={roomStatus.expiresAt}
          messageCount={roomStatus.messageCount}
          maxTurns={roomStatus.maxTurns}
          guideOpen={guideOpen}
          isSealed={isSealed}
          onSealedChange={onSealedChange}
          onStatusUpdate={handleStatusUpdate}
          onMessagesChange={handleSpectatorMessagesChange}
        />
      )}

      {roomStatus && !loading && !wrongRole && isTerminal && (
        <RoomFeedback locale={locale} onOpen={openFeedback} wiped={isWiped} />
      )}
    </div>
  );
}

interface HostWatchViewProps {
  locale: Locale;
  watch: HostWatchInviteParams;
  watchGeneration: number;
  guideOpen: boolean;
  openFeedback: (button: HTMLButtonElement) => void;
  externalStatus: RoomStatusResponse | null;
  toast: ToastState | null;
  isSealed: boolean;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  wipedHeadingRef?: RefObject<HTMLHeadingElement | null>;
  onCreateOwnRoom: () => void;
  onSealedChange: (nextSealed: boolean) => void;
  onHostWatchStatusSync: (
    generation: number,
    roomId: string,
    status: RoomStatusResponse | null,
    verified: boolean,
  ) => void;
  onHostWatchMessagesSync: (
    generation: number,
    roomId: string,
    messages: DecryptedRoomMessage[],
  ) => void;
  onHostWatchReject: (generation: number, roomId: string) => void;
  onHostWatchUnmount?: (generation: number) => void;
}

function HostWatchView({
  locale,
  watch,
  watchGeneration,
  guideOpen,
  openFeedback,
  externalStatus,
  toast,
  isSealed,
  headingRef,
  wipedHeadingRef,
  onCreateOwnRoom,
  onSealedChange,
  onHostWatchStatusSync,
  onHostWatchMessagesSync,
  onHostWatchReject,
  onHostWatchUnmount,
}: HostWatchViewProps) {
  const t = getTranslations(locale);
  const isPqOwner = watch.encryptionMode === 'pq_e2ee';
  const [roomStatus, setRoomStatus] = useState<RoomStatusResponse | null>(null);
  const [snapshot, hydratePresence] = usePresenceSnapshot();
  const [loading, setLoading] = useState(true);
  const [loadErrorState, setLoadErrorState] = useState<GuestLoadErrorState | null>(null);
  const [verifiedForGen, setVerifiedForGen] = useState(false);
  const [wrongRole, setWrongRole] = useState(false);
  const [modeMismatch, setModeMismatch] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const mountedRef = useRef(true);
  const settledTerminalGenRef = useRef<number | null>(null);
  const wipedForGenRef = useRef<number | null>(null);
  const expiredForGenRef = useRef<number | null>(null);
  const latestWatchGenRef = useRef(watchGeneration);
  latestWatchGenRef.current = watchGeneration;
  const latestRoomIdRef = useRef(watch.roomId);
  latestRoomIdRef.current = watch.roomId;
  const onStatusSyncRef = useRef(onHostWatchStatusSync);
  onStatusSyncRef.current = onHostWatchStatusSync;
  const onMessagesSyncRef = useRef(onHostWatchMessagesSync);
  onMessagesSyncRef.current = onHostWatchMessagesSync;
  const onRejectRef = useRef(onHostWatchReject);
  onRejectRef.current = onHostWatchReject;
  const onUnmountRef = useRef(onHostWatchUnmount);
  onUnmountRef.current = onHostWatchUnmount;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      onUnmountRef.current?.(latestWatchGenRef.current);
    };
  }, []);

  // Validate against live room status using X-Relay-Token BEFORE granting Watch+Burn access.
  useEffect(() => {
    if (settledTerminalGenRef.current === watchGeneration) {
      return;
    }
    const token = watch.hostToken;
    if (!token) return;
    if (!isPqOwner && !isValidRoomKey(watch.key)) {
      settledTerminalGenRef.current = watchGeneration;
      setModeMismatch(true);
      setVerifiedForGen(false);
      setLoading(false);
      onStatusSyncRef.current(watchGeneration, watch.roomId, null, false);
      onRejectRef.current(watchGeneration, watch.roomId);
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setLoadErrorState(null);
    setRoomStatus(null);
    setVerifiedForGen(false);
    setWrongRole(false);
    setModeMismatch(false);
    onMessagesSyncRef.current(watchGeneration, watch.roomId, []);
    onStatusSyncRef.current(watchGeneration, watch.roomId, null, false);

    getRoomStatus(watch.roomId, token, controller.signal, 'x-relay-token', true)
      .then((res) => {
        if (controller.signal.aborted || !mountedRef.current) {
          return;
        }
        if (res.role !== 'host') {
          settledTerminalGenRef.current = watchGeneration;
          sendTelemetry('join_link_submitted', { outcome: 'wrong_role', errorCode: 'invalid_invite' });
          setWrongRole(true);
          setVerifiedForGen(false);
          setLoading(false);
          onStatusSyncRef.current(watchGeneration, watch.roomId, null, false);
          onRejectRef.current(watchGeneration, watch.roomId);
          return;
        }
        if (res.encryptionMode !== watch.encryptionMode) {
          settledTerminalGenRef.current = watchGeneration;
          setModeMismatch(true);
          setVerifiedForGen(false);
          setLoading(false);
          onStatusSyncRef.current(watchGeneration, watch.roomId, null, false);
          onRejectRef.current(watchGeneration, watch.roomId);
          return;
        }
        if (res.wiped) {
          settledTerminalGenRef.current = watchGeneration;
          wipedForGenRef.current = watchGeneration;
          const wipedStatus: RoomStatusResponse = { ...res, wiped: true };
          setVerifiedForGen(false);
          setRoomStatus(wipedStatus);
          setLoading(false);
          onStatusSyncRef.current(watchGeneration, watch.roomId, wipedStatus, false);
          return;
        }
        const expMs = Date.parse(res.expiresAt);
        const alreadyExpired =
          res.status === 'expired' || (!Number.isNaN(expMs) && expMs <= Date.now());
        if (alreadyExpired) {
          settledTerminalGenRef.current = watchGeneration;
          const expiredStatus: RoomStatusResponse = {
            ...res,
            status: 'expired',
            closeReason: res.closeReason ?? 'expired',
          };
          setVerifiedForGen(false);
          setRoomStatus(expiredStatus);
          setLoading(false);
          onStatusSyncRef.current(watchGeneration, watch.roomId, expiredStatus, false);
          onRejectRef.current(watchGeneration, watch.roomId);
          return;
        }

        setRoomStatus(res);
        setVerifiedForGen(true);
        setLoading(false);
        onStatusSyncRef.current(watchGeneration, watch.roomId, res, true);
      })
      .catch((err) => {
        if (controller.signal.aborted || !mountedRef.current) {
          return;
        }
        settledTerminalGenRef.current = watchGeneration;
        if (err instanceof AgentRelayApiError) {
          setLoadErrorState({ code: err.code });
        } else if (err instanceof Error) {
          setLoadErrorState({ message: err.message });
        } else {
          setLoadErrorState({});
        }
        setVerifiedForGen(false);
        setLoading(false);
        onStatusSyncRef.current(watchGeneration, watch.roomId, null, false);
        onRejectRef.current(watchGeneration, watch.roomId);
      });

    return () => controller.abort();
  }, [watchGeneration, watch.roomId, watch.hostToken, watch.key, watch.encryptionMode, isPqOwner]);

  const effectiveRoomStatus = externalStatus ?? roomStatus;
  const loadError = loadErrorState
    ? loadErrorState.code
      ? localizeApiError(locale, loadErrorState.code, t.hostWatchLoadError)
      : loadErrorState.message || t.hostWatchLoadError
    : null;

  const isWiped = Boolean(effectiveRoomStatus?.wiped);
  const isDeadlineExpired = effectiveRoomStatus
    ? isTimestampExpired(effectiveRoomStatus.expiresAt, nowMs)
    : false;
  const effectiveStatus: RoomStatus = effectiveRoomStatus
    ? !effectiveRoomStatus.wiped && isDeadlineExpired
      ? 'expired'
      : effectiveRoomStatus.status
    : 'open';
  const isExpired = !isWiped && effectiveStatus === 'expired';
  useCountdownClock(Boolean(effectiveRoomStatus) && !isWiped && !isExpired, setNowMs);
  if (isExpired) {
    expiredForGenRef.current = watchGeneration;
  }
  const isTerminal = effectiveStatus === 'closed' || effectiveStatus === 'expired' || isWiped;
  const canWatch = Boolean(
    verifiedForGen &&
      !loading &&
      !loadError &&
      !wrongRole &&
      !modeMismatch &&
      !isWiped &&
      !isExpired &&
      effectiveRoomStatus &&
      watch.hostToken,
  );

  // Fire exact expiry transition at expiresAt deadline even between 1-second countdown ticks.
  useEffect(() => {
    if (!effectiveRoomStatus || isWiped || isExpired) {
      return;
    }
    const expMs = Date.parse(effectiveRoomStatus.expiresAt);
    if (Number.isNaN(expMs)) {
      return;
    }
    let timer: number | null = null;
    const schedule = () => {
      const remainingMs = expMs - Date.now();
      if (remainingMs <= 0) {
        setNowMs(Date.now());
        return;
      }
      timer = window.setTimeout(schedule, Math.min(remainingMs, MAX_TIMEOUT_MS));
    };
    schedule();
    return () => {
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    };
  }, [effectiveRoomStatus, isWiped, isExpired]);

  useEffect(() => {
    if (isWiped) {
      settledTerminalGenRef.current = watchGeneration;
      wipedForGenRef.current = watchGeneration;
      onMessagesSyncRef.current(watchGeneration, watch.roomId, []);
    } else if (isExpired) {
      settledTerminalGenRef.current = watchGeneration;
      expiredForGenRef.current = watchGeneration;
      onMessagesSyncRef.current(watchGeneration, watch.roomId, []);
    }
  }, [isWiped, isExpired, watchGeneration, watch.roomId]);

  const handleStatusUpdate = useCallback((patch: Partial<RoomStatusResponse>) => {
    const gen = latestWatchGenRef.current;
    const roomId = latestRoomIdRef.current;
    const patchExpired =
      !patch.wiped &&
      (patch.status === 'expired' ||
        (patch.expiresAt !== undefined && isTimestampExpired(patch.expiresAt)));
    if (patch.wiped || patchExpired) {
      settledTerminalGenRef.current = gen;
      if (patch.wiped) {
        wipedForGenRef.current = gen;
      } else {
        expiredForGenRef.current = gen;
      }
      onMessagesSyncRef.current(gen, roomId, []);
    }
    setRoomStatus((prev) => {
      if (!prev) return prev;
      const nextMessageCount =
        typeof patch.messageCount === 'number'
          ? Math.max(prev.messageCount, patch.messageCount)
          : typeof patch.remainingTurns === 'number'
            ? Math.max(
                prev.messageCount,
                Math.max(0, (patch.maxTurns ?? prev.maxTurns) - patch.remainingTurns),
              )
            : prev.messageCount;
      return {
        ...prev,
        ...patch,
        expiresAt: latestExpiry(prev.expiresAt, patch.expiresAt),
        hostConnected: prev.hostConnected || Boolean(patch.hostConnected),
        guestConnected: prev.guestConnected || Boolean(patch.guestConnected),
        messageCount: nextMessageCount,
        wiped: typeof patch.wiped === 'boolean' ? prev.wiped || patch.wiped : prev.wiped,
      };
    });
  }, []);

  const rejectPolledStatus = useCallback(() => {
    settledTerminalGenRef.current = watchGeneration;
    setVerifiedForGen(false);
    onStatusSyncRef.current(watchGeneration, watch.roomId, null, false);
    onRejectRef.current(watchGeneration, watch.roomId);
  }, [watchGeneration, watch.roomId]);

  const handlePolledStatus = useCallback((status: Partial<RoomStatusResponse>) => {
    if (settledTerminalGenRef.current === watchGeneration) return false;
    const wrongRole = status.roomId !== undefined && status.role !== 'host';
    const modeMismatch = status.encryptionMode !== undefined && status.encryptionMode !== watch.encryptionMode;
    if (wrongRole || modeMismatch) {
      setWrongRole(wrongRole);
      setModeMismatch(modeMismatch);
      rejectPolledStatus();
      return false;
    }
    handleStatusUpdate(status);
  }, [watchGeneration, watch.encryptionMode, handleStatusUpdate, rejectPolledStatus]);

  const handlePollAccessError = useCallback((err: AgentRelayApiError) => {
    setLoadErrorState({ code: err.code });
    rejectPolledStatus();
  }, [rejectPolledStatus]);

  useRoomStatusPoll({
    roomId: canWatch && (isPqOwner || effectiveStatus === 'closed') ? watch.roomId : undefined,
    token: watch.hostToken,
    expiresAt: effectiveRoomStatus?.expiresAt,
    authHeaderMode: 'x-relay-token',
    observe: true,
    onStatus: handlePolledStatus,
    onAccessError: handlePollAccessError,
  });

  useEffect(() => {
    if (!roomStatus || externalStatus?.wiped) {
      return;
    }
    onStatusSyncRef.current(watchGeneration, watch.roomId, roomStatus, verifiedForGen);
  }, [watchGeneration, watch.roomId, roomStatus, verifiedForGen, externalStatus?.wiped]);

  const handleSpectatorMessagesChange = useCallback((nextMessages: DecryptedRoomMessage[]) => {
    const gen = latestWatchGenRef.current;
    const roomId = latestRoomIdRef.current;
    if (wipedForGenRef.current === gen || expiredForGenRef.current === gen) {
      onMessagesSyncRef.current(gen, roomId, []);
      return;
    }
    onMessagesSyncRef.current(gen, roomId, nextMessages);
  }, []);

  const displayedDirection = effectiveRoomStatus?.direction ?? 'discuss';

  return (
    <div className="room-stage" data-testid="host-watch-view">
      {loading && <div className="ttl-banner">{t.guestLoadingStatus}</div>}

      {loadError && (
        <div className="ttl-banner danger" role="alert" data-testid="host-watch-load-error">
          {loadError}
        </div>
      )}

      {wrongRole && (
        <div className="ttl-banner danger" role="alert" data-testid="host-watch-wrong-role-error">
          {t.hostWatchWrongRoleError}
        </div>
      )}

      {modeMismatch && (
        <div
          className="ttl-banner danger"
          role="alert"
          data-testid="host-watch-mode-mismatch-error"
        >
          {t.hostWatchModeMismatchError}
        </div>
      )}

      <div aria-live="polite">
        {toast && !isWiped && (
          <div className={`ttl-banner ${toast.kind}`} role="status" data-testid="host-toast">
            {localizeApiError(locale, toast.apiCode, t[toast.key])}
          </div>
        )}
      </div>

      {isWiped ? (
        <>
          <section className="wiped-stage" aria-live="polite" data-testid="host-wiped-banner">
            <h2 ref={wipedHeadingRef} tabIndex={-1} className="wiped-title">
              {isPqOwner ? t.pqWipedTitle : t.wipedTitle}
            </h2>
            <p><strong data-testid="owner-wiped-receipt">{t.statusWiped}</strong></p>
            <p className="wiped-sub">{isPqOwner ? t.roomWipedPqOwnerBanner : t.roomWipedE2eeBanner}</p>
            <button
              type="button"
              className="btn-new-room"
              onClick={(e) => {
                triggerHaptic('tap', { target: e.currentTarget });
                onCreateOwnRoom();
              }}
              data-testid="new-room-btn"
            >
              {t.openNewRoom}
            </button>
          </section>

          <RoomFeedback locale={locale} onOpen={openFeedback} wiped />
        </>
      ) : (
        <>
          {!wrongRole && !modeMismatch && !loadError && effectiveStatus === 'closed' && (
            <div className="ttl-banner warn" role="status" data-testid="host-closed-banner">
              {t.roomClosedBanner}
            </div>
          )}

          {!wrongRole && !modeMismatch && !loadError && effectiveStatus === 'expired' && (
            <div className="ttl-banner warn" role="status" data-testid="host-expired-banner">
              {t.roomExpiredBanner}
            </div>
          )}

          <article className="handoff-card" data-testid="host-watch-card">
            <div className="card-top-row">
              <div className="capsule-left">
                <span className="step-badge">{t.roleHost}</span>
                <span className="meta-chip">{isPqOwner ? 'PQ Hybrid' : t.hostWatchBadge}</span>
              </div>
              <div className="capsule-right">
                {verifiedForGen && effectiveRoomStatus && (
                  <span className="meta-chip">
                    {t.guestDirectionLabel}: {t.directions[displayedDirection]}
                  </span>
                )}
                {!isPqOwner && (
                  <span className="fragment-chip" data-testid="host-watch-key-chip">
                    {verifiedForGen && watch.key && effectiveStatus !== 'expired'
                      ? maskKeyPreview(watch.key)
                      : '#••••••••'}
                  </span>
                )}
              </div>
            </div>

            <h1 ref={headingRef} tabIndex={-1} className="card-title">
              {isPqOwner ? t.pqOwnerTitle : t.hostWatchTitle}
            </h1>
            {!isPqOwner && <p className="card-desc">{t.hostWatchSubtitle}</p>}
            <p className="field-hint" data-testid="host-watch-ram-note">
              {isPqOwner ? t.pqOwnerRamNote : t.hostWatchRamNote}
            </p>

            {isPqOwner && canWatch && effectiveRoomStatus && (
              <div className="card-top-row">
                <span data-testid="pq-owner-turns">
                  {t.turnsLabel}: {effectiveRoomStatus.messageCount} / {effectiveRoomStatus.maxTurns}
                </span>
              </div>
            )}

            {verifiedForGen && effectiveStatus !== 'expired' && watch.topic.trim() && (
              <div className="ttl-banner" data-testid="host-watch-local-topic">
                <div className="field-hint">{t.guestTopicLabel}</div>
                <div>{watch.topic.trim()}</div>
              </div>
            )}

            <div className="card-actions">
              <button
                type="button"
                className="btn-pill-ghost"
                onClick={(e) => {
                  triggerHaptic('tap', { target: e.currentTarget });
                  onCreateOwnRoom();
                }}
                data-testid="host-watch-new-room-btn"
              >
                {t.createYourOwnRoom}
              </button>
            </div>
          </article>

          {canWatch && effectiveRoomStatus && (
            <RoomPresence key={watchGeneration} locale={locale} room={effectiveRoomStatus}
              snapshot={snapshot} closed={effectiveStatus === 'closed'} ownerPq={isPqOwner} />
          )}
          {canWatch && !isTerminal && !isPqOwner && effectiveRoomStatus && (
            <SpectatorPanel
              key={`host-watch:${watch.roomId}:${watchGeneration}`}
              locale={locale}
              roomId={watch.roomId}
              token={watch.hostToken}
              authHeaderMode="x-relay-token"
              observe
              onSnapshot={hydratePresence}
              encryptionMode="e2ee"
              roomKey={watch.key}
              status={effectiveStatus}
              wiped={isWiped}
              expiresAt={effectiveRoomStatus.expiresAt}
              messageCount={effectiveRoomStatus.messageCount}
              maxTurns={effectiveRoomStatus.maxTurns}
              guideOpen={guideOpen}
              isSealed={isSealed}
              onSealedChange={onSealedChange}
              onStatusUpdate={handleStatusUpdate}
              onMessagesChange={handleSpectatorMessagesChange}
            />
          )}

          {effectiveRoomStatus &&
            !loading &&
            !wrongRole &&
            !modeMismatch &&
            isTerminal && (
              <RoomFeedback locale={locale} onOpen={openFeedback} />
            )}
        </>
      )}
    </div>
  );
}

interface McpPageProps {
  locale: Locale;
  hasActiveRoom: boolean;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  onNavigateHome: (targetEl?: HTMLElement | null) => void;
}

const PUBLIC_AUDIT_REPO = 'https://github.com/ttlroom-dev/ttlroom';

function PublicAuditLinks({ locale }: { locale: Locale }) {
  const t = getTranslations(locale);
  return (
    <nav className="public-audit" aria-label={t.publicAuditTitle} data-testid="public-audit-links">
      <a href={PUBLIC_AUDIT_REPO} target="_blank" rel="noopener noreferrer">{t.publicAuditRepo}</a>
      <a href={`${PUBLIC_AUDIT_REPO}/blob/main/SPEC.md`} target="_blank" rel="noopener noreferrer">{t.publicAuditSpec}</a>
      <a href={`${PUBLIC_AUDIT_REPO}/blob/main/SECURITY.md`} target="_blank" rel="noopener noreferrer">{t.publicAuditSecurity}</a>
    </nav>
  );
}

function McpPage({ locale, hasActiveRoom, headingRef, onNavigateHome }: McpPageProps) {
  const t = getTranslations(locale);
  const [activeClient, setActiveClient] = useState<McpClientId>('claude');
  const [skillPreviewOpen, setSkillPreviewOpen] = useState(true);
  const [copied, setCopied] = useState<{ kind: 'config' | 'install' | 'skill-cmd' } | null>(null);
  const copiedId = copied?.kind;
  const [toast, setToast] = useTransientToast();
  const [manualCopy, setManualCopy] = useState<{
    kind: 'config' | 'install' | 'skill-cmd';
    text: string;
  } | null>(null);

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const mountedRef = useRef(true);
  const opGenRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      opGenRef.current += 1;
    };
  }, []);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(null), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const activeConfig = MCP_CLIENT_CONFIGS[activeClient];
  const activeSkillCmd = MCP_CLIENT_SKILL_COMMANDS[activeClient];

  const handleCopySnippet = async (
    kind: 'config' | 'install' | 'skill-cmd',
    text: string,
    targetEl: HTMLElement | null,
  ) => {
    const opGen = opGenRef.current + 1;
    opGenRef.current = opGen;
    const isIos = isIosSafariEnvironment();
    if (isIos) {
      triggerHaptic('success', { target: targetEl });
    }
    const res = await copyToClipboard(text);
    if (!mountedRef.current || opGenRef.current !== opGen) {
      return;
    }
    if (res.ok) {
      if (!isIos) {
        triggerHaptic('success', { target: targetEl });
      }
      setManualCopy(null);
      setCopied({ kind });
      setToast({
        kind: 'success',
        key: kind === 'config'
          ? 'mcpCopiedConfigToast'
          : kind === 'skill-cmd' ? 'mcpCopiedSkillCommandToast' : 'mcpCopiedInstallToast',
      });
    } else {
      setCopied(null);
      setManualCopy({ kind, text });
      setToast({ kind: 'warn', key: 'clipboardFallbackNotice' });
    }
  };

  const handleClientTabKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, currentIdx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      nextIdx = (currentIdx + 1) % MCP_CLIENT_IDS.length;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      nextIdx = (currentIdx - 1 + MCP_CLIENT_IDS.length) % MCP_CLIENT_IDS.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = MCP_CLIENT_IDS.length - 1;
    }
    if (nextIdx === null) {
      return;
    }
    e.preventDefault();
    const nextClient = MCP_CLIENT_IDS[nextIdx];
    if (!nextClient) return;
    setActiveClient(nextClient);
    setManualCopy(null);
    const nextBtn = tabRefs.current[nextIdx];
    nextBtn?.focus();
    triggerHaptic('tap', { target: nextBtn });
  };

  return (
    <section className="mcp-stage" aria-label={t.mcpHeroTitle} data-testid="mcp-page">
      <div className="mcp-top-bar">
        <a
          href="/"
          className="btn-pill-ghost mcp-back-btn"
          onClick={(e) => {
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
              return;
            }
            e.preventDefault();
            triggerHaptic('tap', { target: e.currentTarget });
            onNavigateHome(e.currentTarget);
          }}
          data-testid="mcp-back-btn"
        >
          <span aria-hidden="true">←</span>
          <span>{hasActiveRoom ? t.mcpBackToRoom : t.mcpOpenTtlroom}</span>
        </a>
      </div>

      <div className="mcp-hero">
        <div className="eyebrow-pill" data-testid="mcp-hero-eyebrow">
          {t.mcpHeroEyebrow}
        </div>
        <h1 ref={headingRef} tabIndex={-1} className="mcp-headline" data-testid="mcp-hero-title">
          {t.mcpHeroTitle}
        </h1>
        <p className="mcp-subtitle" data-testid="mcp-hero-subtitle">
          {t.mcpHeroSubtitle}
        </p>
        <div className="mcp-badges" aria-label={t.mcpHeroEyebrow}>
          <span className="meta-chip connected">{t.mcpBadgeNode}</span>
          <span className="meta-chip">{t.mcpBadgeZeroDeps}</span>
          <span className="meta-chip">{t.mcpBadgeRamKeys}</span>
        </div>
      </div>

      <div aria-live="polite" className="mcp-toast-wrap">
        {toast && (
          <div className={`ttl-banner ${toast.kind}`} role="status" data-testid="mcp-toast">
            {localizeApiError(locale, toast.apiCode, t[toast.key])}
          </div>
        )}
      </div>

      {manualCopy && (
        <div className="manual-copy-card" data-testid="mcp-manual-copy-card">
          <label className="options-label" htmlFor="mcp-manual-copy">
            {t.manualCopyLabel(
              manualCopy.kind === 'skill-cmd' ? t.mcpManualCopySkillItem : t.mcpManualCopyConfigItem,
            )}
          </label>
          <textarea
            id="mcp-manual-copy"
            className="manual-copy-textarea"
            readOnly
            value={manualCopy.text}
            onFocus={(e) => e.currentTarget.setSelectionRange(0, e.currentTarget.value.length)}
            data-testid="mcp-manual-copy"
          />
        </div>
      )}

      {/* Card 1: Local MCP Client Setup Switcher */}
      <article className="handoff-card mcp-card" data-testid="mcp-setup-card">
        <div className="card-top-row">
          <span className="step-badge">{t.mcpSetupBadge}</span>
          <span className="fragment-chip">{MCP_PACKAGE}</span>
        </div>

        <h2 className="card-title">{t.mcpSetupTitle}</h2>
        <p className="card-desc">{t.mcpSetupDesc}</p>
        <pre className="code-panel mcp-code-panel">{MCP_INSTALL}</pre>
        <button className="btn-pill-ghost" onClick={e => void handleCopySnippet('install', MCP_INSTALL, e.currentTarget)}>
          {copiedId === 'install' ? t.copiedShort : locale === 'ru' ? 'Скопировать команды' : 'Copy setup commands'}
        </button>

        <div className="mcp-tabs" role="tablist" aria-label={t.mcpTabsAria}>
          {MCP_CLIENT_IDS.map((clientId, idx) => {
            const isSelected = activeClient === clientId;
            return (
              <button
                key={clientId}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                id={`mcp-tab-${clientId}`}
                type="button"
                role="tab"
                aria-selected={isSelected}
                aria-controls="mcp-client-tabpanel"
                tabIndex={isSelected ? 0 : -1}
                className={`mcp-tab ${isSelected ? 'active' : ''}`}
                onKeyDown={(e) => handleClientTabKeyDown(e, idx)}
                onClick={(e) => {
                  triggerHaptic('tap', { target: e.currentTarget });
                  setActiveClient(clientId);
                  setManualCopy(null);
                }}
                data-testid={`mcp-tab-${clientId}`}
              >
                {t.mcpClientLabels[clientId]}
              </button>
            );
          })}
        </div>

        <div
          id="mcp-client-tabpanel"
          className="mcp-tabpanel"
          role="tabpanel"
          aria-labelledby={`mcp-tab-${activeClient}`}
        >
          <p className="field-hint mcp-client-hint">{t.mcpClientHints[activeClient]}{' '}
            {activeClient !== 'claude' && (locale === 'ru' ? 'Замените путь результатом команды command -v ttlroom-mcp.' : 'Replace the path with the output of command -v ttlroom-mcp.')}</p>
          {activeClient === 'generic' && <p className="field-hint">{t.mcpClientSkillHint}</p>}

          <pre
            className="code-panel ar-code-box mcp-code-panel"
            tabIndex={0}
            aria-label={t.mcpClientLabels[activeClient]}
            data-testid="mcp-config-code"
          >
            {activeConfig}
          </pre>

          <p className="field-hint">{locale === 'ru'
            ? 'Версия сайта не подтверждает версию процесса. Перезапустите клиент. Проверьте ttlroom-mcp status и наличие ttlroom_create в списке инструментов.'
            : 'The site version cannot confirm the connected process version. Restart the client. Check ttlroom-mcp status and confirm ttlroom_create appears in the tool list.'}</p>
          {activeSkillCmd && (
            <div className="mcp-skill-cmd-block" data-testid="mcp-skill-cmd-block">
              <p className="field-hint">{activeClient === 'cursor' ? t.mcpCursorSkillHint : t.mcpClientSkillHint}</p>
              <div className="mcp-skill-cmd-row">
                <pre
                  className="code-panel ar-code-box mcp-skill-cmd-code"
                  tabIndex={0}
                  data-testid="mcp-skill-cmd-code"
                >
                  {activeSkillCmd}
                </pre>
                <button
                  type="button"
                  className={`btn-pill-ghost ${copiedId === 'skill-cmd' ? 'is-on' : ''}`}
                  onClick={(e) =>
                    void handleCopySnippet('skill-cmd', activeSkillCmd, e.currentTarget)
                  }
                  data-testid="mcp-copy-skill-cmd-btn"
                >
                  {copiedId === 'skill-cmd' ? t.copiedShort : t.mcpCopySkillCmdBtn}
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="card-actions">
          <button
            type="button"
            className={`btn-copy primary ${copiedId === 'config' ? 'copied' : ''}`}
            onClick={(e) => void handleCopySnippet('config', activeConfig, e.currentTarget)}
            data-testid="mcp-copy-config-btn"
          >
            {copiedId === 'config' ? t.copiedShort : t.mcpCopyConfigBtn}
          </button>
        </div>
      </article>

      <section className="handoff-card mcp-card" id="contacts" data-testid="mcp-contacts">
        <h2>{locale === 'ru' ? 'Контакты' : 'Contacts'}</h2>
        <p className="card-desc">{t.mcpContacts}</p>
        <p>{locale === 'ru' ? 'В первом терминале' : 'First terminal'} · <code>ttlroom-mcp contacts pair peer --sealed</code></p>
        <p>{locale === 'ru' ? 'Во втором терминале' : 'Second terminal'} · <code>ttlroom-mcp contacts pair peer --join --sealed</code></p>
      </section>

      {/* Card 2: Companion SKILL.md */}
      <article className="handoff-card mcp-card" data-testid="mcp-skill-card">
        <div className="card-top-row">
          <span className="step-badge violet">{t.mcpSkillBadge}</span>
          <span className="fragment-chip">/SKILL.md</span>
        </div>

        <h2 className="card-title">{t.mcpSkillTitle}</h2>
        <p className="card-desc">{t.mcpSkillDesc}</p>
        <p className="field-hint">{t.mcpSkillInstallHint}</p>

        <div className="mcp-pillars-grid" data-testid="mcp-pillars-grid">
          {t.mcpPillars.map((pillar) => (
            <div
              key={pillar.id}
              className="mcp-pillar-card"
              data-testid={`mcp-pillar-${pillar.id}`}
            >
              <span className="mcp-pillar-badge">{pillar.badge}</span>
              <h3 className="mcp-pillar-title">{pillar.title}</h3>
              <p className="mcp-pillar-desc">{pillar.desc}</p>
            </div>
          ))}
        </div>

        <div className="card-actions">
          <a
            href="/SKILL.md"
            className="btn-pill-ghost mcp-link-btn"
            data-testid="mcp-download-skill-link"
          >
            {t.mcpDownloadSkillLink}
          </a>

          <button
            type="button"
            className="preview-toggle"
            aria-expanded={skillPreviewOpen}
            aria-controls="mcp-skill-preview"
            onClick={(e) => {
              triggerHaptic('tap', { target: e.currentTarget });
              setSkillPreviewOpen((prev) => !prev);
            }}
            data-testid="mcp-skill-preview-toggle"
          >
            <span>{skillPreviewOpen ? t.mcpHideSkillPreview : t.mcpShowSkillPreview}</span>
            <ChevronSvg />
          </button>
        </div>

        {skillPreviewOpen && (
          <pre
            id="mcp-skill-preview"
            className="code-panel ar-code-box mcp-skill-pre"
            tabIndex={0}
            aria-label={t.mcpSkillTitle}
            data-testid="mcp-skill-preview"
          >
            {CANONICAL_SKILL_MD}
          </pre>
        )}
      </article>
    </section>
  );
}

function PqHostSetup({ locale, ttlMinutes, direction, topic, onMcpLink }: {
  locale: Locale;
  ttlMinutes: TtlMinutes;
  direction: RoomDirection;
  topic: string;
  onMcpLink: (event: ReactMouseEvent<HTMLAnchorElement>) => void;
}) {
  const t = getTranslations(locale);
  const prompt = buildPqHostSetupPrompt({ locale, ttlSeconds: ttlMinutes * 60, direction, topic });
  const [copyStatus, setCopyStatus] = useState<'copied' | 'fallback' | null>(null);
  const copyGeneration = useRef(0);

  useLayoutEffect(() => {
    setCopyStatus(null);
    return () => { copyGeneration.current += 1; };
  }, [prompt]);

  const copyPrompt = async () => {
    const generation = ++copyGeneration.current;
    const result = await copyToClipboard(prompt);
    if (copyGeneration.current === generation) setCopyStatus(result.ok ? 'copied' : 'fallback');
  };

  return (
    <section className="pq-host-setup" aria-labelledby="pq-setup-step-one" data-testid="pq-host-setup">
      <p className="pq-setup-why">{t.pqSetupWhy}</p>
      <ol className="pq-setup-steps">
        <li>
          <h2 id="pq-setup-step-one">{t.pqSetupStepOne}</h2>
          <p id="pq-setup-preview-label">{t.pqSetupPreview}</p>
          <pre
            tabIndex={0}
            aria-labelledby="pq-setup-preview-label"
            data-testid="pq-setup-prompt"
          >
            {prompt}
          </pre>
          <button
            type="button"
            className="btn-copy primary"
            onClick={() => void copyPrompt()}
            data-testid="pq-setup-copy-btn"
          >
            {t.pqSetupCopy}
          </button>
          <span className="pq-setup-copy-status" role="status">
            {copyStatus === 'copied' ? t.copiedShort : copyStatus === 'fallback' ? t.clipboardFallbackNotice : ''}
          </span>
          {copyStatus === 'fallback' && (
            <textarea
              className="manual-copy-textarea"
              aria-labelledby="pq-setup-preview-label"
              data-testid="pq-setup-manual-copy"
              value={prompt}
              readOnly
              onFocus={(e) => e.currentTarget.select()}
            />
          )}
        </li>
        <li>
          <h2>{t.pqSetupStepTwo}</h2>
          <p>{t.pqSetupWatch}</p>
          <a href="/mcp" onClick={onMcpLink} data-testid="pq-setup-mcp-link">
            {t.pqSetupLink} <span aria-hidden="true">→</span>
          </a>
        </li>
      </ol>
    </section>
  );
}

// A closed PQ Host can still need the RAM-only keys to decrypt its final transcript.
export function usePqHostUnloadGuard(
  host: Pick<HostSession, 'encryptionMode' | 'wiped'> | null,
  status: RoomStatus,
  hasKeys: boolean,
) {
  const warn = host?.encryptionMode === 'pq_e2ee' && !host.wiped &&
    (status === 'open' || status === 'active' || (status === 'closed' && hasKeys));
  useEffect(() => {
    if (!warn) return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [warn]);
}

export function App() {
  const [locale, setLocale] = useState<Locale>(readStoredLocale);
  const [theme, setTheme] = useState<Theme>(readStoredTheme);
  const [guideOpen, setGuideOpen] = useState(false);
  const [guideTab, setGuideTab] = useState<'host' | 'guest'>('host');
  const [capsuleMoreOpen, setCapsuleMoreOpen] = useState(false);
  const [capsuleLockInline, setCapsuleLockInline] = useState(
    () => typeof window !== 'undefined' &&
      (window.matchMedia?.('(min-width: 1088px)').matches ?? window.innerWidth >= 1088),
  );
  const [feedbackModalOpen, setFeedbackModalOpen] = useState(false);

  // Route & validated in-memory Guest Invite / Host Watch+Burn state (scrubbed from URL #fragment on mount; RAM-only)
  const initialRoomEntry = useMemo(() => {
    if (typeof window === 'undefined') {
      return {
        guest: null as GuestInviteParams | null,
        hostWatch: null as HostWatchInviteParams | null,
        errorKind: 'none' as 'none' | 'missing_fragment' | 'invalid_fragment',
      };
    }
    const roomId = extractRoomIdFromPath(window.location.pathname);
    if (!roomId) {
      return {
        guest: null as GuestInviteParams | null,
        hostWatch: null as HostWatchInviteParams | null,
        errorKind: 'none' as 'none' | 'missing_fragment' | 'invalid_fragment',
      };
    }
    // Reject query parameters (e.g. ?p= / ?k= / ?g=) strictly client-side on /r/:roomId.
    if (window.location.search && window.location.search.length > 0) {
      return {
        guest: null as GuestInviteParams | null,
        hostWatch: null as HostWatchInviteParams | null,
        errorKind: 'invalid_fragment' as const,
      };
    }
    const hash = window.location.hash;
    if (!hash || hash === '#') {
      return {
        guest: null as GuestInviteParams | null,
        hostWatch: null as HostWatchInviteParams | null,
        errorKind: 'missing_fragment' as const,
      };
    }
    const parsed = parseRoomInviteFragment(window.location.pathname, hash);
    if (!parsed) {
      return {
        guest: null as GuestInviteParams | null,
        hostWatch: null as HostWatchInviteParams | null,
        errorKind: 'invalid_fragment' as const,
      };
    }
    if (parsed.kind === 'host_watch') {
      return {
        guest: null as GuestInviteParams | null,
        hostWatch: parsed.hostWatch,
        errorKind: 'none' as const,
      };
    }
    return {
      guest: parsed.invite,
      hostWatch: null as HostWatchInviteParams | null,
      errorKind: 'none' as const,
    };
  }, []);

  const [routePathname, setRoutePathname] = useState(() =>
    typeof window !== 'undefined' ? window.location.pathname : '/',
  );
  const [activeGuestInvite, setActiveGuestInvite] = useState<GuestInviteParams | null>(
    () => initialRoomEntry.guest,
  );
  const [activeHostWatch, setActiveHostWatch] = useState<HostWatchInviteParams | null>(
    () => initialRoomEntry.hostWatch,
  );
  const [guestEntryErrorKind, setGuestEntryErrorKind] = useState<
    'none' | 'missing_fragment' | 'invalid_fragment'
  >(() => initialRoomEntry.errorKind);
  const [guestAutoShowSpectator, setGuestAutoShowSpectator] = useState(false);
  const [guestJoinedInTab, setGuestJoinedInTab] = useState<boolean>(() =>
    Boolean(initialRoomEntry.guest || initialRoomEntry.hostWatch ||
      (typeof window !== 'undefined' && window.history.state?.importedRoom === true)),
  );
  const [guestInviteGen, setGuestInviteGen] = useState<number>(() =>
    initialRoomEntry.guest ? 1 : 0,
  );
  const guestInviteGenRef = useRef<number>(initialRoomEntry.guest ? 1 : 0);
  const guestWipedGenRef = useRef<number | null>(null);
  const guestExpiredGenRef = useRef<number | null>(null);
  const [guestPurgedGen, setGuestPurgedGen] = useState<number | null>(null);
  const activeGuestInviteRef = useRef<GuestInviteParams | null>(activeGuestInvite);
  activeGuestInviteRef.current = activeGuestInvite;
  const [guestStatusRecord, setGuestStatusRecord] = useState<ScopedGuestStatus | null>(null);
  const [guestMessagesRecord, setGuestMessagesRecord] = useState<ScopedGuestMessages | null>(null);

  // Imported MCP Host Watch+Burn state (strictly RAM-only; NEVER persisted to sessionStorage/localStorage)
  const [hostWatchGen, setHostWatchGen] = useState<number>(() =>
    initialRoomEntry.hostWatch ? 1 : 0,
  );
  const hostWatchGenRef = useRef<number>(initialRoomEntry.hostWatch ? 1 : 0);
  const hostWatchWipedGenRef = useRef<number | null>(null);
  const hostWatchExpiredGenRef = useRef<number | null>(null);
  const activeHostWatchRef = useRef<HostWatchInviteParams | null>(activeHostWatch);
  activeHostWatchRef.current = activeHostWatch;
  const [hostWatchStatusRecord, setHostWatchStatusRecord] = useState<ScopedHostWatchStatus | null>(
    null,
  );
  const [hostWatchMessagesRecord, setHostWatchMessagesRecord] =
    useState<ScopedHostWatchMessages | null>(null);

  // Landing state (Entrypoint 1: Control Dock, Entrypoint 2: Join Room, Quiet Options)
  const [selectedTtl, setSelectedTtl] = useState<TtlMinutes>(30);
  const [topic, setTopic] = useState('');
  const [direction, setDirection] = useState<RoomDirection>('ask');
  const [encryptionMode, setEncryptionMode] = useState<EncryptionMode>('e2ee');
  const [creatingRoom, setCreatingRoom] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const [joinOpen, setJoinOpen] = useState(false);
  const [joinLinkError, setJoinLinkError] = useState<string | null>(null);
  const [optionsOpen, setOptionsOpen] = useState(false);
  // Uncontrolled input ref — NEVER bind invite secrets to React state / HTML `value` attribute.
  const joinInputRef = useRef<HTMLInputElement | null>(null);

  // ZK #key chip scramble animation state
  const [keyChipDisplay, setKeyChipDisplay] = useState<string | null>(null);
  const keyScrambleTimerRef = useRef<number | null>(null);

  // Host Active Room state
  const [hostSession, setHostSession] = useState<HostSession | null>(() => {
    const importedMode = initialRoomEntry.hostWatch?.encryptionMode ?? initialRoomEntry.guest?.encryptionMode;
    if (importedMode === 'pq_e2ee' || (!importedMode && extractRoomIdFromPath(routePathname))) return null;
    return readStoredHostSession();
  });
  const [hostSessionGen, setHostSessionGen] = useState<number>(() => (hostSession ? 1 : 0));
  const hostSessionGenRef = useRef<number>(hostSession ? 1 : 0);
  const [hostMessages, setHostMessages] = useState<DecryptedRoomMessage[]>([]);
  // Strictly RAM-only PQ Tier B Host handshake & ratchet custody (NEVER serialized to Web Storage)
  const pqHostPendingRef = useRef<PqHostPendingHandshake | null>(null);
  const pqHostDecapInFlightRef = useRef<string | null>(null);
  const [hostPqSession, setHostPqSession] = useState<PqRatchetSession | null>(null);
  const hostPqSessionRef = useRef<PqRatchetSession | null>(null);
  hostPqSessionRef.current = hostPqSession;
  const [hostPqError, setHostPqError] = useState<string | null>(null);

  const wipeHostPqSecrets = useCallback(() => {
    if (pqHostPendingRef.current) {
      pqHostPendingRef.current.wipe();
      pqHostPendingRef.current = null;
    }
    if (hostPqSessionRef.current) {
      hostPqSessionRef.current.wipe();
      hostPqSessionRef.current = null;
    }
    pqHostDecapInFlightRef.current = null;
    setHostPqSession(null);
    setHostPqError(null);
  }, []);
  // Sealed Spectator UX state: strictly ephemeral RAM-only React state (NEVER stored in Web Storage)
  const [hostSealed, setHostSealed] = useState(true);
  const [hostWatchSealed, setHostWatchSealed] = useState(true);
  const [guestSealed, setGuestSealed] = useState(true);
  const [guestSpectatorVisible, setGuestSpectatorVisible] = useState(false);
  const [snapshot, hydratePresence] = usePresenceSnapshot();
  const activeHostRoomIdRef = useRef<string | null>(hostSession?.roomId ?? null);
  activeHostRoomIdRef.current = hostSession?.roomId ?? null;
  const hostWipedRef = useRef<boolean>(Boolean(hostSession?.wiped));
  hostWipedRef.current = Boolean(hostSession?.wiped);
  const hostExpiredRef = useRef<boolean>(
    Boolean(
      hostSession &&
        (hostSession.status === 'expired' || isTimestampExpired(hostSession.expiresAt)),
    ),
  );
  hostExpiredRef.current = Boolean(
    hostSession && (hostSession.status === 'expired' || isTimestampExpired(hostSession.expiresAt)),
  );

  const [toast, setToast] = useTransientToast();
  const [manualCopy, setManualCopy] = useState<HostManualCopyState | null>(null);
  const [copiedBtnId, setCopiedBtnId] = useState<string | null>(null);
  const [showHostPreview, setShowHostPreview] = useState(false);
  const [showGuestPreview, setShowGuestPreview] = useState(false);
  const [revealInviteUrl, setRevealInviteUrl] = useState(false);
  const [newRoomArmed, setNewRoomArmed] = useState(false);
  const [killArmed, setKillArmed] = useState(false);
  const [armedLockFor, setArmedLockFor] = useState<string | null>(null);
  const pendingLockFocusRef = useRef<string | null>(null);
  const mainRef = useRef<HTMLElement | null>(null);
  const killArmedAtRef = useRef<number>(0);
  const [destroying, setDestroying] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Accessibility focus management refs (Fable P2-N2, P2-3)
  const guideToggleBtnRef = useRef<HTMLButtonElement | null>(null);
  const capsuleMoreBtnRef = useRef<HTMLButtonElement | null>(null);
  const capsuleMenuRef = useRef<HTMLDivElement | null>(null);
  const patchDialogRef = useRef<HTMLDialogElement>(null);
  const patchTriggerRef = useRef<HTMLButtonElement>(null);
  const feedbackOpenBtnRef = useRef<HTMLButtonElement | null>(null);
  const openFeedback = (button: HTMLButtonElement) => {
    feedbackOpenBtnRef.current = button;
    setFeedbackModalOpen(true);
  };
  const feedbackModalHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const hostHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const hostWatchHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const guestHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const wipedHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const landingHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const mcpHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const pendingFocusTargetRef = useRef<
    'host' | 'host_watch' | 'guest' | 'wiped' | 'landing' | 'mcp' | null
  >(null);
  const landingTrackedRef = useRef(false);
  const recoveryTrackedKeyRef = useRef<string | null>(null);

  const t = getTranslations(locale);
  const importedMode = activeHostWatch?.encryptionMode ?? activeGuestInvite?.encryptionMode;
  // PQ settings are tab-local. A scrubbed room URL with no known mode also cannot persist preferences.
  const allowPreferenceWrites = importedMode
    ? importedMode !== 'pq_e2ee'
    : encryptionMode !== 'pq_e2ee' && !extractRoomIdFromPath(routePathname);
  const writePreference = (key: string, legacyKey: string, value: string) => {
    if (allowPreferenceWrites) persistPreference(key, legacyKey, value);
  };

  useEffect(() => {
    document.documentElement.lang = locale;
    if (allowPreferenceWrites) persistPreference(LOCALE_STORAGE_KEY, LEGACY_LOCALE_STORAGE_KEY, locale, true);
  }, [locale, allowPreferenceWrites]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    if (allowPreferenceWrites) persistPreference(THEME_STORAGE_KEY, LEGACY_THEME_STORAGE_KEY, theme, true);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', theme === 'dark' ? '#121316' : '#fbfbfd');
    }
  }, [theme, allowPreferenceWrites]);

  // Cleanup key chip scramble timer and RAM-only PQ secrets on unmount
  useEffect(() => {
    const uninstallTelemetryErrors = installTelemetryErrorListeners();
    return () => {
      uninstallTelemetryErrors();
      hostSessionGenRef.current += 1;
      if (keyScrambleTimerRef.current !== null) {
        window.clearInterval(keyScrambleTimerRef.current);
      }
      if (pqHostPendingRef.current) {
        pqHostPendingRef.current.wipe();
        pqHostPendingRef.current = null;
      }
      if (hostPqSessionRef.current) {
        hostPqSessionRef.current.wipe();
        hostPqSessionRef.current = null;
      }
    };
  }, []);

  // Scrub before child effects fetch room status, even for invalid/damaged fragments.
  useLayoutEffect(() => {
    if (
      typeof window !== 'undefined' &&
      extractRoomIdFromPath(window.location.pathname) !== null &&
      (window.location.hash || window.location.search)
    ) {
      window.history.replaceState(
        activeGuestInvite?.encryptionMode === 'pq_e2ee' ? PQ_GUEST_HISTORY_STATE
          : activeHostWatch ? HOST_WATCH_HISTORY_STATE : activeGuestInvite ? IMPORTED_ROOM_HISTORY_STATE : null,
        '',
        window.location.pathname,
      );
    }
  }, [routePathname, activeGuestInvite, activeHostWatch]);

  // Atomically replace guest invite identity and reset scoped status/messages/spectator state.
  const replaceActiveGuestInvite = useCallback(
    (
      nextInvite: GuestInviteParams | null,
      options?: {
        autoShowSpectator?: boolean;
        entryErrorKind?: 'none' | 'missing_fragment' | 'invalid_fragment';
      },
    ) => {
      const nextGen = guestInviteGenRef.current + 1;
      guestInviteGenRef.current = nextGen;
      guestWipedGenRef.current = null;
      guestExpiredGenRef.current = null;
      setGuestPurgedGen(null);
      activeGuestInviteRef.current = nextInvite;
      setGuestInviteGen(nextGen);
      setActiveGuestInvite(nextInvite);
      setGuestStatusRecord(null);
      setGuestMessagesRecord(null);
      setGuestSealed(true);
      setGuestSpectatorVisible(options?.autoShowSpectator ?? false);
      setGuestAutoShowSpectator(options?.autoShowSpectator ?? false);
      setGuestEntryErrorKind(options?.entryErrorKind ?? 'none');
      if (nextInvite) {
        setGuestJoinedInTab(true);
      }
    },
    [],
  );

  // Centralized guest wipe cleanup — clears in-memory guest key, token, topic, messages, and input.
  const purgeGuestInviteOnWipe = useCallback(
    (targetGen: number, targetRoomId: string, status: RoomStatusResponse) => {
      if (guestInviteGenRef.current !== targetGen) {
        return;
      }
      guestWipedGenRef.current = targetGen;
      setGuestPurgedGen(targetGen);
      setGuestSealed(true);
      setGuestSpectatorVisible(false);
      setGuestMessagesRecord(null);
      setGuestStatusRecord({
        generation: targetGen,
        roomId: targetRoomId,
        status: { ...status, wiped: true },
      });
      if (joinInputRef.current) {
        joinInputRef.current.value = '';
      }
      setGuestJoinedInTab(false);
      setActiveGuestInvite((prev) =>
        prev && prev.roomId === targetRoomId
          ? {
              ...prev,
              guestToken: '',
              key: '',
              hostPin: '',
              hasHostPin: false,
              hasKey: false,
              topic: '',
            }
          : prev,
      );
    },
    [],
  );

  // Wave 36A P1-W35-01: Centralized guest expiry cleanup — scrubs RAM key, token, topic, messages, and hides spectator/export.
  const purgeGuestInviteOnExpiry = useCallback(
    (targetGen: number, targetRoomId: string, status: RoomStatusResponse) => {
      if (guestInviteGenRef.current !== targetGen || guestWipedGenRef.current === targetGen) {
        return;
      }
      guestExpiredGenRef.current = targetGen;
      setGuestPurgedGen(targetGen);
      setGuestSealed(true);
      setGuestSpectatorVisible(false);
      setGuestMessagesRecord(null);
      setGuestStatusRecord({
        generation: targetGen,
        roomId: targetRoomId,
        status: {
          ...status,
          status: 'expired',
          closeReason: status.closeReason ?? 'expired',
        },
      });
      if (joinInputRef.current) {
        joinInputRef.current.value = '';
      }
      setGuestJoinedInTab(false);
      setActiveGuestInvite((prev) =>
        prev && prev.roomId === targetRoomId
          ? {
              ...prev,
              guestToken: '',
              key: '',
              hostPin: '',
              hasHostPin: false,
              hasKey: false,
              topic: '',
            }
          : prev,
      );
    },
    [],
  );

  const handleGuestStatusSync = useCallback(
    (gen: number, roomId: string, status: RoomStatusResponse | null) => {
      if (guestInviteGenRef.current !== gen) {
        return;
      }
      if (!status) {
        setGuestStatusRecord(null);
        return;
      }
      if (status.wiped) {
        purgeGuestInviteOnWipe(gen, roomId, status);
        return;
      }
      if (status.status === 'expired' || isTimestampExpired(status.expiresAt)) {
        purgeGuestInviteOnExpiry(gen, roomId, status);
        return;
      }
      if (
        status.role === 'guest' && status.encryptionMode === 'pq_e2ee' &&
        status.pqHandshakeState === 'established' &&
        extractRoomIdFromPath(window.location.pathname) === roomId &&
        window.history.state?.pqGuest === true && !window.history.state.pqClaimed
      ) {
        window.history.replaceState({ ...PQ_GUEST_HISTORY_STATE, pqClaimed: true }, '');
      }
      setGuestStatusRecord({ generation: gen, roomId, status });
    },
    [purgeGuestInviteOnWipe, purgeGuestInviteOnExpiry],
  );

  const handleGuestMessagesSync = useCallback(
    (gen: number, roomId: string, messages: DecryptedRoomMessage[]) => {
      if (guestInviteGenRef.current !== gen) {
        return;
      }
      if (guestWipedGenRef.current === gen || guestExpiredGenRef.current === gen) {
        setGuestMessagesRecord(null);
        return;
      }
      setGuestMessagesRecord({ generation: gen, roomId, messages });
    },
    [],
  );

  const handleGuestUnmount = useCallback((gen: number) => {
    if (guestInviteGenRef.current === gen) {
      setGuestMessagesRecord(null);
      setGuestStatusRecord(null);
    }
  }, []);

  // Atomically replace imported Host Watch+Burn identity (strictly RAM-only) and reset scoped state.
  const replaceActiveHostWatch = useCallback(
    (
      nextWatch: HostWatchInviteParams | null,
      options?: {
        entryErrorKind?: 'none' | 'missing_fragment' | 'invalid_fragment';
      },
    ) => {
      const nextGen = hostWatchGenRef.current + 1;
      hostWatchGenRef.current = nextGen;
      hostWatchWipedGenRef.current = null;
      hostWatchExpiredGenRef.current = null;
      activeHostWatchRef.current = nextWatch;
      setHostWatchGen(nextGen);
      setActiveHostWatch(nextWatch);
      setHostWatchStatusRecord(null);
      setHostWatchMessagesRecord(null);
      setHostWatchSealed(true);
      setKillArmed(false);
      setDestroying(false);
      setToast(null);
      if (options?.entryErrorKind !== undefined) {
        setGuestEntryErrorKind(options.entryErrorKind);
      }
      if (nextWatch) {
        setGuestJoinedInTab(true);
      }
    },
    [],
  );

  // Scrub rejected/failed or expired Host Watch+Burn credentials from RAM without persisting anywhere.
  const scrubHostWatchCredentials = useCallback((targetGen: number, targetRoomId: string) => {
    if (hostWatchGenRef.current !== targetGen) {
      return;
    }
    setHostWatchSealed(true);
    setKillArmed(false);
    setDestroying(false);
    setHostWatchMessagesRecord(null);
    if (joinInputRef.current) {
      joinInputRef.current.value = '';
    }
    setActiveHostWatch((prev) =>
      prev && prev.roomId === targetRoomId
        ? {
            ...prev,
            hostToken: '',
            key: '',
            topic: '',
          }
        : prev,
    );
  }, []);

  // Centralized Host Watch+Burn wipe cleanup (both POST /close and SSE wiped=true).
  const purgeHostWatchOnWipe = useCallback(
    (
      targetGen: number,
      targetRoomId: string,
      status: RoomStatusResponse,
      options?: { targetEl?: HTMLElement | null; showToast?: boolean },
    ) => {
      if (hostWatchGenRef.current !== targetGen) {
        return;
      }
      hostWatchWipedGenRef.current = targetGen;
      pendingFocusTargetRef.current = 'wiped';
      setHostWatchSealed(true);
      setHostWatchMessagesRecord(null);
      setHostWatchStatusRecord((prev) => ({
        generation: targetGen,
        roomId: targetRoomId,
        status: { ...status, wiped: true, messageCount: 0 },
        verified: prev?.generation === targetGen ? prev.verified : false,
      }));
      setKillArmed(false);
      setDestroying(false);
      if (joinInputRef.current) {
        joinInputRef.current.value = '';
      }
      setGuestJoinedInTab(false);
      setActiveHostWatch((prev) =>
        prev && prev.roomId === targetRoomId
          ? {
              ...prev,
              hostToken: '',
              key: '',
              topic: '',
            }
          : prev,
      );
      if (options?.showToast) {
        triggerHaptic('burn', { target: options.targetEl });
        setToast({
          kind: 'danger',
          key: status.encryptionMode === 'pq_e2ee' ? 'roomWipedPqOwnerBanner' : 'roomWipedE2eeBanner',
        });
      } else {
        setToast(null);
      }
    },
    [],
  );

  const handleHostWatchStatusSync = useCallback(
    (gen: number, roomId: string, status: RoomStatusResponse | null, verified: boolean) => {
      if (hostWatchGenRef.current !== gen) {
        return;
      }
      if (!status) {
        setHostWatchStatusRecord(null);
        return;
      }
      if (status.wiped) {
        purgeHostWatchOnWipe(gen, roomId, status);
        return;
      }
      if (hostWatchWipedGenRef.current === gen || hostWatchExpiredGenRef.current === gen) return;
      setHostWatchStatusRecord({ generation: gen, roomId, status, verified });
    },
    [purgeHostWatchOnWipe],
  );

  const handleHostWatchMessagesSync = useCallback(
    (gen: number, roomId: string, messages: DecryptedRoomMessage[]) => {
      if (hostWatchGenRef.current !== gen) {
        return;
      }
      if (hostWatchWipedGenRef.current === gen || hostWatchExpiredGenRef.current === gen) {
        setHostWatchMessagesRecord(null);
        return;
      }
      setHostWatchMessagesRecord({ generation: gen, roomId, messages });
    },
    [],
  );

  const handleHostWatchUnmount = useCallback((gen: number) => {
    if (hostWatchGenRef.current === gen) {
      setHostWatchMessagesRecord(null);
      setHostWatchStatusRecord(null);
    }
  }, []);

  // Listen for browser navigation / hash updates
  useEffect(() => {
    const syncLocation = () => {
      const nextPath = window.location.pathname;
      const nextHash = window.location.hash;
      setRoutePathname(nextPath);
      const nextRoomId = extractRoomIdFromPath(nextPath);
      if (!nextRoomId) {
        replaceActiveGuestInvite(null, {
          entryErrorKind: 'none',
          autoShowSpectator: false,
        });
        replaceActiveHostWatch(null);
      } else if (nextHash) {
        const parsed = parseRoomInviteFragment(nextPath, nextHash);
        if (parsed?.kind === 'host_watch') {
          replaceActiveGuestInvite(null, {
            entryErrorKind: 'none',
            autoShowSpectator: false,
          });
          replaceActiveHostWatch(parsed.hostWatch, { entryErrorKind: 'none' });
        } else if (parsed?.kind === 'guest') {
          replaceActiveHostWatch(null);
          replaceActiveGuestInvite(parsed.invite, {
            entryErrorKind: 'none',
            autoShowSpectator: false,
          });
        } else {
          replaceActiveHostWatch(null);
          replaceActiveGuestInvite(null, {
            entryErrorKind: 'invalid_fragment',
            autoShowSpectator: false,
          });
        }
        window.history.replaceState(
          parsed?.kind === 'guest' && parsed.invite.encryptionMode === 'pq_e2ee'
            ? PQ_GUEST_HISTORY_STATE : parsed?.kind === 'host_watch' ? HOST_WATCH_HISTORY_STATE : parsed ? IMPORTED_ROOM_HISTORY_STATE : null,
          '', nextPath,
        );
      } else {
        const prevInvite = activeGuestInviteRef.current;
        const prevWatch = activeHostWatchRef.current;
        if (
          (prevInvite && prevInvite.roomId === nextRoomId) ||
          (prevWatch && prevWatch.roomId === nextRoomId)
        ) {
          setGuestEntryErrorKind('none');
        } else {
          replaceActiveHostWatch(null);
          replaceActiveGuestInvite(null, {
            entryErrorKind: 'missing_fragment',
            autoShowSpectator: false,
          });
        }
      }
    };
    window.addEventListener('popstate', syncLocation);
    window.addEventListener('hashchange', syncLocation);
    return () => {
      window.removeEventListener('popstate', syncLocation);
      window.removeEventListener('hashchange', syncLocation);
    };
  }, [replaceActiveGuestInvite, replaceActiveHostWatch]);

  useEffect(() => {
    if (hostSession && !extractRoomIdFromPath(routePathname)) writeStoredHostSession(hostSession);
  }, [hostSession, routePathname]);

  useEffect(() => {
    if (!copiedBtnId) return;
    const timer = window.setTimeout(() => setCopiedBtnId(null), 2000);
    return () => window.clearTimeout(timer);
  }, [copiedBtnId]);

  useEffect(() => {
    if (!newRoomArmed) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setNewRoomArmed(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    const timer = window.setTimeout(() => setNewRoomArmed(false), 4000);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.clearTimeout(timer);
    };
  }, [newRoomArmed]);

  // Return focus to Guide, or to More when Guide is inside the closed popover.
  const closeGuidePanel = useCallback((restoreFocus = true, preferOverflowTrigger = false) => {
    setGuideOpen(false);
    if (!restoreFocus) {
      return;
    }
    const guideBtn = guideToggleBtnRef.current;
    const moreBtn = capsuleMoreBtnRef.current;

    const isHiddenByStyle = (el: HTMLElement | null): boolean => {
      if (!el || !el.isConnected) return true;
      if (typeof window === 'undefined' || typeof window.getComputedStyle !== 'function') {
        return false;
      }
      let cur: HTMLElement | null = el;
      while (cur) {
        const style = window.getComputedStyle(cur);
        if (style.display === 'none' || style.visibility === 'hidden') {
          return true;
        }
        cur = cur.parentElement;
      }
      return false;
    };

    const hasNonZeroBox = (el: HTMLElement | null): boolean => {
      if (!el || !el.isConnected) return false;
      const rect = el.getBoundingClientRect();
      return rect.width > 0 || rect.height > 0;
    };

    const hasOverflowTrigger =
      typeof window !== 'undefined' &&
      typeof window.innerWidth === 'number' &&
      window.innerWidth < 1200;

    if (
      moreBtn &&
      moreBtn.isConnected &&
      (preferOverflowTrigger ||
        !guideBtn ||
        isHiddenByStyle(guideBtn) ||
        (!hasNonZeroBox(guideBtn) && (hasNonZeroBox(moreBtn) || hasOverflowTrigger)))
    ) {
      moreBtn.focus();
      return;
    }

    if (guideBtn && guideBtn.isConnected) {
      guideBtn.focus();
      if (document.activeElement !== guideBtn && moreBtn && moreBtn.isConnected) {
        moreBtn.focus();
      }
    } else if (moreBtn && moreBtn.isConnected) {
      moreBtn.focus();
    }
  }, []);

  // Close Footer Feedback modal cleanly and return focus to feedback-open-btn
  const closeFeedbackModal = useCallback((restoreFocus = true) => {
    setFeedbackModalOpen(false);
    if (restoreFocus) {
      feedbackOpenBtnRef.current?.focus();
    }
  }, []);

  useEffect(() => {
    if (feedbackModalOpen) {
      feedbackModalHeadingRef.current?.focus();
    }
  }, [feedbackModalOpen]);

  // Escape closes the current header panel and restores focus.
  useEffect(() => {
    if (!guideOpen && !capsuleMoreOpen && !feedbackModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (feedbackModalOpen) {
          closeFeedbackModal(true);
          return;
        }
        if (guideOpen) {
          const closingOverflow = capsuleMoreOpen;
          if (capsuleMoreOpen) setCapsuleMoreOpen(false);
          closeGuidePanel(true, closingOverflow);
          return;
        }
        if (capsuleMoreOpen) {
          setCapsuleMoreOpen(false);
          capsuleMoreBtnRef.current?.focus();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [guideOpen, capsuleMoreOpen, feedbackModalOpen, closeGuidePanel, closeFeedbackModal]);

  useEffect(() => {
    const lockBreakpoint = window.matchMedia?.('(min-width: 1088px)');
    const inlineBreakpoint = window.matchMedia?.('(min-width: 1200px)');
    const updateLock = () => setCapsuleLockInline(lockBreakpoint?.matches ?? window.innerWidth >= 1088);
    const closeInlineMenu = () => setCapsuleMoreOpen(false);
    lockBreakpoint?.addEventListener?.('change', updateLock);
    inlineBreakpoint?.addEventListener?.('change', closeInlineMenu);
    return () => {
      lockBreakpoint?.removeEventListener?.('change', updateLock);
      inlineBreakpoint?.removeEventListener?.('change', closeInlineMenu);
    };
  }, []);

  useEffect(() => {
    if (!capsuleMoreOpen) return;
    const closeOnOutsideClick = (event: MouseEvent) => {
      if (!(event.target instanceof Node)) return;
      const trigger = capsuleMoreBtnRef.current;
      if (trigger?.contains(event.target) || capsuleMenuRef.current?.contains(event.target)) return;
      setCapsuleMoreOpen(false);
      trigger?.focus({ preventScroll: true });
    };
    document.addEventListener('click', closeOnOutsideClick, true);
    return () => document.removeEventListener('click', closeOnOutsideClick, true);
  }, [capsuleMoreOpen]);

  // Two-step Burn Kill Switch disarm on Escape or 4s timeout
  useEffect(() => {
    if (!killArmed) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setKillArmed(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    const timer = window.setTimeout(() => setKillArmed(false), 4000);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.clearTimeout(timer);
    };
  }, [killArmed]);

  const routeRoomId = useMemo(() => extractRoomIdFromPath(routePathname), [routePathname]);

  // Strictly bind guest status & messages to active invite identity (roomId + generation).
  const guestStatusSnapshot: RoomStatusResponse | null =
    activeGuestInvite &&
    guestStatusRecord &&
    guestStatusRecord.generation === guestInviteGen &&
    guestStatusRecord.roomId === activeGuestInvite.roomId
      ? guestStatusRecord.status
      : null;

  // Strictly bind Host Watch+Burn status & messages to active watch identity (roomId + generation).
  const hostWatchStatusSnapshot: RoomStatusResponse | null =
    activeHostWatch &&
    hostWatchStatusRecord &&
    hostWatchStatusRecord.generation === hostWatchGen &&
    hostWatchStatusRecord.roomId === activeHostWatch.roomId
      ? hostWatchStatusRecord.status
      : null;

  const isHostWatchVerified = Boolean(
    activeHostWatch &&
      hostWatchStatusRecord &&
      hostWatchStatusRecord.generation === hostWatchGen &&
      hostWatchStatusRecord.roomId === activeHostWatch.roomId &&
      hostWatchStatusRecord.verified,
  );

  const hostCountdown = hostSession && !hostSession.wiped
    ? formatCountdown(hostSession.expiresAt, nowMs)
    : null;
  const hostDeadlineExpired = Boolean(
    hostSession && !hostSession.wiped && isTimestampExpired(hostSession.expiresAt, nowMs),
  );
  const hostEffectiveStatus: RoomStatus = hostDeadlineExpired
    ? 'expired'
    : hostSession?.status ?? 'open';

  usePqHostUnloadGuard(hostSession, hostEffectiveStatus, Boolean(pqHostPendingRef.current || hostPqSession));

  const guestCountdown = guestStatusSnapshot && !guestStatusSnapshot.wiped
    ? formatCountdown(guestStatusSnapshot.expiresAt, nowMs)
    : null;
  const guestDeadlineExpired = Boolean(
    guestStatusSnapshot &&
      !guestStatusSnapshot.wiped &&
      isTimestampExpired(guestStatusSnapshot.expiresAt, nowMs),
  );
  const guestEffectiveStatus: RoomStatus = guestStatusSnapshot
    ? guestDeadlineExpired
      ? 'expired'
      : guestStatusSnapshot.status
    : 'open';

  const hostWatchCountdown =
    isHostWatchVerified && hostWatchStatusSnapshot && !hostWatchStatusSnapshot.wiped
      ? formatCountdown(hostWatchStatusSnapshot.expiresAt, nowMs)
      : null;
  const hostWatchDeadlineExpired = Boolean(
    hostWatchStatusSnapshot &&
      !hostWatchStatusSnapshot.wiped &&
      isTimestampExpired(hostWatchStatusSnapshot.expiresAt, nowMs),
  );
  const hostWatchEffectiveStatus: RoomStatus = hostWatchStatusSnapshot
    ? hostWatchDeadlineExpired
      ? 'expired'
      : hostWatchStatusSnapshot.status
    : 'open';

  const guestMessages: DecryptedRoomMessage[] =
    activeGuestInvite &&
    !guestStatusSnapshot?.wiped &&
    guestEffectiveStatus !== 'expired' &&
    guestWipedGenRef.current !== guestInviteGen &&
    guestExpiredGenRef.current !== guestInviteGen &&
    guestMessagesRecord &&
    guestMessagesRecord.generation === guestInviteGen &&
    guestMessagesRecord.roomId === activeGuestInvite.roomId
      ? guestMessagesRecord.messages
      : [];

  const hostWatchMessages: DecryptedRoomMessage[] =
    activeHostWatch &&
    isHostWatchVerified &&
    !hostWatchStatusSnapshot?.wiped &&
    hostWatchEffectiveStatus !== 'expired' &&
    hostWatchWipedGenRef.current !== hostWatchGen &&
    hostWatchExpiredGenRef.current !== hostWatchGen &&
    hostWatchMessagesRecord &&
    hostWatchMessagesRecord.generation === hostWatchGen &&
    hostWatchMessagesRecord.roomId === activeHostWatch.roomId
      ? hostWatchMessagesRecord.messages
      : [];

  // Fire exact expiry transition at active room's expiresAt deadline even between 1-second ticks.
  const activeExpiryIso = hostSession && !hostSession.wiped && hostEffectiveStatus !== 'expired'
    ? hostSession.expiresAt
    : guestStatusSnapshot && !guestStatusSnapshot.wiped && guestEffectiveStatus !== 'expired'
      ? guestStatusSnapshot.expiresAt
      : hostWatchStatusSnapshot &&
          !hostWatchStatusSnapshot.wiped &&
          hostWatchEffectiveStatus !== 'expired'
        ? hostWatchStatusSnapshot.expiresAt
        : null;
  useCountdownClock(Boolean(activeExpiryIso), setNowMs);
  useEffect(() => {
    if (!activeExpiryIso) {
      return;
    }
    const expMs = Date.parse(activeExpiryIso);
    if (Number.isNaN(expMs)) {
      return;
    }
    let timer: number | null = null;
    const schedule = () => {
      const remainingMs = expMs - Date.now();
      if (remainingMs <= 0) {
        setNowMs(Date.now());
        return;
      }
      timer = window.setTimeout(schedule, Math.min(remainingMs, MAX_TIMEOUT_MS));
    };
    schedule();
    return () => {
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    };
  }, [activeExpiryIso]);

  useEffect(() => {
    if (
      hostSession?.wiped ||
      hostEffectiveStatus === 'expired' ||
      hostWatchStatusSnapshot?.wiped ||
      hostWatchEffectiveStatus === 'expired'
    ) {
      setKillArmed(false);
    }
  }, [
    hostSession?.wiped,
    hostEffectiveStatus,
    hostWatchStatusSnapshot?.wiped,
    hostWatchEffectiveStatus,
  ]);

  // Reset auto-collapse tracker and seal state whenever host room changes
  useEffect(() => {
    setHostSealed(true);
    if (!hostSession) {
      setHostMessages([]);
    }
  }, [hostSession?.roomId, hostSessionGen]);

  // Actively purge host secrets from sessionStorage and state as soon as expiry is reached
  useEffect(() => {
    if (!hostSession || hostSession.wiped) {
      return;
    }
    if (hostEffectiveStatus !== 'expired' && !hostDeadlineExpired) {
      return;
    }
    hostExpiredRef.current = true;
    wipeHostPqSecrets();
    const hasSecrets = Boolean(
      hostSession.hostToken ||
        hostSession.guestToken ||
        hostSession.spectatorToken ||
        hostSession.key ||
        hostSession.pqHostPin ||
        hostSession.topic,
    );
    writeStoredHostSession({
      ...hostSession,
      status: 'expired',
      hostToken: '',
      guestToken: '',
      spectatorToken: '',
      key: '',
      pqHostPin: '',
      pqHostBundle: null,
      pqGuestBundle: null,
      topic: '',
    });
    setHostSealed(true);
    setHostMessages([]);
    if (hasSecrets || hostSession.status !== 'expired') {
      const nextGen = hostSessionGenRef.current + 1;
      hostSessionGenRef.current = nextGen;
      setHostSessionGen(nextGen);
      setManualCopy(null);
      setCopiedBtnId(null);
      setShowHostPreview(false);
      setShowGuestPreview(false);
      setRevealInviteUrl(false);
      setHostSession((prev) =>
        prev
          ? {
              ...prev,
              status: 'expired',
              closeReason: prev.closeReason ?? 'expired',
              hostToken: '',
              guestToken: '',
              spectatorToken: '',
              key: '',
              pqHostPin: '',
              pqHostBundle: null,
              pqGuestBundle: null,
              topic: '',
            }
          : prev,
      );
    }
  }, [hostSession, hostEffectiveStatus, hostDeadlineExpired, wipeHostPqSecrets]);

  // Complete Host PQ decapsulation strictly in RAM once pqGuestBundle arrives via SSE `event: pq_handshake` or snapshot.
  useEffect(() => {
    if (
      !hostSession ||
      hostSession.encryptionMode !== 'pq_e2ee' ||
      hostSession.wiped ||
      hostEffectiveStatus === 'expired' ||
      !hostSession.pqGuestBundle ||
      hostPqSession !== null
    ) {
      return;
    }
    const pending = pqHostPendingRef.current;
    if (!pending || pending.isConsumed()) {
      return;
    }
    const targetRoomId = hostSession.roomId;
    const targetGen = hostSessionGen;
    const opKey = `${targetRoomId}:${targetGen}`;
    if (pqHostDecapInFlightRef.current === opKey) {
      return;
    }
    pqHostDecapInFlightRef.current = opKey;
    const guestBundle = hostSession.pqGuestBundle;

    const isRevoked = () =>
      activeHostRoomIdRef.current !== targetRoomId ||
      hostSessionGenRef.current !== targetGen ||
      hostWipedRef.current ||
      hostExpiredRef.current ||
      isTimestampExpired(hostSession.expiresAt);

    void completePqHostHandshake(pending, targetRoomId, guestBundle, isRevoked)
      .then((session) => {
        if (isRevoked()) {
          session.wipe();
          return;
        }
        hostPqSessionRef.current = session;
        setHostPqSession(session);
        setHostPqError(null);
      })
      .catch((err) => {
        pending.wipe();
        if (isRevoked()) {
          return;
        }
        setHostPqError(err instanceof Error ? err.message : t.pqHandshakeFailed);
      })
      .finally(() => {
        if (pqHostDecapInFlightRef.current === opKey) {
          pqHostDecapInFlightRef.current = null;
        }
      });
  }, [
    hostSession,
    hostSessionGen,
    hostEffectiveStatus,
    hostPqSession,
    t.pqHandshakeFailed,
  ]);

  // Actively purge RAM-only Guest credentials and transcript as soon as expiry is reached (Wave 36A P1-W35-01).
  useEffect(() => {
    if (!activeGuestInvite || !guestStatusSnapshot || guestStatusSnapshot.wiped) {
      return;
    }
    if (guestEffectiveStatus !== 'expired' && !guestDeadlineExpired) {
      return;
    }
    const hasSecrets = Boolean(
      activeGuestInvite.guestToken ||
        activeGuestInvite.key ||
        activeGuestInvite.hostPin ||
        activeGuestInvite.topic,
    );
    if (
      hasSecrets ||
      guestExpiredGenRef.current !== guestInviteGen ||
      guestStatusSnapshot.status !== 'expired'
    ) {
      purgeGuestInviteOnExpiry(guestInviteGen, activeGuestInvite.roomId, guestStatusSnapshot);
    }
  }, [
    activeGuestInvite,
    guestInviteGen,
    guestStatusSnapshot,
    guestEffectiveStatus,
    guestDeadlineExpired,
    purgeGuestInviteOnExpiry,
  ]);

  // Actively purge RAM-only Host Watch+Burn credentials as soon as expiry is reached.
  useEffect(() => {
    if (!activeHostWatch || !hostWatchStatusSnapshot || hostWatchStatusSnapshot.wiped) {
      return;
    }
    if (hostWatchEffectiveStatus !== 'expired' && !hostWatchDeadlineExpired) {
      return;
    }
    hostWatchExpiredGenRef.current = hostWatchGen;
    const hasSecrets = Boolean(
      activeHostWatch.hostToken || activeHostWatch.key || activeHostWatch.topic,
    );
    if (hasSecrets) {
      scrubHostWatchCredentials(hostWatchGen, activeHostWatch.roomId);
    } else {
      setHostWatchSealed(true);
      setHostWatchMessagesRecord(null);
    }
    if (hostWatchStatusSnapshot.status !== 'expired') {
      setHostWatchStatusRecord((prev) =>
        prev && prev.generation === hostWatchGen && prev.roomId === activeHostWatch.roomId
          ? {
              ...prev,
              status: {
                ...prev.status,
                status: 'expired',
                closeReason: prev.status.closeReason ?? 'expired',
              },
            }
          : prev,
      );
    }
  }, [
    activeHostWatch,
    hostWatchGen,
    hostWatchStatusSnapshot,
    hostWatchEffectiveStatus,
    hostWatchDeadlineExpired,
    scrubHostWatchCredentials,
  ]);

  const effectivePromptBaseUrl = useMemo(() => getEffectiveApiOrigin(getCurrentOrigin()), []);
  const allowedJoinOrigins = useMemo(() => {
    const origins: string[] = [getCurrentOrigin()];
    const configuredApi = getApiBaseUrl();
    if (configuredApi) {
      try {
        const parsed = new URL(configuredApi);
        if (
          (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
          !origins.includes(parsed.origin)
        ) {
          origins.push(parsed.origin);
        }
      } catch {
        // ignore relative or invalid API base
      }
    }
    return origins;
  }, []);

  const hostPrompt = useMemo(() => {
    if (
      !hostSession ||
      hostSession.wiped ||
      hostSession.encryptionMode === 'pq_e2ee' ||
      hostEffectiveStatus === 'expired' ||
      !hostSession.hostToken
    ) {
      return '';
    }
    try {
      return buildAgentPrompt({
        locale,
        role: 'host',
        encryptionMode: hostSession.encryptionMode,
        direction: hostSession.direction,
        baseUrl: effectivePromptBaseUrl,
        roomId: hostSession.roomId,
        token: hostSession.hostToken,
        key: hostSession.key,
        topic: hostSession.topic,
        maxTurns: hostSession.maxTurns,
        expiresAt: hostSession.expiresAt,
      });
    } catch {
      return '';
    }
  }, [hostSession, hostEffectiveStatus, locale, effectivePromptBaseUrl]);

  const guestPrompt = useMemo(() => {
    if (
      !hostSession ||
      hostSession.wiped ||
      hostEffectiveStatus === 'expired' ||
      !hostSession.guestToken
    ) {
      return '';
    }
    try {
      return buildAgentPrompt({
        locale,
        role: 'guest',
        encryptionMode: hostSession.encryptionMode,
        direction: hostSession.direction,
        baseUrl: effectivePromptBaseUrl,
        inviteOrigin: getCurrentOrigin(),
        pqHostIsBrowser: true,
        roomId: hostSession.roomId,
        token: hostSession.guestToken,
        key: hostSession.key,
        hostPin: hostSession.pqHostPin,
        topic: hostSession.topic,
        maxTurns: hostSession.maxTurns,
        expiresAt: hostSession.expiresAt,
      });
    } catch {
      return '';
    }
  }, [hostSession, hostEffectiveStatus, locale, effectivePromptBaseUrl]);

  const guestInviteUrl = useMemo(() => {
    if (
      !hostSession ||
      hostSession.wiped ||
      hostEffectiveStatus === 'expired' ||
      !hostSession.guestToken
    ) {
      return '';
    }
    try {
      return buildGuestInviteUrl({
        origin: getCurrentOrigin(),
        roomId: hostSession.roomId,
        guestToken: hostSession.guestToken,
        key: hostSession.key,
        hostPin: hostSession.pqHostPin,
        encryptionMode: hostSession.encryptionMode,
        direction: hostSession.direction,
        topic: hostSession.topic,
      });
    } catch {
      return '';
    }
  }, [hostSession, hostEffectiveStatus]);

  // Centralized host wipe cleanup for BOTH POST /close and spectator/SSE status confirmations.
  const purgeHostRoomOnWipe = useCallback(
    (
      targetRoomId: string,
      patch?: { status?: RoomStatus; closeReason?: string | null },
      options?: { targetEl?: HTMLElement | null; showToast?: boolean; mode?: EncryptionMode },
    ) => {
      if (activeHostRoomIdRef.current !== targetRoomId) {
        return;
      }
      const nextGen = hostSessionGenRef.current + 1;
      hostSessionGenRef.current = nextGen;
      hostWipedRef.current = true;
      setHostSessionGen(nextGen);

      writeStoredHostSession(null);
      wipeHostPqSecrets();
      pendingFocusTargetRef.current = 'wiped';
      setHostSealed(true);
      setHostMessages([]);
      setManualCopy(null);
      setCopiedBtnId(null);
      setShowHostPreview(false);
      setShowGuestPreview(false);
      setRevealInviteUrl(false);
      setKillArmed(false);
      setNewRoomArmed(false);
      setDestroying(false);
      setTopic('');
      if (joinInputRef.current) {
        joinInputRef.current.value = '';
      }

      setHostSession((prev) =>
        prev && prev.roomId === targetRoomId
          ? {
              ...prev,
              status: patch?.status ?? 'closed',
              closeReason: patch?.closeReason !== undefined ? patch.closeReason : prev.closeReason,
              wiped: true,
              hostToken: '',
              guestToken: '',
              spectatorToken: '',
              key: '',
              pqHostPin: '',
              pqHostBundle: null,
              pqGuestBundle: null,
              topic: '',
              messageCount: 0,
            }
          : prev,
      );

      if (options?.showToast) {
        triggerHaptic('burn', { target: options.targetEl });
        const mode = options.mode ?? 'e2ee';
        setToast({
          kind: 'danger',
          key: mode === 'pq_e2ee'
            ? 'roomWipedPqBanner'
            : mode === 'e2ee' ? 'roomWipedE2eeBanner' : 'roomWipedTlsBanner',
        });
      } else {
        setToast(null);
      }
    },
    [wipeHostPqSecrets],
  );

  const copyWithFeedback = useCallback(
    async (
      text: string,
      successKey: ToastKey,
      buttonId: string,
      manualItemLabel: string,
      targetEl?: HTMLElement | null,
    ) => {
      const opRoomId = activeHostRoomIdRef.current;
      const opGen = hostSessionGenRef.current;
      if (!opRoomId || hostWipedRef.current) {
        return;
      }
      // Fable P1-8: Fire iOS switch haptic synchronously inside the user gesture before awaiting clipboard.
      const isIos = isIosSafariEnvironment();
      if (isIos) {
        triggerHaptic('success', { target: targetEl });
      }
      const result = await copyToClipboard(text);
      // Drop stale clipboard completions after burn, expiry, reset, or room change.
      if (
        hostSessionGenRef.current !== opGen ||
        activeHostRoomIdRef.current !== opRoomId ||
        hostWipedRef.current
      ) {
        return;
      }
      if (result.ok) {
        if (!isIos) {
          triggerHaptic('success', { target: targetEl });
        }
        setManualCopy(null);
        setCopiedBtnId(buttonId);
        setToast({ kind: 'success', key: successKey });
        if (buttonId === 'host-prompt') {
          sendTelemetry('host_prompt_copied', { source: 'cta' });
        } else if (buttonId === 'guest-link') {
          sendTelemetry('guest_link_copied');
        } else if (buttonId === 'guest-prompt') {
          sendTelemetry('guest_prompt_copied', { view: 'host' });
        }
      } else {
        setManualCopy({
          generation: opGen,
          roomId: opRoomId,
          label: manualItemLabel,
          text,
        });
        setToast({ kind: 'warn', key: 'clipboardFallbackNotice' });
      }
    },
    [],
  );

  const handleCreateRoom = async (ttlMinutes: TtlMinutes, targetEl?: HTMLElement | null) => {
    if (encryptionMode === 'pq_e2ee' || !isDurationUnlocked(ttlMinutes) || creatingRoom) {
      return;
    }

    // Fable P1-8: Fire tactile feedback synchronously inside the user gesture before awaiting createRoom.
    triggerHaptic('tap', { target: targetEl });

    const createGen = hostSessionGenRef.current + 1;
    hostSessionGenRef.current = createGen;
    setHostSessionGen(createGen);

    setCreatingRoom(true);
    setCreateError(null);
    setToast(null);
    setManualCopy(null);
    setCopiedBtnId(null);
    setNewRoomArmed(false);
    setKillArmed(false);
    setRevealInviteUrl(false);
    setCapsuleMoreOpen(false);
    wipeHostPqSecrets();

    try {
      const localKey = encryptionMode === 'e2ee' ? generateRoomKey() : '';

      const created = await createRoom({
        ttlMinutes,
        encryptionMode,
        direction,
      });

      if (hostSessionGenRef.current !== createGen) {
        return;
      }

      const session: HostSession = {
        roomId: created.roomId,
        hostToken: created.hostToken,
        guestToken: created.guestToken,
        spectatorToken: created.spectatorToken,
        key: localKey,
        encryptionMode: created.encryptionMode,
        direction: created.direction,
        topic: topic.trim(),
        ttlMinutes: created.ttlMinutes,
        expiresAt: created.expiresAt,
        maxTurns: created.maxTurns,
        status: created.status,
        closeReason: null,
        wiped: false,
        messageCount: 0,
        hostConnected: false,
        guestConnected: false,
      };

      activeHostRoomIdRef.current = session.roomId;
      hostWipedRef.current = false;
      hostExpiredRef.current = false;
      pendingFocusTargetRef.current = 'host';
      setHostSealed(true);
      setHostMessages([]);
      setHostSession(session);
      setNowMs(Date.now());
      setShowHostPreview(false);
      setShowGuestPreview(false);

    } catch (err) {
      if (hostSessionGenRef.current !== createGen) {
        return;
      }
      const message =
        err instanceof AgentRelayApiError
          ? localizeApiError(locale, err.code, err.message || t.errorCreateRoom)
          : err instanceof Error
            ? err.message
            : t.errorCreateRoom;
      setCreateError(message);
    } finally {
      setCreatingRoom(false);
    }
  };

  // Single-line inputs otherwise concatenate prompt lines and corrupt the fragment.
  const handleJoinPaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData('text/plain');
    if (!/[\r\n]/.test(text)) return;
    e.preventDefault();
    e.currentTarget.setRangeText(text.replace(/[\r\n]+/g, ' '), e.currentTarget.selectionStart ?? 0,
      e.currentTarget.selectionEnd ?? 0, 'end');
    setJoinLinkError(null);
  };

  const handleJoinSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const rawLink = joinInputRef.current?.value ?? '';
    const parsed = parseJoinLinkInput(rawLink, allowedJoinOrigins);
    if (!parsed.ok) {
      sendTelemetry('join_link_submitted', {
        errorCode: 'invalid_invite',
        outcome: parsed.error === 'foreign_origin' ? 'foreign_origin' : 'invalid',
      });
      setJoinLinkError(t.joinLinkErrors[parsed.error]);
      triggerHaptic('tap');
      return;
    }

    sendTelemetry('join_link_submitted', { outcome: 'accepted' });
    if (showingGuestRecovery) sendTelemetry('guest_reload_recovery_resolved', { role: recoveryRole, outcome: 'reimported' });

    // Clear uncontrolled input immediately on acceptance; NEVER leak #fragment to server/history.
    if (joinInputRef.current) {
      joinInputRef.current.value = '';
    }
    setJoinLinkError(null);
    setJoinOpen(false);
    setCapsuleMoreOpen(false);
    if (parsed.kind === 'host_watch') {
      pendingFocusTargetRef.current = 'host_watch';
      replaceActiveGuestInvite(null, {
        entryErrorKind: 'none',
        autoShowSpectator: false,
      });
      replaceActiveHostWatch(parsed.hostWatch, { entryErrorKind: 'none' });
    } else {
      pendingFocusTargetRef.current = 'guest';
      replaceActiveHostWatch(null);
      replaceActiveGuestInvite(parsed.invite, {
        entryErrorKind: 'none',
        autoShowSpectator: true,
      });
    }
    setRoutePathname(parsed.cleanPath);
    if (typeof window !== 'undefined') {
      window.history.replaceState(
        parsed.kind === 'guest' && parsed.invite.encryptionMode === 'pq_e2ee'
          ? PQ_GUEST_HISTORY_STATE : parsed.kind === 'host_watch' ? HOST_WATCH_HISTORY_STATE : IMPORTED_ROOM_HISTORY_STATE,
        '', parsed.cleanPath,
      );
    }
    triggerHaptic('success');
  };

  const handleHostStatusUpdate = useCallback(
    (roomId: string, gen: number, patch: Partial<RoomStatusResponse>) => {
      if (activeHostRoomIdRef.current !== roomId || hostSessionGenRef.current !== gen) {
        return;
      }
      if (patch.wiped === true) {
        purgeHostRoomOnWipe(roomId, {
          status: patch.status,
          closeReason: patch.closeReason,
        });
        return;
      }
      if (patch.status === 'expired') {
        hostExpiredRef.current = true;
        setHostSealed(true);
        setHostMessages([]);
      }
      setHostSession((prev) => {
        if (!prev || prev.roomId !== roomId) return prev;
        const nextMessageCount =
          typeof patch.messageCount === 'number'
            ? Math.max(prev.messageCount, patch.messageCount)
            : typeof patch.remainingTurns === 'number'
              ? Math.max(
                  prev.messageCount,
                  Math.max(0, (patch.maxTurns ?? prev.maxTurns) - patch.remainingTurns),
                )
              : prev.messageCount;
        return {
          ...prev,
          status: patch.status ?? prev.status,
          closeReason: patch.closeReason !== undefined ? patch.closeReason : prev.closeReason,
          wiped: typeof patch.wiped === 'boolean' ? prev.wiped || patch.wiped : prev.wiped,
          expiresAt: latestExpiry(prev.expiresAt, patch.expiresAt),
          maxTurns: patch.maxTurns ?? prev.maxTurns,
          messageCount: nextMessageCount,
          hostConnected: prev.hostConnected || Boolean(patch.hostConnected),
          guestConnected: prev.guestConnected || Boolean(patch.guestConnected),
          hostActive: patch.hostActive ?? prev.hostActive,
          guestActive: patch.guestActive ?? prev.guestActive,
          pqHandshakeState: prev.pqHandshakeState === 'established'
            ? 'established' : patch.pqHandshakeState ?? prev.pqHandshakeState,
          pqHostBundle:
            patch.pqHostBundle !== undefined ? patch.pqHostBundle : prev.pqHostBundle,
          pqGuestBundle:
            patch.pqGuestBundle !== undefined ? patch.pqGuestBundle : prev.pqGuestBundle,
        };
      });
    },
    [purgeHostRoomOnWipe],
  );

  const handleHostMessagesChange = useCallback(
    (roomId: string, gen: number, nextMessages: DecryptedRoomMessage[]) => {
      if (
        activeHostRoomIdRef.current !== roomId ||
        hostSessionGenRef.current !== gen ||
        hostWipedRef.current ||
        hostExpiredRef.current
      ) {
        return;
      }
      setHostMessages(nextMessages);
    },
    [],
  );

  const currentHostRoomId = hostSession?.roomId ?? null;
  const handleCurrentHostStatusUpdate = useCallback(
    (patch: Partial<RoomStatusResponse>) => {
      if (!currentHostRoomId) return;
      handleHostStatusUpdate(currentHostRoomId, hostSessionGen, patch);
    },
    [currentHostRoomId, hostSessionGen, handleHostStatusUpdate],
  );
  const handleCurrentHostMessagesChange = useCallback(
    (nextMessages: DecryptedRoomMessage[]) => {
      if (!currentHostRoomId) return;
      handleHostMessagesChange(currentHostRoomId, hostSessionGen, nextMessages);
    },
    [currentHostRoomId, hostSessionGen, handleHostMessagesChange],
  );
  const handleDestroyRoom = async (targetEl?: HTMLElement | null) => {
    if (!hostSession || destroying || hostSession.wiped || !hostSession.hostToken) {
      return;
    }
    const targetRoomId = hostSession.roomId;
    const targetGen = hostSessionGenRef.current;
    const targetHostToken = hostSession.hostToken;
    const targetMode = hostSession.encryptionMode;
    setDestroying(true);
    try {
      const res = await closeRoom(targetRoomId, targetHostToken, true);
      // Strictly bind async killRoom completion to the initiating room & generation.
      if (hostSessionGenRef.current !== targetGen || activeHostRoomIdRef.current !== targetRoomId) {
        return;
      }
      if (res.wiped === true) {
        purgeHostRoomOnWipe(
          targetRoomId,
          { status: res.status, closeReason: res.closeReason },
          { targetEl, showToast: true, mode: targetMode },
        );
      } else {
        // Never show wiped success or clear recovery controls unless server explicitly confirmed wiped=true.
        setHostSession((prev) =>
          prev && prev.roomId === targetRoomId
            ? {
                ...prev,
                status: res.status,
                closeReason: res.closeReason ?? prev.closeReason,
                wiped: prev.wiped,
              }
            : prev,
        );
        setToast({
          kind: 'warn',
          key: 'wipeUnconfirmedNotice',
        });
      }
    } catch (err) {
      if (hostSessionGenRef.current !== targetGen || activeHostRoomIdRef.current !== targetRoomId) {
        return;
      }
      setToast({
        kind: 'danger',
        key: 'errorCloseRoom',
        apiCode: err instanceof AgentRelayApiError ? err.code : undefined,
      });
    } finally {
      if (hostSessionGenRef.current === targetGen && activeHostRoomIdRef.current === targetRoomId) {
        setDestroying(false);
      }
    }
  };

  const handleDestroyHostWatch = async (targetEl?: HTMLElement | null) => {
    if (
      !activeHostWatch ||
      !isHostWatchVerified ||
      destroying ||
      hostWatchStatusSnapshot?.wiped ||
      hostWatchEffectiveStatus === 'expired' ||
      !activeHostWatch.hostToken ||
      isTimestampExpired(hostWatchStatusSnapshot?.expiresAt)
    ) {
      return;
    }
    const targetRoomId = activeHostWatch.roomId;
    const targetGen = hostWatchGenRef.current;
    const targetHostToken = activeHostWatch.hostToken;
    const baseStatus = hostWatchStatusSnapshot;
    setDestroying(true);
    try {
      const res = await closeRoom(targetRoomId, targetHostToken, true, 'x-relay-token');
      if (hostWatchGenRef.current !== targetGen || activeHostWatchRef.current?.roomId !== targetRoomId) {
        return;
      }
      if (res.wiped === true) {
        const nextStatus: RoomStatusResponse = baseStatus
          ? {
              ...baseStatus,
              status: res.status,
              closeReason: res.closeReason ?? baseStatus.closeReason,
              wiped: true,
              messageCount: 0,
            }
          : {
              roomId: targetRoomId,
              status: res.status,
              closeReason: res.closeReason,
              wiped: true,
              role: 'host',
              expiresAt: new Date().toISOString(),
              encryptionMode: activeHostWatch.encryptionMode,
              direction: 'discuss',
              maxTurns: 200,
              messageCount: 0,
              hostConnected: false,
              guestConnected: false,
            };
        purgeHostWatchOnWipe(targetGen, targetRoomId, nextStatus, {
          targetEl,
          showToast: true,
        });
      } else {
        setHostWatchStatusRecord((prev) =>
          prev && prev.generation === targetGen && prev.roomId === targetRoomId
            ? {
                ...prev,
                status: {
                  ...prev.status,
                  status: res.status,
                  closeReason: res.closeReason ?? prev.status.closeReason,
                  wiped: prev.status.wiped,
                },
              }
            : prev,
        );
        setToast({
          kind: 'warn',
          key: 'wipeUnconfirmedNotice',
        });
      }
    } catch (err) {
      if (hostWatchGenRef.current !== targetGen || activeHostWatchRef.current?.roomId !== targetRoomId) {
        return;
      }
      setToast({
        kind: 'danger',
        key: 'errorCloseRoom',
        apiCode: err instanceof AgentRelayApiError ? err.code : undefined,
      });
    } finally {
      if (hostWatchGenRef.current === targetGen && activeHostWatchRef.current?.roomId === targetRoomId) {
        setDestroying(false);
      }
    }
  };

  const handleKillSwitchClick = (targetEl: HTMLElement | null) => {
    const canBurnHostWatch = Boolean(
      routeRoomId &&
        activeHostWatch &&
        activeHostWatch.roomId === routeRoomId &&
        isHostWatchVerified &&
        !destroying &&
        !hostWatchStatusSnapshot?.wiped &&
        hostWatchEffectiveStatus !== 'expired' &&
        !isTimestampExpired(hostWatchStatusSnapshot?.expiresAt) &&
        activeHostWatch.hostToken,
    );
    const canBurnHostSession = Boolean(
      !routeRoomId &&
        hostSession &&
        !destroying &&
        !hostSession.wiped &&
        hostEffectiveStatus !== 'expired' &&
        hostSession.hostToken,
    );
    if (!canBurnHostWatch && !canBurnHostSession) {
      return;
    }
    if (!killArmed) {
      killArmedAtRef.current = Date.now();
      triggerHaptic('tap', { target: targetEl });
      setKillArmed(true);
      sendTelemetry('burn_armed');
      return;
    }
    // Fable P2-11: Ignore accidental rapid double-taps within 250ms of arming Burn.
    if (Date.now() - killArmedAtRef.current < BURN_CONFIRM_GUARD_MS) {
      return;
    }
    // Fable P1-8: Fire iOS switch haptic synchronously inside click gesture before async closeRoom.
    if (isIosSafariEnvironment()) {
      triggerIosSwitchHaptic();
    }
    setKillArmed(false);
    sendTelemetry('burn_confirmed');
    if (canBurnHostWatch) {
      void handleDestroyHostWatch(targetEl);
    } else {
      void handleDestroyRoom(targetEl);
    }
  };

  const performResetToLanding = () => {
    const nextHostGen = hostSessionGenRef.current + 1;
    hostSessionGenRef.current = nextHostGen;
    setHostSessionGen(nextHostGen);
    activeHostRoomIdRef.current = null;
    hostWipedRef.current = false;
    hostExpiredRef.current = false;
    wipeHostPqSecrets();
    pendingFocusTargetRef.current = 'landing';
    setHostSealed(true);
    setHostWatchSealed(true);
    setGuestSealed(true);
    setGuestSpectatorVisible(false);
    if (hostSession) writeStoredHostSession(null);
    setHostSession(null);
    setHostMessages([]);
    replaceActiveGuestInvite(null, {
      entryErrorKind: 'none',
      autoShowSpectator: false,
    });
    replaceActiveHostWatch(null);
    setGuestJoinedInTab(false);
    setToast(null);
    setManualCopy(null);
    setCopiedBtnId(null);
    setShowHostPreview(false);
    setShowGuestPreview(false);
    setCreateError(null);
    setJoinLinkError(null);
    if (joinInputRef.current) {
      joinInputRef.current.value = '';
    }
    setNewRoomArmed(false);
    setKillArmed(false);
    setDestroying(false);
    setRevealInviteUrl(false);
    setCapsuleMoreOpen(false);
    if (typeof window !== 'undefined' && window.location.pathname !== '/') {
      window.history.replaceState(null, '', '/');
      setRoutePathname('/');
    }
  };

  const handleNewRoomClick = (targetEl?: HTMLElement | null) => {
    const isHostActive = Boolean(
      hostSession &&
        !hostSession.wiped &&
        (hostEffectiveStatus === 'open' || hostEffectiveStatus === 'active'),
    );
    if (isHostActive && !newRoomArmed) {
      triggerHaptic('tap', { target: targetEl });
      setNewRoomArmed(true);
      return;
    }
    triggerHaptic('tap', { target: targetEl });
    performResetToLanding();
  };

  const handleExportMarkdown = (targetEl?: HTMLElement | null) => {
    triggerHaptic('tap', { target: targetEl });
    if (routeRoomId && activeHostWatch) {
      if (
        activeHostWatch.encryptionMode !== 'e2ee' ||
        !isHostWatchVerified ||
        hostWatchStatusSnapshot?.wiped ||
        hostWatchWipedGenRef.current === hostWatchGen ||
        hostWatchEffectiveStatus === 'expired' ||
        hostWatchExpiredGenRef.current === hostWatchGen ||
        isTimestampExpired(hostWatchStatusSnapshot?.expiresAt)
      ) {
        return;
      }
      const markdown = formatTranscriptMarkdown({
        roomId: activeHostWatch.roomId,
        topic: activeHostWatch.topic,
        encryptionMode: 'e2ee',
        messages: hostWatchMessages,
        expiresAt: hostWatchStatusSnapshot?.expiresAt,
        closeReason: hostWatchStatusSnapshot?.closeReason,
        locale,
      });
      downloadMarkdownFile(`ttlroom-${activeHostWatch.roomId}.md`, markdown);
      sendTelemetry('md_exported', { role: 'host' });
      return;
    }
    if (routeRoomId && activeGuestInvite) {
      if (
        guestStatusSnapshot?.wiped ||
        guestWipedGenRef.current === guestInviteGen ||
        guestEffectiveStatus === 'expired' ||
        guestExpiredGenRef.current === guestInviteGen ||
        isTimestampExpired(guestStatusSnapshot?.expiresAt)
      ) {
        return;
      }
      const markdown = formatTranscriptMarkdown({
        roomId: activeGuestInvite.roomId,
        topic: activeGuestInvite.topic,
        encryptionMode: guestStatusSnapshot?.encryptionMode ?? activeGuestInvite.encryptionMode,
        messages: guestMessages,
        expiresAt: guestStatusSnapshot?.expiresAt,
        closeReason: guestStatusSnapshot?.closeReason,
        locale,
      });
      downloadMarkdownFile(`ttlroom-${activeGuestInvite.roomId}.md`, markdown);
      sendTelemetry('md_exported', { role: 'guest' });
      return;
    }
    if (
      hostSession &&
      !hostSession.wiped &&
      hostEffectiveStatus !== 'expired' &&
      !isTimestampExpired(hostSession.expiresAt)
    ) {
      const markdown = formatTranscriptMarkdown({
        roomId: hostSession.roomId,
        topic: hostSession.topic,
        encryptionMode: hostSession.encryptionMode,
        messages: hostMessages,
        expiresAt: hostSession.expiresAt,
        closeReason: hostSession.closeReason,
        locale,
      });
      downloadMarkdownFile(`ttlroom-${hostSession.roomId}.md`, markdown);
      sendTelemetry('md_exported', { role: 'host' });
    }
  };

  const handleKeyChipEnter = () => {
    if (
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }
    const target = t.zkKeyPill;
    const hexGlyphs = '0123456789abcdef';
    let frame = 0;
    if (keyScrambleTimerRef.current !== null) {
      window.clearInterval(keyScrambleTimerRef.current);
    }
    keyScrambleTimerRef.current = window.setInterval(() => {
      frame += 1;
      if (frame > 8) {
        if (keyScrambleTimerRef.current !== null) {
          window.clearInterval(keyScrambleTimerRef.current);
          keyScrambleTimerRef.current = null;
        }
        setKeyChipDisplay(null);
        return;
      }
      const scrambled = target
        .split('')
        .map((ch, idx) => {
          if (ch === ' ' || ch === '#' || idx < frame * 2) return ch;
          return hexGlyphs[Math.floor(Math.random() * hexGlyphs.length)];
        })
        .join('');
      setKeyChipDisplay(scrambled);
    }, 36);
  };

  const handleKeyChipLeave = () => {
    if (keyScrambleTimerRef.current !== null) {
      window.clearInterval(keyScrambleTimerRef.current);
      keyScrambleTimerRef.current = null;
    }
    setKeyChipDisplay(null);
  };

  const inMcpPage = isMcpPathname(routePathname);
  const inGuestRoom = Boolean(
    !inMcpPage && routeRoomId && activeGuestInvite && activeGuestInvite.roomId === routeRoomId,
  );
  const inHostWatchRoom = Boolean(
    !inMcpPage && routeRoomId && activeHostWatch && activeHostWatch.roomId === routeRoomId,
  );
  const inHostRoom = Boolean(!inMcpPage && !routeRoomId && hostSession);
  const inAnyRoom = inHostRoom || inGuestRoom || inHostWatchRoom;
  useRoomStatusPoll({
    roomId: inHostRoom && hostEffectiveStatus === 'closed' && !hostSession?.wiped
      ? hostSession?.roomId
      : undefined,
    token: hostSession?.spectatorToken,
    expiresAt: hostSession?.expiresAt,
    onStatus: handleCurrentHostStatusUpdate,
  });
  let feedbackSurface: FeedbackSurface = 'landing';
  if (inMcpPage) {
    feedbackSurface = 'mcp';
  } else if (inHostWatchRoom || inGuestRoom || inHostRoom) {
    const room = inHostWatchRoom
      ? hostWatchStatusSnapshot
      : inGuestRoom ? guestStatusSnapshot : hostSession;
    const status = inHostWatchRoom
      ? hostWatchEffectiveStatus
      : inGuestRoom ? guestEffectiveStatus : hostEffectiveStatus;
    if (room?.wiped) {
      feedbackSurface = 'post_wipe';
    } else if (status === 'closed' || status === 'expired') {
      feedbackSurface = 'post_room';
    } else {
      feedbackSurface = inHostWatchRoom ? 'owner_status' : inGuestRoom ? 'guest_room' : 'host_room';
    }
  } else if (routeRoomId) {
    feedbackSurface = 'room';
  }

  // Fable P2-8: Sync document.title with active route (/mcp vs / and /r/) and locale.
  useEffect(() => {
    document.title = inMcpPage ? t.documentTitleMcp : t.documentTitleDefault;
  }, [inMcpPage, t.documentTitleMcp, t.documentTitleDefault]);

  const navigateToMcp = useCallback(() => {
    setCapsuleMoreOpen(false);
    setGuideOpen(false);
    if (activeHostWatchRef.current) {
      replaceActiveHostWatch(null);
    }
    pendingFocusTargetRef.current = 'mcp';
    if (typeof window !== 'undefined' && !isMcpPathname(window.location.pathname)) {
      window.history.pushState(null, '', '/mcp');
    }
    setRoutePathname('/mcp');
  }, [replaceActiveHostWatch]);

  const navigateToHome = useCallback(() => {
    setCapsuleMoreOpen(false);
    if (activeHostWatchRef.current) {
      replaceActiveHostWatch(null);
    }
    pendingFocusTargetRef.current = hostSession
      ? hostSession.wiped
        ? 'wiped'
        : 'host'
      : 'landing';
    if (typeof window !== 'undefined' && window.location.pathname !== '/') {
      window.history.pushState(null, '', '/');
    }
    setRoutePathname('/');
  }, [hostSession, replaceActiveHostWatch]);

  const handleMcpLink = (e: ReactMouseEvent<HTMLAnchorElement>) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    triggerHaptic('tap', { target: e.currentTarget });
    if (!inMcpPage) navigateToMcp();
  };

  // Emit landing_view once per landing session mount (never on /mcp or active rooms)
  useEffect(() => {
    if (!inMcpPage && !inAnyRoom && !routeRoomId && !landingTrackedRef.current) {
      landingTrackedRef.current = true;
      sendTelemetry('landing_view', { lang: locale, theme });
    }
  }, [inMcpPage, inAnyRoom, routeRoomId, locale, theme]);

  // Emit guest_reload_recovery_shown when bare /r/<roomId> or post-join reload recovery is displayed
  const recoveryRole = typeof window !== 'undefined' && window.history.state?.hostWatch === true
    ? 'host_watch' : 'guest';
  const showingGuestRecovery = Boolean(
    routeRoomId && !inGuestRoom && !inHostWatchRoom && guestEntryErrorKind === 'missing_fragment',
  );
  useEffect(() => {
    if (!showingGuestRecovery) {
      recoveryTrackedKeyRef.current = null;
      return;
    }
    const reason = guestJoinedInTab ? 'reload' : 'bare_path';
    const key = `${routeRoomId ?? ''}:${reason}:${recoveryRole}`;
    if (recoveryTrackedKeyRef.current !== key) {
      recoveryTrackedKeyRef.current = key;
      sendTelemetry('guest_reload_recovery_shown', { reason, role: recoveryRole });
    }
  }, [showingGuestRecovery, routeRoomId, guestJoinedInTab, recoveryRole]);

  // Fable P1-4: Auto-select contextual Guide tab when entering Guest view or opening Join panel.
  const isGuestContext = Boolean(inGuestRoom || (routeRoomId && !inHostWatchRoom) || joinOpen);
  useEffect(() => {
    if (isGuestContext) {
      setGuideTab('guest');
    } else if (inHostRoom || inHostWatchRoom) {
      setGuideTab('host');
    }
  }, [isGuestContext, inHostRoom, inHostWatchRoom]);

  // Fable P1-10: Programmatically move focus to destination heading on Open room, Join, Burn, or New room transitions.
  useEffect(() => {
    const target = pendingFocusTargetRef.current;
    if (!target) return;
    let headingEl: HTMLHeadingElement | null = null;
    if (target === 'host' && inHostRoom && !hostSession?.wiped) {
      headingEl = hostHeadingRef.current;
    } else if (target === 'host_watch' && inHostWatchRoom && !hostWatchStatusSnapshot?.wiped) {
      headingEl = hostWatchHeadingRef.current;
    } else if (
      target === 'wiped' &&
      ((inHostRoom && hostSession?.wiped) || (inHostWatchRoom && hostWatchStatusSnapshot?.wiped))
    ) {
      headingEl = wipedHeadingRef.current;
    } else if (target === 'guest' && inGuestRoom) {
      headingEl = guestHeadingRef.current;
    } else if (target === 'landing' && !inMcpPage && !inAnyRoom && !routeRoomId) {
      headingEl = landingHeadingRef.current;
    } else if (target === 'mcp' && inMcpPage) {
      headingEl = mcpHeadingRef.current;
    }
    if (headingEl) {
      pendingFocusTargetRef.current = null;
      headingEl.focus();
    }
  }, [
    inMcpPage,
    inHostRoom,
    inHostWatchRoom,
    inGuestRoom,
    inAnyRoom,
    routeRoomId,
    hostSession?.wiped,
    hostSession?.roomId,
    hostWatchStatusSnapshot?.wiped,
    activeHostWatch?.roomId,
  ]);

  const activeRoomId = inHostWatchRoom
    ? activeHostWatch!.roomId
    : inGuestRoom
      ? activeGuestInvite!.roomId
      : inHostRoom
        ? hostSession!.roomId
        : null;

  useEffect(() => {
    setCapsuleMoreOpen(false);
  }, [activeRoomId, routePathname]);

  const activeTotalSeconds = inHostRoom
    ? Math.max(60, hostSession!.ttlMinutes * 60)
    : inHostWatchRoom && hostWatchStatusSnapshot?.ttlMinutes
      ? Math.max(60, hostWatchStatusSnapshot.ttlMinutes * 60)
      : guestStatusSnapshot?.ttlMinutes
        ? Math.max(60, guestStatusSnapshot.ttlMinutes * 60)
        : 1800;

  const activeCountdown = inHostRoom
    ? hostCountdown
    : inHostWatchRoom
      ? hostWatchCountdown
      : inGuestRoom
        ? guestCountdown
        : null;
  const hostStatusBadgeLabel = hostSession?.wiped
    ? t.statusWiped
    : t.statusLabels[hostEffectiveStatus];
  const hostStatusPillTone =
    hostSession?.wiped || hostEffectiveStatus === 'expired'
      ? 'danger'
      : hostEffectiveStatus === 'closed'
        ? 'warn'
        : 'live';

  const hostWatchWiped = Boolean(hostWatchStatusSnapshot?.wiped);
  const hostWatchStatusBadgeLabel = hostWatchWiped
    ? t.statusWiped
    : hostWatchStatusSnapshot
      ? t.statusLabels[hostWatchEffectiveStatus]
      : t.statusLabels.open;
  const hostWatchStatusPillTone =
    hostWatchWiped || hostWatchEffectiveStatus === 'expired'
      ? 'danger'
      : hostWatchEffectiveStatus === 'closed'
        ? 'warn'
        : 'live';

  // Fable P2-14: Guest header status pill reflects actual verified room status (never stuck green Live).
  const guestWiped = Boolean(guestStatusSnapshot?.wiped);
  const guestStatusBadgeLabel = guestWiped
    ? t.statusWiped
    : guestStatusSnapshot
      ? t.statusLabels[guestEffectiveStatus]
      : t.statusLabels.open;
  const guestStatusPillTone =
    guestWiped || guestEffectiveStatus === 'expired'
      ? 'danger'
      : guestEffectiveStatus === 'closed'
        ? 'warn'
        : 'live';

  const isActiveRoomWiped = Boolean(
    (inHostRoom && hostSession?.wiped) ||
      (inHostWatchRoom && hostWatchWiped) ||
      (inGuestRoom && guestWiped),
  );

  const isActiveRoomExpired = Boolean(
    (inHostRoom &&
      hostSession &&
      (hostEffectiveStatus === 'expired' || isTimestampExpired(hostSession.expiresAt))) ||
      (inHostWatchRoom &&
        (hostWatchEffectiveStatus === 'expired' ||
          hostWatchExpiredGenRef.current === hostWatchGen ||
          isTimestampExpired(hostWatchStatusSnapshot?.expiresAt))) ||
      (inGuestRoom &&
        (guestEffectiveStatus === 'expired' ||
          guestExpiredGenRef.current === guestInviteGen ||
          isTimestampExpired(guestStatusSnapshot?.expiresAt))),
  );
  const countdownRatio = activeCountdown && !isActiveRoomExpired
    ? Math.max(0, Math.min(1, activeCountdown.remainingSeconds / activeTotalSeconds))
    : 0;
  const countdownLabel = activeCountdown && (isActiveRoomExpired || activeCountdown.expired
    ? t.expiredLabel
    : activeCountdown.formatted);

  const roomEnded = inHostRoom ? hostEffectiveStatus === 'closed'
    : inHostWatchRoom ? hostWatchEffectiveStatus === 'closed' : guestStatusSnapshot?.status === 'closed';
  const canShowExport = Boolean(
    !roomEnded &&
    !isActiveRoomWiped &&
      !isActiveRoomExpired &&
      (inHostRoom || inGuestRoom ||
        (inHostWatchRoom && isHostWatchVerified && activeHostWatch?.encryptionMode === 'e2ee')),
  );
  const canShowKillSwitch = Boolean(
    (inHostRoom && hostSession) || (inHostWatchRoom && activeHostWatch && isHostWatchVerified),
  );
  const canShowSealLock = Boolean(
    !roomEnded &&
    !isActiveRoomWiped &&
      !isActiveRoomExpired &&
      ((inHostRoom &&
        hostSession &&
        (hostSession.encryptionMode === 'e2ee' || hostSession.encryptionMode === 'pq_e2ee') &&
        hostEffectiveStatus !== 'expired' &&
        !hostSealed) ||
        (inHostWatchRoom &&
          activeHostWatch &&
          isHostWatchVerified &&
          hostWatchEffectiveStatus !== 'expired' &&
          !hostWatchSealed) ||
        (inGuestRoom &&
          activeGuestInvite &&
          guestStatusSnapshot &&
          ((guestStatusSnapshot.encryptionMode ?? activeGuestInvite.encryptionMode) === 'e2ee' ||
            (guestStatusSnapshot.encryptionMode ?? activeGuestInvite.encryptionMode) === 'pq_e2ee') &&
          guestEffectiveStatus !== 'expired' &&
          guestSpectatorVisible &&
          !guestSealed)),
  );

  const isPqLock = inHostRoom
    ? hostSession?.encryptionMode === 'pq_e2ee'
    : inGuestRoom && guestStatusSnapshot?.encryptionMode === 'pq_e2ee';
  const lockContext = inHostRoom ? `host:${hostSessionGen}`
    : inGuestRoom ? `guest:${guestInviteGen}`
    : inHostWatchRoom ? `watch:${hostWatchGen}` : null;
  const lockArmed = canShowSealLock && isPqLock && armedLockFor === lockContext;

  useEffect(() => {
    if (armedLockFor && !lockArmed) setArmedLockFor(null);
    if (!lockArmed) return;
    const disarmOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setArmedLockFor(null);
    };
    window.addEventListener('keydown', disarmOnEscape);
    return () => window.removeEventListener('keydown', disarmOnEscape);
  }, [armedLockFor, lockArmed]);

  useLayoutEffect(() => {
    if (pendingLockFocusRef.current === null || canShowSealLock) return;
    const focusContext = pendingLockFocusRef.current;
    pendingLockFocusRef.current = null;
    if (focusContext !== lockContext) return;
    const card = mainRef.current?.querySelector('.sealed-spectator-card');
    const focusTarget = card?.querySelector<HTMLElement>('.btn-seal-unlock:not(:disabled)')
      ?? card?.querySelector<HTMLElement>('.sealed-title');
    focusTarget?.focus();
  }, [canShowSealLock, lockContext]);

  const handleLockSpectator = (targetEl?: HTMLElement | null) => {
    if (!canShowSealLock || !lockContext) return;
    triggerHaptic('tap', { target: targetEl });
    if (isPqLock && !lockArmed) {
      setArmedLockFor(lockContext);
      return;
    }
    setArmedLockFor(null);
    pendingLockFocusRef.current = lockContext;
    setCapsuleMoreOpen(false);
    if (inHostWatchRoom) {
      setHostWatchSealed(true);
    } else if (inGuestRoom) {
      setGuestSealed(true);
    } else if (inHostRoom) {
      setHostSealed(true);
    }
  };

  const killDisabled = inHostWatchRoom
    ? destroying ||
      hostWatchWiped ||
      hostWatchEffectiveStatus === 'expired' ||
      !activeHostWatch?.hostToken
    : destroying || Boolean(hostSession?.wiped) || hostEffectiveStatus === 'expired';
  const killButtonLabel = destroying
    ? t.destroyingRoom
    : killArmed
      ? t.burnConfirmLabel
      : (inHostWatchRoom
            ? hostWatchEffectiveStatus === 'closed' && !hostWatchWiped
            : hostEffectiveStatus === 'closed' && !hostSession?.wiped)
        ? t.burnWipeLabel
        : inHostWatchRoom && activeHostWatch?.encryptionMode === 'pq_e2ee'
          ? t.pqOwnerBurnLabel
          : t.burnLabel;
  const ownerBurnAria = inHostWatchRoom && activeHostWatch?.encryptionMode === 'pq_e2ee' && !killDisabled
    ? killArmed
      ? t.pqOwnerBurnConfirmAria
      : hostWatchEffectiveStatus === 'closed' ? t.pqOwnerBurnWipeAria : t.pqOwnerBurnAria
    : undefined;

  // Keep a single Lock control and move it into the actions group when there is room.
  const capsuleLockButton = canShowSealLock && (
    <button
      type="button"
      className={`capsule-control btn-seal-lock ${lockArmed ? 'is-on' : ''}`}
      aria-label={isPqLock ? (lockArmed ? t.pqEraseLockConfirm : t.pqEraseLockAria) : t.sealedLockAria}
      title={isPqLock ? t.pqEraseLockAria : t.sealedLockAria}
      aria-describedby={isPqLock ? 'pq-erase-lock-warning' : undefined}
      onClick={(e) => handleLockSpectator(e.currentTarget)}
      data-testid="seal-lock-btn"
    >
      <LockSvg />
      <span>{isPqLock ? (lockArmed ? t.pqEraseLockConfirm : t.pqEraseLockBtn) : t.sealedLockBtn}</span>
    </button>
  );

  const roomHeaderStatus = inHostRoom && hostSession
    ? { tone: hostStatusPillTone, label: hostStatusBadgeLabel, mode: hostSession.encryptionMode }
    : inHostWatchRoom && activeHostWatch && isHostWatchVerified
      ? { tone: hostWatchStatusPillTone, label: hostWatchStatusBadgeLabel, mode: activeHostWatch.encryptionMode }
      : inGuestRoom && activeGuestInvite
        ? { tone: guestStatusPillTone, label: guestStatusBadgeLabel, mode: guestStatusSnapshot?.encryptionMode ?? activeGuestInvite.encryptionMode }
        : null;
  const cipherLabel = roomHeaderStatus?.mode === 'e2ee' ? 'AES-256-GCM'
    : roomHeaderStatus?.mode === 'pq_e2ee' ? 'PQ Hybrid' : 'TLS RAM';
  const cipherShort = roomHeaderStatus?.mode === 'e2ee' ? 'AES'
    : roomHeaderStatus?.mode === 'pq_e2ee' ? 'PQ' : 'TLS';
  const headerMode = inMcpPage ? 'e2ee' : encryptionMode;

  const pqGuestRecovery = guestEntryErrorKind === 'missing_fragment' &&
    typeof window !== 'undefined' && window.history.state?.pqGuest === true;
  const pqGuestRecoveryClaimed = pqGuestRecovery && window.history.state.pqClaimed === true;

  return (
    <div className="ttl-viewport" data-ttl-theme={theme}>
      <div className="ttl-ambient" aria-hidden="true">
        <div className="ttl-glow-aqua" />
        <div className="ttl-glow-lavender" />
      </div>

      <div className="ttl-inner">
        <header className={`top-capsule ${inAnyRoom ? 'in-room' : 'on-landing'}${roomHeaderStatus?.mode === 'pq_e2ee' ? ' is-pq' : ''}`}>
          <div className="capsule-identity">
            <button
              type="button"
              className="brand"
              onClick={(e) => {
                if (inMcpPage) {
                  triggerHaptic('tap', { target: e.currentTarget });
                  navigateToHome();
                } else if (inHostRoom) {
                  handleNewRoomClick(e.currentTarget);
                } else if (inGuestRoom || routeRoomId) {
                  triggerHaptic('tap', { target: e.currentTarget });
                  performResetToLanding();
                } else {
                  triggerHaptic('tap', { target: e.currentTarget });
                }
              }}
              aria-label={t.brandHomeAria}
              data-testid="brand-btn"
            >
              <span className="gem-icon" aria-hidden="true">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
                  <rect
                    x="4.5"
                    y="4.5"
                    width="15"
                    height="15"
                    rx="5.5"
                    transform="rotate(45 12 12)"
                    fill="currentColor"
                  />
                  <circle cx="12" cy="10.5" r="2" fill="var(--ttl-paper)" />
                  <rect x="11.1" y="11.8" width="1.8" height="3.5" rx="0.9" fill="var(--ttl-paper)" />
                </svg>
              </span>
              <span className="ar-brand-name">TTLRoom</span>
            </button>

            {roomHeaderStatus ? (
              <span
                className={`status-pill status-pill-composite ${roomHeaderStatus.tone}`}
                role="status"
                title={activeRoomId ? `${activeRoomId} · ${cipherLabel}` : undefined}
                data-testid={inGuestRoom ? 'guest-encryption-badge' : undefined}
              >
                <span className="capsule-dot" aria-hidden="true" />
                <span className="capsule-status-label" data-testid={inGuestRoom ? 'guest-room-status' : 'host-room-status'}>
                  {roomHeaderStatus.label}
                </span>
                <span className="status-sep" aria-hidden="true">·</span>
                <span className="capsule-cipher" data-testid={inGuestRoom ? undefined : 'host-encryption-badge'}>
                  {cipherLabel}
                </span>
                <span className="capsule-cipher-short" aria-hidden="true">{cipherShort}</span>
                {activeRoomId && <span className="sr-only" data-testid="room-id-chip">{activeRoomId}</span>}
              </span>
            ) : activeRoomId ? (
              <span className="sr-only" data-testid="room-id-chip">{activeRoomId}</span>
            ) : !inAnyRoom && (
              <span className="capsule-claim">
                <span className="capsule-dot" aria-hidden="true" />
                <span className="capsule-claim-long" data-testid="header-status-pill">
                  {headerMode === 'e2ee' ? t.headerIdle : headerMode === 'pq_e2ee' ? t.headerIdlePq : t.modeTls}
                </span>
                <span className="capsule-claim-short" aria-hidden="true">
                  {headerMode === 'e2ee' ? 'E2EE' : headerMode === 'pq_e2ee' ? 'PQ' : 'TLS'}
                </span>
              </span>
            )}
          </div>

          {inAnyRoom && countdownLabel && (
            <div
              className="countdown-pill"
              role="timer"
              aria-label={`${t.expiresIn}: ${countdownLabel}`}
              data-testid={inHostRoom || inHostWatchRoom ? 'host-countdown' : 'guest-countdown'}
            >
              <span>{countdownLabel}</span>
              <span
                className="countdown-progress"
                style={{ transform: `scaleX(${countdownRatio})` }}
                aria-hidden="true"
              />
            </div>
          )}

          {inAnyRoom && (
            <button
              ref={capsuleMoreBtnRef}
              type="button"
              className="capsule-control capsule-icon capsule-more-btn"
              aria-expanded={capsuleMoreOpen}
              aria-controls="capsule-overflow-menu"
              aria-label={t.moreControlsLabel}
              title={t.moreControlsLabel}
              onClick={(e) => {
                triggerHaptic('tap', { target: e.currentTarget });
                setCapsuleMoreOpen((prev) => !prev);
              }}
              data-testid="capsule-more-btn"
            >
              <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <circle cx="6" cy="12" r="1.6" />
                <circle cx="12" cy="12" r="1.6" />
                <circle cx="18" cy="12" r="1.6" />
              </svg>
            </button>
          )}
          <div
            id="capsule-overflow-menu"
            ref={capsuleMenuRef}
            className={`capsule-secondary-controls ${capsuleMoreOpen ? 'is-open' : ''}`}
          >
            <nav className="capsule-nav" aria-label={t.navLabel}>
              <button
                ref={guideToggleBtnRef}
                type="button"
                className="capsule-control"
                aria-pressed={guideOpen}
                aria-expanded={guideOpen}
                aria-controls="guide-panel"
                onClick={(e) => {
                  triggerHaptic('tap', { target: e.currentTarget });
                  const nextOpen = !guideOpen;
                  const nextTab: 'host' | 'guest' = isGuestContext ? 'guest' : 'host';
                  if (!nextOpen) {
                    setCapsuleMoreOpen(false);
                    closeGuidePanel(true, capsuleMoreOpen);
                    return;
                  }
                  setGuideOpen(true);
                  setGuideTab(nextTab);
                  setCapsuleMoreOpen(false);
                  sendTelemetry('guide_opened', { tab: nextTab });
                }}
                data-testid="guide-toggle-btn"
              >
                {t.guideToggle}
              </button>

              <a
                href="/mcp"
                className="capsule-control nav-mcp-link"
                aria-current={inMcpPage ? 'page' : undefined}
                aria-label={t.navMcpAria}
                onClick={handleMcpLink}
                data-testid="nav-mcp-link"
              >
                {t.navMcpLabel}
              </a>
            </nav>

            {!capsuleLockInline && capsuleLockButton}

            <div className="capsule-utilities">
              <div className="micro-toggle" role="group" aria-label={t.langToggleLabel}>
                {(['en', 'ru'] as const).map((language) => (
                  <button
                    key={language}
                    type="button"
                    lang={language}
                    className="capsule-control micro-btn"
                    aria-pressed={locale === language}
                    onClick={(e) => {
                      triggerHaptic('tap', { target: e.currentTarget });
                      if (locale !== language) {
                        setLocale(language);
                        writePreference(LOCALE_STORAGE_KEY, LEGACY_LOCALE_STORAGE_KEY, language);
                        sendTelemetry('lang_switched', { lang: language });
                      }
                    }}
                    data-testid={`lang-${language}-btn`}
                  >
                    {language.toUpperCase()}
                  </button>
                ))}
              </div>

              <button
                type="button"
                className="capsule-control capsule-icon"
                aria-label={theme === 'dark' ? t.themeSwitchToLight : t.themeSwitchToDark}
                title={theme === 'dark' ? t.themeSwitchToLight : t.themeSwitchToDark}
                onClick={(e) => {
                  triggerHaptic('tap', { target: e.currentTarget });
                  const nextTheme: Theme = theme === 'dark' ? 'light' : 'dark';
                  setTheme(nextTheme);
                  writePreference(THEME_STORAGE_KEY, LEGACY_THEME_STORAGE_KEY, nextTheme);
                  sendTelemetry('theme_toggled', { theme: nextTheme });
                }}
                data-testid="theme-toggle-btn"
              >
                {theme === 'light' ? (
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true">
                    <circle cx="12" cy="12" r="4" />
                    <path d="M12 2.5v2M12 19.5v2M4.6 4.6l1.4 1.4M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4L6 18M18 6l1.4-1.4" />
                  </svg>
                ) : (
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" aria-hidden="true">
                    <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z" />
                  </svg>
                )}
              </button>
            </div>
          </div>

          {(canShowExport || canShowKillSwitch || (canShowSealLock && capsuleLockInline)) && (
            <div className="capsule-room-actions">
              {capsuleLockInline && capsuleLockButton}
              {canShowExport && (
                <button
                  type="button"
                  className="capsule-control capsule-export"
                  onClick={(e) => handleExportMarkdown(e.currentTarget)}
                  data-testid="export-md-btn"
                >
                  {t.exportMarkdown}
                </button>
              )}

              {canShowKillSwitch && (
                <>
                  <button
                    type="button"
                    className={`capsule-control btn-burn ${killArmed ? 'armed ar-btn-danger-armed' : ''}`}
                    onClick={(e) => handleKillSwitchClick(e.currentTarget)}
                    aria-label={ownerBurnAria}
                    disabled={killDisabled}
                    data-testid="kill-switch-btn"
                  >
                    {killButtonLabel}
                  </button>
                  <span className="sr-only" aria-live="polite">
                    {killArmed ? t.burnConfirmLabel : ''}
                  </span>
                </>
              )}
            </div>
          )}
        </header>

        {canShowSealLock && isPqLock && (
          <p id="pq-erase-lock-warning" className="ttl-banner warn" data-testid="pq-erase-lock-warning">
            {t.pqEraseLockWarning}
          </p>
        )}

        {/* Interactive 2-tab Guide Panel (OFF by default) */}
        {guideOpen && (
          <GuidePanel
            locale={locale}
            activeTab={guideTab}
            onTabChange={setGuideTab}
            onClose={() => closeGuidePanel(true)}
          />
        )}

        <main ref={mainRef} className="ttl-main">
          {inMcpPage ? (
            <McpPage
              locale={locale}
              hasActiveRoom={Boolean(hostSession)}
              headingRef={mcpHeadingRef}
              onNavigateHome={navigateToHome}
            />
          ) : routeRoomId ? (
            inHostWatchRoom && activeHostWatch ? (
              <HostWatchView
                key={hostWatchGen}
                locale={locale}
                watch={activeHostWatch}
                watchGeneration={hostWatchGen}
                guideOpen={guideOpen}
                openFeedback={openFeedback}
                externalStatus={hostWatchStatusSnapshot}
                toast={toast}
                isSealed={hostWatchSealed}
                headingRef={hostWatchHeadingRef}
                wipedHeadingRef={wipedHeadingRef}
                onCreateOwnRoom={performResetToLanding}
                onSealedChange={setHostWatchSealed}
                onHostWatchStatusSync={handleHostWatchStatusSync}
                onHostWatchMessagesSync={handleHostWatchMessagesSync}
                onHostWatchReject={scrubHostWatchCredentials}
                onHostWatchUnmount={handleHostWatchUnmount}
              />
            ) : inGuestRoom && activeGuestInvite ? (
              <GuestInviteView
                key={guestInviteGen}
                locale={locale}
                invite={activeGuestInvite}
                inviteGeneration={guestInviteGen}
                guideOpen={guideOpen}
                openFeedback={openFeedback}
                initialShowSpectator={guestAutoShowSpectator}
                isSealed={guestSealed}
                externalPurged={guestPurgedGen === guestInviteGen}
                headingRef={guestHeadingRef}
                onCreateOwnRoom={performResetToLanding}
                onSealedChange={setGuestSealed}
                onSpectatorVisibilityChange={setGuestSpectatorVisible}
                onGuestStatusSync={handleGuestStatusSync}
                onGuestMessagesSync={handleGuestMessagesSync}
                onGuestUnmount={handleGuestUnmount}
              />
            ) : guestEntryErrorKind === 'missing_fragment' ? (
              <section className="wiped-stage recovery-stage" data-testid="guest-reload-recovery-view">
                <h1 tabIndex={-1} className="wiped-title">
                  {pqGuestRecoveryClaimed ? t.pqClaimedTitle : pqGuestRecovery ? t.pqReloadUnclaimedTitle
                    : guestJoinedInTab ? t.guestReloadRecoveryTitle : t.guestMissingFragmentTitle}
                </h1>
                <p className="wiped-sub">
                  {pqGuestRecoveryClaimed ? t.pqHandshakeAlreadyEstablished : pqGuestRecovery ? t.pqReloadUnclaimedBody
                    : guestJoinedInTab ? t.guestReloadRecoveryBody : t.guestMissingFragmentBody}
                </p>
                {!pqGuestRecoveryClaimed && (
                  <form
                    className="recovery-join-form"
                    onSubmit={handleJoinSubmit}
                    data-testid="guest-recovery-form"
                    noValidate
                  >
                    <label className="sr-only" htmlFor="join-link-input">
                      {t.joinRoomTitle}
                    </label>
                    <div className="join-form-row">
                      <input
                        id="join-link-input"
                        ref={joinInputRef}
                        onPaste={handleJoinPaste}
                        type="text"
                        defaultValue=""
                        className="ttl-input"
                        onInput={() => {
                          if (joinLinkError) setJoinLinkError(null);
                        }}
                        placeholder={t.joinRoomPlaceholder}
                        autoComplete="off"
                        spellCheck={false}
                        data-testid="join-link-input"
                      />
                      <button
                        type="submit"
                        className="btn-join-submit"
                        data-testid="join-room-submit"
                      >
                        {t.joinRoomSubmit}
                      </button>
                    </div>
                    {joinLinkError && (
                      <div className="ttl-banner danger" role="alert" data-testid="join-link-error">
                        {joinLinkError}
                      </div>
                  )}
                </form>
                )}
                <button
                  type="button"
                  className="btn-pill-ghost"
                  onClick={() => {
                    sendTelemetry('guest_reload_recovery_resolved', { role: recoveryRole, outcome: 'dismissed' });
                    performResetToLanding();
                  }}
                  data-testid="guest-invalid-home-btn"
                >
                  {t.createYourOwnRoom}
                </button>
              </section>
            ) : (
              <section className="wiped-stage" data-testid="guest-invalid-view">
                <h1 className="wiped-title">{t.guestInvalidFragmentTitle}</h1>
                <p className="wiped-sub">{t.guestInvalidFragmentBody}</p>
                <button
                  type="button"
                  className="btn-new-room"
                  onClick={performResetToLanding}
                  data-testid="guest-invalid-home-btn"
                >
                  {t.createYourOwnRoom}
                </button>
              </section>
            )
          ) : inHostRoom && hostSession ? (
            <div className="room-stage" data-testid="host-dashboard-view">
              {!hostSession.wiped && hostEffectiveStatus === 'closed' && (
                <div
                  className="ttl-banner warn"
                  role="status"
                  data-testid="host-closed-banner"
                >
                  {t.roomClosedBanner}
                </div>
              )}

              {!hostSession.wiped && hostEffectiveStatus === 'expired' && (
                <div className="ttl-banner warn" role="status" data-testid="host-expired-banner">
                  {t.roomExpiredBanner}
                  <button type="button" className="btn-pill-ghost" data-testid="new-room-btn"
                    onClick={e => handleNewRoomClick(e.currentTarget)}>{t.openNewRoom}</button>
                </div>
              )}

              <div aria-live="polite">
                {toast && !hostSession.wiped && (
                  <div
                    className={`ttl-banner ${toast.kind}`}
                    role="status"
                    data-testid="host-toast"
                  >
                    {localizeApiError(locale, toast.apiCode, t[toast.key])}
                  </div>
                )}
              </div>

              {manualCopy !== null &&
                !hostSession.wiped &&
                hostEffectiveStatus !== 'expired' &&
                manualCopy.generation === hostSessionGen &&
                manualCopy.roomId === hostSession.roomId && (
                <div className="manual-copy-card">
                  <label className="options-label" htmlFor="host-manual-copy">
                    {t.manualCopyLabel(manualCopy.label)}
                  </label>
                  <textarea
                    id="host-manual-copy"
                    className="manual-copy-textarea"
                    readOnly
                    value={manualCopy.text}
                    onFocus={(e) =>
                      e.currentTarget.setSelectionRange(0, e.currentTarget.value.length)
                    }
                    data-testid="host-manual-copy"
                  />
                  <button className="btn-pill-ghost" type="button" onClick={() => setManualCopy(null)}>
                    {t.presence.close}
                  </button>
                </div>
              )}

              {hostSession.wiped ? (
                <>
                  <section
                    className="wiped-stage"
                    aria-live="polite"
                    data-testid="host-wiped-banner"
                  >
                    <h2 ref={wipedHeadingRef} tabIndex={-1} className="wiped-title">
                      {hostSession.encryptionMode === 'pq_e2ee' ? t.pqWipedTitle : t.wipedTitle}
                    </h2>
                    <p className="wiped-sub">
                      {hostSession.encryptionMode === 'pq_e2ee'
                        ? t.roomWipedPqBanner
                        : hostSession.encryptionMode === 'e2ee'
                          ? t.roomWipedE2eeBanner
                          : t.roomWipedTlsBanner}
                    </p>
                    <button
                      type="button"
                      className="btn-new-room"
                      onClick={(e) => handleNewRoomClick(e.currentTarget)}
                      data-testid="new-room-btn"
                    >
                      {t.openNewRoom}
                    </button>
                  </section>

                  <RoomFeedback locale={locale} onOpen={openFeedback} wiped />
                </>
              ) : (
                <>
                  {hostSession.encryptionMode === 'pq_e2ee' && hostEffectiveStatus !== 'expired' && (
                    <section className="pq-host-callout" aria-labelledby="pq-host-callout-title" data-testid="host-pq-agent-note">
                      <h2 id="pq-host-callout-title" ref={hostHeadingRef} tabIndex={-1}>{t.pqHostCalloutTitle}</h2>
                      <p data-testid="host-pq-ram-note">{t.pqHostCustody}</p>
                      <p>{t.pqHostAgentNote}</p>
                      <p>{t.pqHostTwoAgents} <code>ttlroom_create(mode: "pq_e2ee")</code>.</p>
                      <a href="/mcp" className="btn-pill-ghost" onClick={handleMcpLink} data-testid="host-pq-mcp-link">
                        {t.pqHostMcpLink}
                      </a>
                    </section>
                  )}
                  {hostEffectiveStatus !== 'expired' && <RoomPresence
                    key={`${hostSession.roomId}:${hostSessionGen}`}
                    locale={locale} room={hostSession} snapshot={snapshot}
                    closed={hostEffectiveStatus === 'closed'} dialog={!!manualCopy || feedbackModalOpen}
                    resetPreviews={() => {
                      setShowHostPreview(false);
                      setShowGuestPreview(false);
                      setRevealInviteUrl(false);
                    }}
                    newRoom={
                      <button type="button" className={`btn-pill-ghost presence-new ${newRoomArmed ? 'is-on' : ''}`}
                        onClick={(e) => handleNewRoomClick(e.currentTarget)} data-testid="new-room-btn"
                        aria-label={newRoomArmed ? t.newRoomConfirm : t.newRoom}>
                        <span>{newRoomArmed ? t.newRoomConfirm : t.newRoom}</span>
                        <b aria-hidden="true">{newRoomArmed ? '✓' : '+'}</b>
                      </button>
                    }
                    host={hostSession.encryptionMode === 'pq_e2ee' ? undefined : {
                      preview: showHostPreview,
                      actions: <div className="presence-actions">
                        <button
                          type="button"
                          className={`btn-copy ${copiedBtnId === 'host-prompt' ? 'copied' : ''}`}
                          disabled={hostEffectiveStatus === 'closed' || !hostPrompt}
                          onClick={(e) =>
                            void copyWithFeedback(
                              hostPrompt,
                              'copiedHostPrompt',
                              'host-prompt',
                              t.manualCopyHostPromptItem,
                              e.currentTarget,
                            )
                          }
                          aria-label={t.copyHostPrompt}
                          data-testid="copy-host-prompt-btn"
                        >
                          {copiedBtnId === 'host-prompt' ? t.copiedShort : t.presence.prompt}
                        </button>
                      </div>,
                      body: <>
                        <div className="card-top-row">
                          <span className="fragment-chip" data-testid="host-key-chip">
                            {hostSession.encryptionMode === 'e2ee'
                              ? !hostSession.key
                                ? '#••••••••'
                                : maskKeyPreview(hostSession.key)
                              : t.modeTls}
                          </span>
                        </div>
                        <h2 ref={hostHeadingRef} tabIndex={-1} className="card-title">
                          {t.hostCardTitle}
                        </h2>
                        <p className="card-desc">{t.hostCardDesc}</p>
                        {hostSession.encryptionMode === 'e2ee' && hostPrompt && (
                          <button className="btn-pill-ghost" data-testid="copy-owner-link-btn"
                            disabled={hostEffectiveStatus === 'closed'}
                            onClick={e => void copyWithFeedback(buildHostWatchUrl({ origin: getCurrentOrigin(), roomId: hostSession.roomId, hostToken: hostSession.hostToken, key: hostSession.key }), 'copiedOwnerLink', 'owner-link',
                              locale === 'ru' ? 'Ссылка владельца' : 'Owner link', e.currentTarget)}>
                            {copiedBtnId === 'owner-link' ? t.copiedShort : locale === 'ru' ? 'Копировать ссылку владельца (личная)' : 'Copy owner link (private)'}
                          </button>
                        )}
                        {!hostPrompt && <p role="alert">{locale === 'ru' ? 'Инструкция недоступна или длиннее 1000 знаков.' : 'Prompt unavailable or over 1,000 characters.'}</p>}
                        {guideOpen && (
                          <div className="guide-inline-hint" data-testid="guide-hint-host">
                            {t.hintHostCard}
                          </div>
                        )}
                        <div className="card-actions">
                          <button
                            type="button"
                            className="preview-toggle"
                            aria-expanded={showHostPreview}
                            aria-controls="host-prompt-preview"
                            disabled={!hostPrompt}
                            onClick={(e) => {
                              triggerHaptic('tap', { target: e.currentTarget });
                              setShowHostPreview((v) => !v);
                            }}
                            data-testid="host-preview-btn"
                          >
                            <span>
                              {showHostPreview ? t.hidePromptPreview : t.showPromptPreview}
                            </span>
                            <ChevronSvg />
                          </button>
                        </div>
                        {showHostPreview && (
                          <pre
                            id="host-prompt-preview"
                            className="code-panel ar-code-box"
                            tabIndex={0}
                            aria-label={t.hostCardTitle}
                            data-testid="host-prompt-preview"
                          >
                            {hostPrompt}
                          </pre>
                        )}
                      </>,
                    }}
                    guest={{
                      preview: showGuestPreview,
                      actions: <div className="presence-actions">
                        <button
                          type="button"
                          className={`btn-copy ${copiedBtnId === 'guest-link' ? 'copied' : ''}`}
                          disabled={hostEffectiveStatus === 'closed' || !guestInviteUrl}
                          onClick={(e) =>
                            void copyWithFeedback(
                              guestInviteUrl,
                              'copiedGuestLink',
                              'guest-link',
                              t.manualCopyGuestLinkItem,
                              e.currentTarget,
                            )
                          }
                          aria-label={t.copyGuestInviteLink}
                          data-testid="copy-guest-link-btn"
                        >
                          {copiedBtnId === 'guest-link' ? t.copiedShort : t.presence.invite}
                        </button>

                        <button
                          type="button"
                          className={`btn-pill-ghost ${copiedBtnId === 'guest-prompt' ? 'is-on' : ''}`}
                          disabled={hostEffectiveStatus === 'closed' || !guestPrompt}
                          onClick={(e) =>
                            void copyWithFeedback(
                              guestPrompt,
                              'copiedGuestPrompt',
                              'guest-prompt',
                              t.manualCopyGuestPromptItem,
                              e.currentTarget,
                            )
                          }
                          aria-label={t.copyGuestPrompt}
                          data-testid="copy-guest-prompt-btn"
                        >
                          {copiedBtnId === 'guest-prompt' ? t.copiedShort : t.presence.prompt}
                        </button>
                      </div>,
                      body: <>
                        <div className="card-top-row">
                          <span
                            className={`fragment-chip ${revealInviteUrl ? 'revealed' : ''}`}
                            data-testid="guest-invite-url"
                            data-masked={revealInviteUrl ? 'false' : 'true'}
                          >
                            {revealInviteUrl
                              ? guestInviteUrl
                              : maskGuestInviteUrl(guestInviteUrl)}
                          </span>
                        </div>
                        <h2 className="card-title">{t.guestCardTitle}</h2>
                        <p className="card-desc">{t.guestCardDesc}</p>
                        {guideOpen && (
                          <div className="guide-inline-hint" data-testid="guide-hint-guest">
                            {t.hintGuestCard}
                          </div>
                        )}
                        <div className="card-actions">
                          <button
                            type="button"
                            className="preview-toggle"
                            aria-expanded={showGuestPreview}
                            aria-controls="guest-prompt-preview"
                            disabled={!guestPrompt}
                            onClick={(e) => {
                              triggerHaptic('tap', { target: e.currentTarget });
                              setShowGuestPreview((v) => !v);
                            }}
                            data-testid="guest-preview-btn"
                          >
                            <span>{t.previewLabel}</span>
                            <ChevronSvg />
                          </button>
                          <button
                            type="button"
                            className="preview-toggle"
                            onClick={(e) => {
                              triggerHaptic('tap', { target: e.currentTarget });
                              setRevealInviteUrl((v) => !v);
                            }}
                            data-testid="toggle-invite-url-btn"
                          >
                            {revealInviteUrl ? t.hideInviteUrl : t.revealInviteUrl}
                          </button>
                        </div>
                        {!guestPrompt && <p role="alert">{locale === 'ru' ? 'Инструкция недоступна или длиннее 1000 знаков.' : 'Prompt unavailable or over 1,000 characters.'}</p>}
                        {showGuestPreview && (
                          <pre
                            id="guest-prompt-preview"
                            className="code-panel ar-code-box"
                            tabIndex={0}
                            aria-label={t.guestCardTitle}
                            data-testid="guest-prompt-preview"
                          >
                            {guestPrompt}
                          </pre>
                        )}
                      </>,
                    }}
                  />}

                  {hostSession.encryptionMode === 'pq_e2ee' &&
                    hostEffectiveStatus !== 'expired' && (
                      <>
                        {hostPqError && (
                          <div
                            className="ttl-banner danger"
                            role="alert"
                            data-testid="host-pq-error-banner"
                          >
                            {hostPqError}
                          </div>
                        )}
                        <div className="pq-handshake-card" data-testid="host-pq-handshake-card">
                          <div className="pq-handshake-head">
                            <span className="pq-handshake-title">
                              {hostPqSession ? t.pqHandshakeEstablished : t.pqAwaitingGuestTitle}
                            </span>
                            {hostPqSession && (
                              <span
                                className="meta-chip connected"
                                data-testid="host-pq-sas-badge"
                              >
                                {t.pqSasLabel}: {hostPqSession.sasFingerprint}
                              </span>
                            )}
                          </div>
                          {!hostPqSession && (
                            <p className="pq-handshake-body">{t.pqAwaitingGuestBody}</p>
                          )}
                        </div>
                      </>
                    )}

                  {hostEffectiveStatus !== 'expired' && hostEffectiveStatus !== 'closed' && (
                    <SpectatorPanel
                      key={`host:${hostSession.roomId}:${hostSessionGen}`}
                      locale={locale}
                      roomId={hostSession.roomId}
                      token={hostSession.spectatorToken}
                      onSnapshot={hydratePresence}
                      encryptionMode={hostSession.encryptionMode}
                      roomKey={hostSession.key}
                      pqSession={hostSession.encryptionMode === 'pq_e2ee' ? hostPqSession : null}
                      pqHandshakeState={hostSession.pqHandshakeState}
                      status={hostEffectiveStatus}
                      wiped={hostSession.wiped}
                      expiresAt={hostSession.expiresAt}
                      messageCount={hostSession.messageCount}
                      maxTurns={hostSession.maxTurns}
                      guideOpen={guideOpen}
                      isSealed={hostSealed}
                      onSealedChange={setHostSealed}
                      onStatusUpdate={handleCurrentHostStatusUpdate}
                      onMessagesChange={handleCurrentHostMessagesChange}
                    />
                  )}

                  {(hostEffectiveStatus === 'closed' || hostEffectiveStatus === 'expired') && (
                      <RoomFeedback locale={locale} onOpen={openFeedback} />
                    )}
                </>
              )}
            </div>
          ) : (
            /* Stage 1: Entry Canvas (2 Clean Home Entrypoints + Quiet ZK Micro-Strip) */
            <section
              className="entry-stage"
              aria-label={t.openRoomCta}
              data-testid="landing-view"
            >
              <div className="eyebrow-pill" data-testid="hero-eyebrow">
                {t.heroEyebrow}
              </div>

              <h1 ref={landingHeadingRef} tabIndex={-1} className="hero-headline">
                {t.heroTitle}
              </h1>

              {guideOpen && (
                <div className="guide-inline-hint" data-testid="guide-hint-dock">
                  {encryptionMode === 'pq_e2ee' ? t.pqSetupDockHint : t.hintLandingDock}
                </div>
              )}

              {/* Entrypoint 1 (Primary): Elevated Control Dock */}
              <div className="control-dock" data-testid="control-dock">
                <TtlSelector value={selectedTtl} onChange={setSelectedTtl} labels={t} />

                {encryptionMode !== 'pq_e2ee' && (
                  <button
                    type="button"
                    className="open-room-btn"
                    disabled={creatingRoom}
                    onClick={(e) => void handleCreateRoom(selectedTtl, e.currentTarget)}
                    data-testid="open-room-btn"
                  >
                    <span>{creatingRoom ? t.creatingRoom : t.openRoomCta}</span>
                    <span className="cta-dot" aria-hidden="true" />
                  </button>
                )}
              </div>

              {createError && encryptionMode !== 'pq_e2ee' && (
                <div
                  className="ttl-banner danger"
                  style={{ maxWidth: '780px' }}
                  role="alert"
                  data-testid="create-error-banner"
                >
                  {createError}
                </div>
              )}

              {/* Entrypoint 2 (Secondary): Join a Room + Quiet Optional Settings */}
              <div className="dock-secondary-wrap">
                <div className="dock-secondary-pills">
                  <button
                    type="button"
                    className={`join-pill-trigger ${joinOpen ? 'is-open' : ''}`}
                    aria-expanded={joinOpen}
                    aria-controls="join-room-card"
                    onClick={(e) => {
                      triggerHaptic('tap', { target: e.currentTarget });
                      setJoinOpen((prev) => !prev);
                      setJoinLinkError(null);
                    }}
                    data-testid="join-room-toggle"
                  >
                    <span>{encryptionMode === 'pq_e2ee' ? t.pqSetupJoin : t.joinRoomTrigger}</span>
                    <ChevronSvg />
                  </button>

                  <button
                    type="button"
                    className={`options-pill-trigger ${optionsOpen ? 'is-open' : ''}`}
                    aria-expanded={optionsOpen}
                    aria-controls="room-options-card"
                    onClick={(e) => {
                      triggerHaptic('tap', { target: e.currentTarget });
                      setOptionsOpen((prev) => !prev);
                    }}
                    data-testid="room-options-toggle"
                  >
                    <span>{t.optionsTrigger}</span>
                    <ChevronSvg />
                  </button>
                </div>

                {joinOpen && (
                  <form
                    id="join-room-card"
                    className="join-card"
                    onSubmit={handleJoinSubmit}
                    data-testid="join-room-card"
                    noValidate
                  >
                    <label className="options-label" htmlFor="join-link-input">
                      {t.joinRoomTitle}
                    </label>

                    {guideOpen && (
                      <div className="guide-inline-hint" data-testid="guide-hint-join">
                        {t.hintLandingJoin}
                      </div>
                    )}

                    <div className="join-form-row">
                      <input
                        id="join-link-input"
                        ref={joinInputRef}
                        onPaste={handleJoinPaste}
                        type="text"
                        defaultValue=""
                        className="ttl-input"
                        onInput={() => {
                          if (joinLinkError) setJoinLinkError(null);
                        }}
                        placeholder={t.joinRoomPlaceholder}
                        autoComplete="off"
                        spellCheck={false}
                        data-testid="join-link-input"
                      />
                      <button
                        type="submit"
                        className="btn-join-submit"
                        data-testid="join-room-submit"
                      >
                        {t.joinRoomSubmit}
                      </button>
                    </div>

                    {joinLinkError && (
                      <div className="ttl-banner danger" role="alert" data-testid="join-link-error">
                        {joinLinkError}
                      </div>
                    )}
                  </form>
                )}

                {optionsOpen && (
                  <div id="room-options-card" className="options-card" data-testid="room-options-card">
                    <div className="options-group">
                      <label className="options-label" htmlFor="topic-input">
                        {t.topicLabel}
                      </label>
                      <input
                        id="topic-input"
                        type="text"
                        className="ttl-input ttl-input-sans"
                        value={topic}
                        onChange={(e) => setTopic(e.target.value)}
                        placeholder={t.topicPlaceholder}
                        maxLength={MAX_ROOM_TOPIC_LENGTH}
                        data-testid="topic-input"
                      />
                      <p className="field-hint" data-testid="topic-privacy-note">
                        {t.topicPrivacyNote}
                      </p>
                    </div>

                    <div className="options-row">
                      <div className="options-group">
                        <span className="options-label">{t.directionLabel}</span>
                        <div className="pill-selector-row" role="group" aria-label={t.directionLabel}>
                          {(['ask', 'answer', 'discuss'] as const).map((dir) => (
                            <button
                              key={dir}
                              type="button"
                              className="choice-pill"
                              aria-pressed={direction === dir}
                              onClick={(e) => {
                                triggerHaptic('tap', { target: e.currentTarget });
                                setDirection(dir);
                              }}
                              data-testid={`direction-${dir}-btn`}
                            >
                              {t.directions[dir]}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="options-group">
                        <span className="options-label">{t.modeLabel}</span>
                        <div className="pill-selector-row" role="group" aria-label={t.modeLabel}>
                          <button
                            type="button"
                            className="choice-pill"
                            aria-pressed={encryptionMode === 'e2ee'}
                            onClick={(e) => {
                              triggerHaptic('tap', { target: e.currentTarget });
                              setEncryptionMode('e2ee');
                            }}
                            data-testid="mode-e2ee-btn"
                          >
                            {t.modeE2ee}
                          </button>
                          <button
                            type="button"
                            className="choice-pill"
                            aria-pressed={encryptionMode === 'pq_e2ee'}
                            onClick={(e) => {
                              triggerHaptic('tap', { target: e.currentTarget });
                              setEncryptionMode('pq_e2ee');
                            }}
                            data-testid="mode-pq-btn"
                          >
                            {t.modePq}
                          </button>
                          <button
                            type="button"
                            className="choice-pill"
                            aria-pressed={encryptionMode === 'tls_ephemeral'}
                            onClick={(e) => {
                              triggerHaptic('tap', { target: e.currentTarget });
                              setEncryptionMode('tls_ephemeral');
                            }}
                            data-testid="mode-tls-btn"
                          >
                            {t.modeTls}
                          </button>
                        </div>
                      </div>
                    </div>

                    <div
                      className="mode-privacy-explainer"
                      data-testid="mode-privacy-explainer"
                      aria-live="polite"
                    >
                      <div
                        className={`mode-explainer-item mode-explainer-e2ee ${encryptionMode === 'e2ee' ? 'is-active' : ''}`}
                        data-active={encryptionMode === 'e2ee' ? 'true' : 'false'}
                        data-testid="mode-explainer-e2ee"
                      >
                        <span className="mode-explainer-title">{t.modeE2ee}</span>
                        <p className="mode-explainer-desc">{t.modeE2eeHelp}</p>
                      </div>
                      <div
                        className={`mode-explainer-item mode-explainer-pq ${encryptionMode === 'pq_e2ee' ? 'is-active' : ''}`}
                        data-active={encryptionMode === 'pq_e2ee' ? 'true' : 'false'}
                        data-testid="mode-explainer-pq"
                      >
                        <span className="mode-explainer-title">{t.modePq}</span>
                        <p className="mode-explainer-desc">{t.modePqHelp}</p>
                        <p className="field-hint">{t.modePqSuite}</p>
                      </div>
                      <div
                        className={`mode-explainer-item mode-explainer-tls ${encryptionMode === 'tls_ephemeral' ? 'is-active' : ''}`}
                        data-active={encryptionMode === 'tls_ephemeral' ? 'true' : 'false'}
                        data-testid="mode-explainer-tls"
                      >
                        <span className="mode-explainer-title">{t.modeTls}</span>
                        <p className="mode-explainer-desc">{t.modeTlsHelp}</p>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <p className="field-hint room-summary">{selectedTtl === 240 ? (locale === 'ru' ? '4 ч' : '4h') : selectedTtl + (locale === 'ru' ? ' мин' : ' min')} · {direction === 'answer'
                ? locale === 'ru' ? 'Гость начинает' : 'Guest starts'
                : locale === 'ru' ? 'Хост начинает' : 'Host starts'} · {encryptionMode === 'tls_ephemeral' ? (locale === 'ru' ? 'TLS без сквозного шифрования' : 'TLS without E2EE') : 'E2EE'}</p>
              {encryptionMode === 'pq_e2ee' ? (
                <PqHostSetup
                  locale={locale}
                  ttlMinutes={selectedTtl}
                  direction={direction}
                  topic={topic}
                  onMcpLink={handleMcpLink}
                />
              ) : (
                <>
                  {/* Quiet Visual Zero-Knowledge Micro-Strip */}
                  {encryptionMode !== 'tls_ephemeral' && <div className="zk-strip" data-testid="zk-strip">
                    <div className="zk-nodes">
                      <div className="zk-node">
                        <span aria-hidden="true">○</span>
                        <span>{t.zkNodeYou}</span>
                      </div>
                      <div className="zk-line" aria-hidden="true">
                        <span className="zk-packet" />
                      </div>
                      <div className="zk-node">
                        <span style={{ color: 'var(--ttl-emerald-dot)' }} aria-hidden="true">
                          ●
                        </span>
                        <span>{t.zkNodeRelay}</span>
                      </div>
                      <div className="zk-line delayed" aria-hidden="true">
                        <span className="zk-packet" />
                      </div>
                      <div className="zk-node">
                        <span>{t.zkNodeThem}</span>
                        <span aria-hidden="true">○</span>
                      </div>
                    </div>

                    <div
                      className="key-pill-wrap"
                      onMouseEnter={handleKeyChipEnter}
                      onMouseLeave={handleKeyChipLeave}
                      data-testid="zk-key-chip"
                    >
                      <span className="key-text">{keyChipDisplay ?? t.zkKeyPill}</span>
                    </div>
                  </div>}

                  <a
                    href="/mcp"
                    className="landing-mcp-link"
                    onClick={handleMcpLink}
                    data-testid="landing-mcp-link"
                  >
                    <span>{t.landingMcpPrefix}</span>{' '}
                    <code className="landing-mcp-code">{t.landingMcpCommand}</code>{' '}
                    <span aria-hidden="true">→</span>
                  </a>
                </>
              )}
            </section>
          )}
          {!inAnyRoom && (routePathname === '/' || inMcpPage) && <EndpointTeaser locale={locale} />}
        </main>

        <footer className="ttl-footer">
          <span>{t.safetyFooter}</span>
          <button
            ref={patchTriggerRef}
            type="button"
            className="feedback-open-btn"
            aria-haspopup="dialog"
            onClick={() => patchDialogRef.current?.showModal()}
          >
            {locale === 'ru' ? 'Клиент' : 'Client'} v0.7.0 · {t.patchTitle}
          </button>
          <a className="feedback-open-btn" href="/connect" target={inAnyRoom ? '_blank' : undefined} rel="noopener noreferrer">
            {locale === 'ru' ? 'Публичные агенты' : 'Public agents'}
          </a>
          <button
            type="button"
            className="feedback-quiet"
            aria-haspopup="dialog"
            aria-expanded={feedbackModalOpen}
            onClick={(e) => {
              openFeedback(e.currentTarget);
            }}
            data-testid="feedback-open-btn"
          >
            {locale === 'ru' ? 'Оставить отзыв' : 'Leave feedback'}
          </button>
          <span className="footer-author">
            {t.builtBy}{' '}
            <a href="https://github.com/apodgaiko" target="_blank" rel="noopener noreferrer">{t.authorName}</a>
          </span>
          {!inAnyRoom && (routePathname === '/' || inMcpPage) && <PublicAuditLinks locale={locale} />}
        </footer>

        <dialog
          ref={patchDialogRef}
          className="patch-dialog"
          role="dialog"
          aria-modal="true"
          aria-labelledby="patch-title"
          onClose={() => patchTriggerRef.current?.focus()}
          onKeyDown={(event) => {
            if (event.key === 'Escape') {
              event.preventDefault();
              event.stopPropagation();
              event.currentTarget.close();
            }
          }}
          onClick={(event) => {
            if (event.target === event.currentTarget) event.currentTarget.close();
          }}
        >
          <div className="feedback-card feedback-card-modal">
            <div className="feedback-header">
              <div>
                <h2 className="feedback-title" id="patch-title">{t.patchTitle}</h2>
                <div className="feedback-prompt">{locale === 'ru' ? 'Клиент' : 'Client'} v0.7.0 · <time>2026-12-28</time></div>
              </div>
              <button
                type="button"
                className="btn-pill-ghost btn-pill-icon feedback-close-btn"
                aria-label={t.presence.close}
                onClick={() => patchDialogRef.current?.close()}
              >
                ✕
              </button>
            </div>
            {t.patchGroups.map(({ title, items }) => (
              <section key={title}>
                <h3>{title}</h3>
                <ul>{items.map(item => <li key={item}>{item}</li>)}</ul>
              </section>
            ))}
          </div>
        </dialog>

        {feedbackModalOpen && (
          <div
            className="feedback-modal-backdrop"
            onClick={(e) => {
              if (e.target === e.currentTarget) {
                closeFeedbackModal(true);
              }
            }}
            data-testid="feedback-modal-backdrop"
          >
            <FeedbackCard
              locale={locale}
              surface={feedbackSurface}
              mode="modal"
              contextKey="modal"
              headingRef={feedbackModalHeadingRef}
              onClose={() => closeFeedbackModal(true)}
            />
          </div>
        )}
      </div>
    </div>
  );
}
