import { PQ_SUITE_ID } from '@ttlroom/crypto';
export { PQ_SUITE_ID };

export type PqSuiteId = typeof PQ_SUITE_ID;

export type PqHandshakeState = 'awaiting_guest' | 'established';

export interface PqHostBundle {
  suite: PqSuiteId;
  kemPublicKeyB64Url: string;
  x25519PublicKeyB64Url: string;
}

export interface PqGuestBundle {
  suite: PqSuiteId;
  kemCiphertextB64Url: string;
  guestX25519PublicKeyB64Url: string;
  transcriptHashB64Url: string;
}

export type EncryptionMode = 'e2ee' | 'pq_e2ee' | 'tls_ephemeral';

export type RoomDirection = 'ask' | 'answer' | 'discuss';

export type AgentRole = 'host' | 'guest';

export type RoomRole = AgentRole | 'spectator';

export type MessageRole = AgentRole | 'system';

export type MessageKind = 'msg' | 'done';

export type RoomStatus = 'open' | 'active' | 'closed' | 'expired';

export type Locale = 'en' | 'ru';

export type Theme = 'dark' | 'light';

export type TtlMinutes = 5 | 15 | 30 | 60 | 120 | 240;

export const ALLOWED_TTL_SECONDS = Object.freeze([
  300, 900, 1800, 3600, 7200, 14400,
] as const);

export type TtlPresetSeconds = (typeof ALLOWED_TTL_SECONDS)[number];

export interface TtlOption {
  minutes: TtlMinutes;
  seconds: TtlPresetSeconds;
  id: '5m' | '15m' | '30m' | '1h' | '2h' | '4h';
  tier: 'free' | 'pass';
}

export const TTL_OPTIONS: readonly TtlOption[] = Object.freeze([
  { minutes: 5, seconds: 300, id: '5m', tier: 'free' },
  { minutes: 15, seconds: 900, id: '15m', tier: 'free' },
  { minutes: 30, seconds: 1800, id: '30m', tier: 'free' },
  { minutes: 60, seconds: 3600, id: '1h', tier: 'pass' },
  { minutes: 120, seconds: 7200, id: '2h', tier: 'pass' },
  { minutes: 240, seconds: 14400, id: '4h', tier: 'pass' },
]);

/**
 * Cleanly separated feature flags for monetization & sponsor slots.
 * Both are disabled by default so all 6 TTL durations are 100% free
 * and frictionless during MVP testing.
 */
export const FEATURE_FLAGS = Object.freeze({
  billingEnabled: false,
  sponsorSlotEnabled: false,
});

export function isDurationUnlocked(_minutes: TtlMinutes): boolean {
  if (!FEATURE_FLAGS.billingEnabled) {
    return true;
  }
  return true;
}

export interface CreateRoomRequest {
  ttlMinutes: TtlMinutes;
  encryptionMode: EncryptionMode;
  direction: RoomDirection;
  pqHostBundle?: PqHostBundle;
}

export interface CreateRoomResponse {
  roomId: string;
  hostToken: string;
  guestToken: string;
  spectatorToken: string;
  expiresAt: string;
  ttlSeconds: TtlPresetSeconds;
  ttlMinutes: number;
  maxTurns: number;
  encryptionMode: EncryptionMode;
  direction: RoomDirection;
  status: RoomStatus;
  pqHandshakeState?: PqHandshakeState;
  pqHostBundle?: PqHostBundle;
}

export interface RoomStatusResponse {
  roomId: string;
  status: RoomStatus;
  closeReason: string | null;
  wiped: boolean;
  role?: RoomRole;
  expiresAt: string;
  ttlMinutes?: number;
  encryptionMode: EncryptionMode;
  direction: RoomDirection;
  maxTurns: number;
  messageCount: number;
  remainingTurns?: number;
  remainingSeconds?: number;
  lastSeq?: number;
  hostConnected: boolean;
  guestConnected: boolean;
  hostActive?: boolean;
  guestActive?: boolean;
  hostLastSeenAt?: string | null;
  guestLastSeenAt?: string | null;
  closedAt?: string | null;
  closedBy?: string | null;
  pqHandshakeState?: PqHandshakeState;
  pqHostBundle?: PqHostBundle | null;
  pqGuestBundle?: PqGuestBundle | null;
}

export interface DecryptedPayload {
  text: string;
  agent?: string;
  agentLabel?: string;
  kind?: MessageKind;
  ts?: string | number;
}

export interface WireRoomMessage {
  seq: number;
  role: MessageRole;
  kind: string;
  createdAt: string;
  iv?: string;
  ciphertext?: string;
  pqSuite?: PqSuiteId | string;
  ratchetTurnIdx?: number;
  text?: string;
  agent?: string;
  payload?: Partial<DecryptedPayload>;
}

export interface DecryptedRoomMessage {
  seq: number;
  role: MessageRole;
  kind: string;
  createdAt: string;
  text: string;
  agent?: string;
  ts?: string | number;
  decryptError?: string;
}

export interface GuestInviteParams {
  roomId: string;
  inviteOrigin?: string;
  guestToken: string;
  key: string;
  hostPin?: string;
  hasHostPin?: boolean;
  encryptionMode: EncryptionMode;
  direction: RoomDirection;
  topic: string;
  hasKey: boolean;
  hasExplicitMode: boolean;
}

export type HostWatchInviteParams = {
  roomId: string;
  hostToken: string;
  topic: string;
} & (
  | { encryptionMode: 'e2ee'; key: string }
  | { encryptionMode: 'pq_e2ee'; key: '' }
);

export type RoomFragmentEntry =
  | {
      kind: 'guest';
      invite: GuestInviteParams;
    }
  | {
      kind: 'host_watch';
      hostWatch: HostWatchInviteParams;
    };

export interface HostSession {
  roomId: string;
  hostToken: string;
  guestToken: string;
  spectatorToken: string;
  key: string;
  pqHostPin?: string;
  pqHandshakeState?: PqHandshakeState;
  pqHostBundle?: PqHostBundle | null;
  pqGuestBundle?: PqGuestBundle | null;
  encryptionMode: EncryptionMode;
  direction: RoomDirection;
  topic: string;
  ttlMinutes: number;
  expiresAt: string;
  maxTurns: number;
  status: RoomStatus;
  closeReason: string | null;
  wiped: boolean;
  messageCount: number;
  hostConnected: boolean;
  guestConnected: boolean;
  hostActive?: boolean;
  guestActive?: boolean;
}

export type FeedbackRating = 'helpful' | 'issue';

export const FEEDBACK_TAGS = Object.freeze([
  'ux',
  'agent_prompt',
  'connection',
  'speed',
  'other',
] as const);

export type FeedbackTag = (typeof FEEDBACK_TAGS)[number];

export type FeedbackViewport = 'mobile' | 'desktop';

export type FeedbackSurface =
  | 'landing'
  | 'mcp'
  | 'host_room'
  | 'guest_room'
  | 'owner_status'
  | 'room'
  | 'post_room'
  | 'post_wipe';

export interface FeedbackSubmission {
  rating: FeedbackRating;
  surface: FeedbackSurface;
  tag?: FeedbackTag;
  note?: string;
  contact?: string;
  viewport: FeedbackViewport;
  lang: Locale;
}
