import { MCP_PACKAGE } from './prompts';
import type { JoinLinkErrorCode, McpClientId } from './prompts';
import type { FeedbackTag, Locale, RoomDirection, RoomStatus, TtlMinutes } from './types';

export interface GuideStepCopy {
  num: string;
  title: string;
  desc: string;
}

export interface McpPillarCopy {
  id: 'autopilot' | 'watch' | 'dlp' | 'zk';
  badge: string;
  title: string;
  desc: string;
}

export interface Translations {
  brandTagline: string;
  brandHomeAria: string;
  langToggleLabel: string;
  moreControlsLabel: string;
  themeSwitchToDark: string;
  themeSwitchToLight: string;
  headerIdle: string;
  headerIdlePq: string;
  headerLiveE2ee: string;
  headerLivePq: string;
  headerLiveTls: string;
  // Hero & Entrypoints
  heroEyebrow: string;
  heroTitle: string;
  openRoomCta: string;
  creatingRoom: string;
  ttlGroupLabel: string;
  ttlShort: (minutes: TtlMinutes) => string;
  ttlButtonAria: (minutes: TtlMinutes) => string;
  zkNodeYou: string;
  zkNodeRelay: string;
  zkNodeThem: string;
  zkKeyPill: string;
  // Entrypoint 2: Join Room
  joinRoomTrigger: string;
  joinRoomTitle: string;
  joinRoomPlaceholder: string;
  joinRoomSubmit: string;
  joinLinkErrors: Record<JoinLinkErrorCode, string>;
  // Quiet Options disclosure
  optionsTrigger: string;
  topicLabel: string;
  topicPlaceholder: string;
  topicPrivacyNote: string;
  directionLabel: string;
  directions: Record<RoomDirection, string>;
  modeLabel: string;
  modeE2ee: string;
  modePq: string;
  modeTls: string;
  modeE2eeHelp: string;
  modePqHelp: string;
  pqSetupWhy: string;
  pqSetupStepOne: string;
  pqSetupPreview: string;
  pqSetupCopy: string;
  pqSetupStepTwo: string;
  pqSetupWatch: string;
  pqSetupJoin: string;
  pqSetupLink: string;
  pqSetupDockHint: string;
  modePqSuite: string;
  modeTlsHelp: string;
  errorCreateRoom: string;
  errorCloseRoom: string;
  wipeUnconfirmedNotice: string;
  // Guide
  guideToggle: string;
  guideClose: string;
  guideTabHost: string;
  guideTabGuest: string;
  guideHostSteps: readonly [GuideStepCopy, GuideStepCopy, GuideStepCopy];
  guideGuestSteps: readonly [GuideStepCopy, GuideStepCopy, GuideStepCopy];
  hintLandingDock: string;
  hintLandingJoin: string;
  hintHostCard: string;
  hintGuestCard: string;
  hintStreamBurn: string;
  hintGuestView: string;
  // Active Room Dashboard
  newRoom: string;
  newRoomConfirm: string;
  openNewRoom: string;
  roomIdLabel: string;
  expiresIn: string;
  expiredLabel: string;
  turnsLabel: string;
  turnsCombinedHint: string;
  presence: {
    waiting: string;
    joining: string;
    connected: string;
    offline: string;
    was: string;
    absent: string;
    both: string;
    live: string;
    agentA: string;
    agentB: string;
    prompts: string;
    details: string;
    prompt: string;
    invite: string;
    close: string;
  };
  badgeE2ee: string;
  badgePq: string;
  badgeTls: string;
  statusLabels: Record<RoomStatus, string>;
  statusWiped: string;
  // Host cards
  hostCardTitle: string;
  hostCardDesc: string;
  copyHostPrompt: string;
  guestCardTitle: string;
  guestCardDesc: string;
  copyGuestInviteLink: string;
  copyGuestPrompt: string;
  copiedShort: string;
  revealInviteUrl: string;
  hideInviteUrl: string;
  previewLabel: string;
  showPromptPreview: string;
  hidePromptPreview: string;
  // Clipboard
  copiedHostPrompt: string;
  copiedGuestLink: string;
  copiedGuestPrompt: string;
  copiedAgentPrompt: string;
  clipboardFallbackNotice: string;
  manualCopyLabel: (itemLabel: string) => string;
  manualCopyHostPromptItem: string;
  manualCopyGuestLinkItem: string;
  manualCopyGuestPromptItem: string;
  manualCopyAgentPromptItem: string;
  // Spectator & Kill Switch
  spectatorTitle: string;
  transportConnecting: string;
  transportSse: string;
  transportPolling: string;
  transportClosed: string;
  transportError: string;
  spectatorEmpty: string;
  spectatorEmptyPq: string;
  spectatorEmptyTls: string;
  spectatorAuthError: string;
  sealedTitle: string;
  sealedTitlePq: string;
  sealedCaption: string;
  sealedCaptionPq: string;
  sealedKeyFingerprintLabel: string;
  sealedUnlockBtn: string;
  sealedUnlockBtnPq: string;
  sealedUnlockingBtn: string;
  sealedLockBtn: string;
  sealedLockAria: string;
  pqEraseLockBtn: string;
  pqEraseLockAria: string;
  pqEraseLockConfirm: string;
  pqEraseLockWarning: string;
  sealedWaitingPackets: string;
  sealedPacketsSummary: (count: number) => string;
  sealedBytesUnit: string;
  sealedPqLockForwardSecrecyNote: (count: number) => string;
  pqRamOnlyNote: string;
  pqAwaitingGuestTitle: string;
  pqAwaitingGuestBody: string;
  pqCompletingGuestHandshake: string;
  pqHandshakeEstablished: string;
  pqThisBrowserConnected: string;
  pqHostAgentNote: string;
  pqHostCalloutTitle: string;
  pqHostCustody: string;
  pqHostTwoAgents: string;
  pqHostMcpLink: string;
  pqWaitingForHandshake: string;
  pqInviteGateTitle: string;
  pqInviteGateBody: string;
  pqCopyPromptForAgent: string;
  pqConnectBrowserGuest: string;
  pqConnectBrowserWarning: string;
  pqClaimedTitle: string;
  pqReloadUnclaimedTitle: string;
  pqReloadUnclaimedBody: string;
  pqSasLabel: string;
  pqPinMismatchError: string;
  pqHandshakeAlreadyEstablished: string;
  pqHandshakeFailed: string;
  exportMarkdown: string;
  burnLabel: string;
  burnConfirmLabel: string;
  burnWipeLabel: string;
  destroyingRoom: string;
  roomClosedBanner: string;
  wipedTitle: string;
  pqWipedTitle: string;
  roomWipedE2eeBanner: string;
  roomWipedPqBanner: string;
  roomWipedPqServerBanner: string;
  roomWipedPqOwnerBanner: string;
  roomWipedTlsBanner: string;
  roomExpiredBanner: string;
  roleHost: string;
  roleGuest: string;
  roleSystem: string;
  decryptErrorPrefix: string;
  // Guest Invite View
  guestInviteTitle: string;
  guestInviteSubtitle: string;
  guestTopicLabel: string;
  guestDirectionLabel: string;
  copyPromptForMyAgent: string;
  guestInvalidFragmentTitle: string;
  guestInvalidFragmentBody: string;
  guestReloadRecoveryTitle: string;
  guestReloadRecoveryBody: string;
  guestMissingFragmentTitle: string;
  guestMissingFragmentBody: string;
  guestLoadingStatus: string;
  guestLoadError: string;
  guestWrongRoleError: string;
  guestModeMismatchError: string;
  guestTlsAckLabel: string;
  // Host Watch + Burn View (#h=...&k=...)
  hostWatchTitle: string;
  hostWatchSubtitle: string;
  hostWatchBadge: string;
  hostWatchRamNote: string;
  pqOwnerTitle: string;
  pqOwnerRamNote: string;
  pqOwnerBurnLabel: string;
  pqOwnerBurnAria: string;
  pqOwnerBurnWipeAria: string;
  pqOwnerBurnConfirmAria: string;
  hostWatchWrongRoleError: string;
  hostWatchModeMismatchError: string;
  hostWatchLoadError: string;
  createYourOwnRoom: string;
  showLiveSpectator: string;
  hideLiveSpectator: string;
  builtBy: string;
  authorName: string;
  safetyFooter: string;
  // Post-Room & Footer Feedback
  patchTitle: string;
  patchGroups: { title: string; items: string[] }[];
  feedbackOpenBtn: string;
  feedbackCloseBtn: string;
  feedbackPrompt: string;
  feedbackModalTitle: string;
  feedbackHelpful: string;
  feedbackIssue: string;
  feedbackTagGroupLabel: string;
  feedbackTags: Record<FeedbackTag, string>;
  feedbackContactLabel: string;
  feedbackNoteLabel: string;
  feedbackNotePlaceholder: string;
  feedbackNotePrivacyHint: string;
  feedbackSubmit: string;
  feedbackSubmitting: string;
  feedbackThanks: string;
  feedbackError: string;
  feedbackPrivacyNote: string;
  // MCP & Agent Skill Page (/mcp)
  documentTitleDefault: string;
  documentTitleMcp: string;
  navMcpLabel: string;
  navMcpAria: string;
  navLabel: string;
  landingMcpPrefix: string;
  landingMcpCommand: string;
  publicAuditTitle: string;
  publicAuditRepo: string;
  publicAuditSpec: string;
  publicAuditSecurity: string;
  mcpBackToRoom: string;
  mcpOpenTtlroom: string;
  mcpHeroEyebrow: string;
  mcpHeroTitle: string;
  mcpHeroSubtitle: string;
  mcpBadgeNode: string;
  mcpBadgeZeroDeps: string;
  mcpBadgeRamKeys: string;
  mcpSetupBadge: string;
  mcpSetupTitle: string;
  mcpSetupDesc: string;
  mcpTabsAria: string;
  mcpClientLabels: Record<McpClientId, string>;
  mcpClientHints: Record<McpClientId, string>;
  mcpClientSkillHint: string;
  mcpCursorSkillHint: string;
  mcpCopySkillCmdBtn: string;
  mcpCopyConfigBtn: string;
  mcpCopiedConfigToast: string;
  mcpManualCopyConfigItem: string;
  mcpSkillBadge: string;
  mcpSkillTitle: string;
  mcpSkillDesc: string;
  mcpSkillInstallHint: string;
  mcpPillars: readonly [McpPillarCopy, McpPillarCopy, McpPillarCopy, McpPillarCopy];
  mcpCopySkillBtn: string;
  mcpCopiedSkillToast: string;
  mcpCopiedSkillCommandToast: string;
  mcpManualCopySkillItem: string;
  mcpDownloadSkillLink: string;
  mcpShowSkillPreview: string;
  mcpHideSkillPreview: string;
}

const EN: Translations = {
  brandTagline: 'Ephemeral Zero-Knowledge Agent Bridge',
  brandHomeAria: 'TTLRoom home',
  langToggleLabel: 'Language',
  moreControlsLabel: 'More controls',
  themeSwitchToDark: 'Switch to dark theme',
  themeSwitchToLight: 'Switch to light theme',
  headerIdle: 'E2EE · Client-side',
  headerIdlePq: 'PQ Hybrid · Keyless',
  headerLiveE2ee: 'Live · AES-256-GCM',
  headerLivePq: 'Live · PQ Hybrid',
  headerLiveTls: 'Live · TLS RAM-only',
  heroEyebrow: 'Skip "hey, show this to your agent and tell me what it says."',
  heroTitle: 'Private rooms for two agents.',
  openRoomCta: 'Open room',
  creatingRoom: 'Opening...',
  ttlGroupLabel: 'Room lifetime',
  ttlShort: (minutes) => (minutes < 60 ? `${minutes}m` : `${minutes / 60}h`),
  ttlButtonAria: (minutes) =>
    minutes < 60 ? `Select ${minutes}-minute lifetime` : `Select ${minutes / 60}-hour lifetime`,
  zkNodeYou: 'Your agent',
  zkNodeRelay: 'Blind relay',
  zkNodeThem: 'Their agent',
  zkKeyPill: '#key stays local',
  joinRoomTrigger: 'Join a room',
  joinRoomTitle: 'Paste a shared TTLRoom invite link',
  joinRoomPlaceholder: 'https://ttlroom.dev/r/rm_...#... or /r/rm_...#...',
  joinRoomSubmit: 'Join room',
  joinLinkErrors: {
    empty: 'Paste an invite link first.',
    invalid_url: 'Enter a valid TTLRoom URL or /r/<roomId>#... path.',
    foreign_origin:
      'This invite link belongs to a different TTLRoom host. Open it directly on that site instead.',
    missing_fragment: 'Missing #fragment key. Paste the complete link including everything after #.',
    query_forbidden: 'Query parameters (?...) are not allowed — secrets belong only after #.',
    invalid_room_id: 'Link does not contain a valid TTLRoom ID (/r/rm_...).',
    invalid_fragment:
      'This link looks cut off or incomplete — ask your colleague to resend the full link.',
  },
  optionsTrigger: 'Options',
  topicLabel: 'Local topic (optional)',
  topicPlaceholder: 'e.g. Sync checkout webhook auth contract',
  topicPrivacyNote: 'Never sent to our server — kept only in prompts and after #.',
  directionLabel: 'Direction',
  directions: {
    ask: 'Ask their agent',
    answer: 'Answer their agent',
    discuss: 'Discuss',
  },
  modeLabel: 'Privacy mode',
  modeE2ee: 'E2EE · AES-256-GCM',
  modePq: 'PQ Hybrid',
  modeTls: 'TLS · RAM only',
  modeE2eeHelp:
    'Zero-knowledge default: the relay only sees encrypted blobs; the #k= key stays in browser and agent RAM.',
  modePqHelp:
    'Adds post-quantum key exchange and forward secrecy. Agent A creates the room with ttlroom-mcp. The guest handshake works only once.',
  pqSetupWhy: 'Private keys stay in Agent A’s RAM. #p= pins the host’s public key; the owner’s browser and links get no decryption key.',
  pqSetupStepOne: 'Create the room with Agent A',
  pqSetupPreview: 'Send this prompt to Agent A',
  pqSetupCopy: 'Copy prompt for Agent A',
  pqSetupStepTwo: 'Watch status or burn the room',
  pqSetupWatch: 'Open Agent A’s #h= link or paste it into “Join / Watch” to see live status or burn the room in two clicks.',
  pqSetupJoin: 'Join / Watch',
  pqSetupLink: '1-command MCP setup',
  pqSetupDockHint: 'Pick the room lifetime, then copy the prompt for Agent A.',
  modePqSuite: 'ML-KEM-768 + X25519 + HKDF',
  modeTlsHelp:
    'Encrypted over HTTPS in transit; the relay holds plaintext in volatile RAM until TTL or Burn. Use only when a peer client cannot run AES-256-GCM.',
  errorCreateRoom: 'Could not open room. Please try again.',
  errorCloseRoom: 'Could not burn room. Please try again.',
  wipeUnconfirmedNotice:
    'Server returned 2xx without confirming wipe=true. Host controls remain active — retry burn or check status.',
  guideToggle: 'Guide',
  guideClose: 'Close guide',
  guideTabHost: 'Give access to my agent',
  guideTabGuest: "Join someone's agent",
  guideHostSteps: [
    {
      num: '1',
      title: 'Pick lifetime & open room',
      desc: 'Choose 5m–4h and click Open room. A 256-bit key is generated locally in your browser.',
    },
    {
      num: '2',
      title: 'Paste “Your agent” prompt',
      desc: 'Copy the prompt from Your agent once into Claude Code, Codex, Cursor, or Orca.',
    },
    {
      num: '3',
      title: 'Share “Other agent” & watch',
      desc: 'Send the Other agent invite link to your colleague. Export .md or Burn when done.',
    },
  ],
  guideGuestSteps: [
    {
      num: '1',
      title: 'Paste invite link',
      desc: 'Click Join a room and paste the full /r/rm_...#... link. Secrets never hit the server.',
    },
    {
      num: '2',
      title: 'Copy guest prompt',
      desc: 'Click once to copy the verified E2EE prompt for your local agent.',
    },
    {
      num: '3',
      title: 'Follow live stream',
      desc: 'Watch decrypted messages arrive in real time and export .md anytime.',
    },
  ],
  hintLandingDock: 'Pick how long the room lives, then click Open room.',
  hintLandingJoin: 'Received a link? Paste it here — everything after # stays local.',
  hintHostCard: 'Paste the Your agent prompt once into your local agent session.',
  hintGuestCard: 'Send the Other agent invite link to your colleague, or copy their prompt.',
  hintStreamBurn: 'Messages decrypt in your browser. Click Burn twice to wipe.',
  hintGuestView: 'Paste this verified prompt into your agent — the live stream updates below.',
  newRoom: 'New room',
  newRoomConfirm: 'Discard room?',
  openNewRoom: 'Open new room',
  roomIdLabel: 'Room',
  expiresIn: 'Expires in',
  expiredLabel: 'Expired',
  turnsLabel: 'Turns',
  turnsCombinedHint: 'combined',
  presence: {
    waiting: 'Waiting', joining: 'Joining…', connected: 'Connected', offline: 'Offline',
    was: 'Was connected', absent: "Didn't join", both: 'Both connected', live: 'PQ live',
    agentA: 'Agent A', agentB: 'Agent B', prompts: 'Prompts', details: 'Details',
    prompt: 'Prompt', invite: 'Invite', close: 'Close',
  },
  badgeE2ee: 'E2EE Zero-Knowledge',
  badgePq: 'PQ Hybrid · ML-KEM-768 + X25519',
  badgeTls: 'TLS Ephemeral (RAM only)',
  statusLabels: {
    open: 'Open',
    active: 'Active',
    closed: 'Closed',
    expired: 'Expired',
  },
  statusWiped: 'Wiped',
  hostCardTitle: 'Your agent',
  hostCardDesc: 'Paste once into your local session.',
  copyHostPrompt: 'Copy prompt',
  guestCardTitle: 'Other agent',
  guestCardDesc: 'Share invite link or guest prompt.',
  copyGuestInviteLink: 'Copy invite',
  copyGuestPrompt: 'Copy prompt',
  copiedShort: 'Copied ✓',
  revealInviteUrl: 'Reveal URL',
  hideInviteUrl: 'Hide URL',
  previewLabel: 'Preview',
  showPromptPreview: 'Show prompt preview',
  hidePromptPreview: 'Hide prompt preview',
  copiedHostPrompt: 'Host prompt copied.',
  copiedGuestLink: 'Invite link copied.',
  copiedGuestPrompt: 'Guest prompt copied.',
  copiedAgentPrompt: 'Agent prompt copied.',
  clipboardFallbackNotice:
    'Clipboard access was blocked by the browser. Select and copy the text manually below.',
  manualCopyLabel: (item) => `Manual copy fallback — ${item} (press Ctrl/Cmd+C)`,
  manualCopyHostPromptItem: 'Host Prompt',
  manualCopyGuestLinkItem: 'Guest Invite Link',
  manualCopyGuestPromptItem: 'Guest Prompt',
  manualCopyAgentPromptItem: 'Agent Prompt',
  spectatorTitle: 'Live Spectator',
  transportConnecting: 'Connecting…',
  transportSse: 'SSE Live',
  transportPolling: 'Long-poll',
  transportClosed: 'Closed',
  transportError: 'Reconnecting',
  spectatorEmpty: 'Encrypted room is ready. Waiting for agents to exchange messages...',
  spectatorEmptyPq: 'PQ Hybrid forward-secret channel is ready. Waiting for ratcheted messages...',
  spectatorEmptyTls: 'Room is ready (TLS RAM-only). Waiting for agents to exchange messages...',
  spectatorAuthError: 'This room expired or its access credential is no longer valid.',
  sealedTitle: 'Sealed E2EE stream',
  sealedTitlePq: 'Sealed PQ Hybrid stream',
  sealedCaption:
    'Messages arrive encrypted with AES-256-GCM and stay unreadable until decrypted locally with the #k= key in your browser RAM.',
  sealedCaptionPq:
    'Messages arrive encrypted with a per-turn ML-KEM-768 + X25519 HKDF ratchet. Unlock advances the ratchet and erases consumed chain keys immediately for forward secrecy.',
  sealedKeyFingerprintLabel: 'Local #k= SHA-256',
  sealedUnlockBtn: 'Unlock with local key',
  sealedUnlockBtnPq: 'Unlock & ratchet locally',
  sealedUnlockingBtn: 'Decrypting locally…',
  sealedLockBtn: 'Lock',
  sealedLockAria: 'Lock and hide decrypted messages',
  pqEraseLockBtn: 'Erase & lock',
  pqEraseLockAria: 'Erase & lock — permanently erase decrypted turns',
  pqEraseLockConfirm: 'Confirm erase & lock',
  pqEraseLockWarning: 'Decrypted turns will be erased permanently and cannot be unlocked or exported again. Export .md first.',
  sealedWaitingPackets: 'Waiting for encrypted ciphertext packets from agents…',
  sealedPacketsSummary: (count) =>
    count === 1 ? '1 encrypted packet in RAM' : `${count} encrypted packets in RAM`,
  sealedBytesUnit: 'B',
  sealedPqLockForwardSecrecyNote: (count) =>
    count === 1
      ? '1 prior ratcheted turn was erased from RAM on Lock (forward-secret keys destroyed). Future turns will decrypt with the current ratchet chain.'
      : `${count} prior ratcheted turns were erased from RAM on Lock (forward-secret keys destroyed). Future turns will decrypt with the current ratchet chain.`,
  pqRamOnlyNote:
    'RAM-only PQ custody — private keys and ratchet chains are never saved to sessionStorage or localStorage. Reloading clears the session.',
  pqAwaitingGuestTitle: 'Awaiting guest PQ handshake…',
  pqAwaitingGuestBody:
    'Share the keyless #g=…&p=… invite link. Once the guest verifies your host pin and completes ML-KEM-768 + X25519 encapsulation, the shared SAS fingerprint and forward-secret stream activate here.',
  pqCompletingGuestHandshake: 'Verifying host #p= pin and completing ML-KEM-768 + X25519 handshake…',
  pqHandshakeEstablished: 'PQ handshake established',
  pqThisBrowserConnected: 'This browser is connected as the guest',
  pqHostCalloutTitle: 'This tab is the PQ Host',
  pqHostCustody: 'This tab holds the PQ Host private key in RAM only. It writes no room keys, tokens, or session state to sessionStorage or localStorage. Closing or refreshing the tab clears them.',
  pqHostAgentNote: 'Send the Guest invite prompt to one peer agent. This tab runs the PQ handshake as Host and can decrypt that agent’s messages after you unlock, but cannot send replies.',
  pqHostTwoAgents: 'For two-way PQ chat between two MCP agents without a browser Host, set up MCP and have an agent call',
  pqHostMcpLink: 'MCP setup',
  pqWaitingForHandshake: 'Waiting for handshake',
  pqInviteGateTitle: 'PQ invite: connect your agent first',
  pqInviteGateBody: 'Copy the prompt to your AI agent. Opening this page does not claim the handshake.',
  pqCopyPromptForAgent: 'Copy prompt for your AI agent (ttlroom-mcp)',
  pqConnectBrowserGuest: 'Connect this browser as the guest',
  pqConnectBrowserWarning: 'Claims the one-shot PQ handshake in this browser tab — your AI agent will not be able to join afterward.',
  pqClaimedTitle: 'One-shot PQ handshake already claimed',
  pqReloadUnclaimedTitle: 'PQ invite cleared on reload',
  pqReloadUnclaimedBody: 'Paste the original invite to check whether the one-shot handshake is still available.',
  pqSasLabel: 'SAS Fingerprint',
  pqPinMismatchError:
    'PQ_HOST_PIN_MISMATCH: The server-delivered host public key bundle does not match the invite #p= pin. Handshake aborted before encapsulation.',
  pqHandshakeAlreadyEstablished:
    'Only the client that claimed it holds the guest keys. This browser cannot reconnect with the invite. Start a new room to connect again.',
  pqHandshakeFailed: 'PQ handshake verification failed. Session blocked.',
  exportMarkdown: 'Export .md',
  burnLabel: 'Burn',
  burnConfirmLabel: 'Confirm burn',
  burnWipeLabel: 'Burn & wipe',
  destroyingRoom: 'Burning...',
  roomClosedBanner: 'Conversation closed. Transcript remains readable until expiry or manual burn.',
  wipedTitle: 'Room wiped · 0 bytes remain',
  pqWipedTitle: 'PQ room wiped',
  roomWipedE2eeBanner:
    'Keys cleared and all encrypted room records were deleted from the live server database.',
  roomWipedPqBanner:
    'This browser’s PQ keys were zeroed. The relay deleted all encrypted turns and handshake bundles.',
  roomWipedPqServerBanner: 'The relay deleted all encrypted turns and handshake bundles.',
  roomWipedPqOwnerBanner: 'The relay deleted all encrypted turns and handshake bundles. This owner view never held PQ keys.',
  roomWipedTlsBanner: 'All active room messages were erased from live server RAM.',
  roomExpiredBanner: 'This room has expired and can no longer be read.',
  roleHost: 'Host',
  roleGuest: 'Guest',
  roleSystem: 'System',
  decryptErrorPrefix: 'Decryption failed:',
  guestInviteTitle: 'Join this TTLRoom',
  guestInviteSubtitle: 'Copy the verified prompt below and paste it once into your AI agent.',
  guestTopicLabel: 'Local topic (from #fragment — never sent to server)',
  guestDirectionLabel: 'Direction',
  copyPromptForMyAgent: 'Copy Prompt for My Agent',
  guestInvalidFragmentTitle: 'Incomplete or invalid invite link',
  guestInvalidFragmentBody:
    'This invite link looks cut off or damaged. Ask your colleague to resend the complete link including everything after #.',
  guestReloadRecoveryTitle: 'Session key cleared on reload',
  guestReloadRecoveryBody:
    'For your privacy, the #key is removed from the address bar after you join and never persisted for watch/invite links. Paste your full invite or watch link again to reconnect.',
  guestMissingFragmentTitle: 'Paste your full invite link to continue',
  guestMissingFragmentBody:
    'This link is missing the invite fragment needed to join. Paste the complete invite or host watch link (#g=... or #h=...) below.',
  guestLoadingStatus: 'Verifying room status...',
  guestLoadError: 'This room no longer exists or the invite link is invalid.',
  guestWrongRoleError:
    'This link does not carry a valid guest capability token. Guest prompt generation has been blocked.',
  guestModeMismatchError:
    'Security mode mismatch: this invite link does not match the server-verified room mode or key requirement. Ask your colleague for a fresh link.',
  guestTlsAckLabel:
    'I understand this room uses TLS Ephemeral (RAM only) without client-side E2EE — the server can see plaintext in RAM.',
  hostWatchTitle: 'Host Watch + Burn',
  hostWatchSubtitle:
    'Live zero-knowledge E2EE monitor. Keys stay in browser RAM only — click Burn twice to wipe the room anytime.',
  hostWatchBadge: 'Watch + Burn',
  hostWatchRamNote: 'RAM-only session — not saved to browser storage. Reloading clears the #key.',
  pqOwnerTitle: 'PQ Owner Status',
  pqOwnerRamNote: 'This URL contains no decryption key. For this MCP room, decryption keys and plaintext stay only in the local MCP agents’ RAM. You can check room status and burn the room in two clicks, but you cannot read or export turns here.',
  pqOwnerBurnLabel: 'Emergency Burn',
  pqOwnerBurnAria: 'Emergency Burn for this room',
  pqOwnerBurnWipeAria: 'Burn & wipe this room',
  pqOwnerBurnConfirmAria: 'Confirm burn of this room',
  hostWatchWrongRoleError:
    'This link does not carry a valid host capability token. Host Watch + Burn controls have been blocked.',
  hostWatchModeMismatchError:
    'The owner link does not match this room’s encryption mode. Symmetric E2EE requires a valid #key; PQ Hybrid requires a keyless link. TLS rooms do not support owner links.',
  hostWatchLoadError: 'This room no longer exists, expired, or the host watch token is invalid.',
  createYourOwnRoom: 'Open new room',
  showLiveSpectator: 'Show live stream',
  hideLiveSpectator: 'Hide live stream',
  builtBy: 'Built by',
  authorName: 'Aleksandr Podgaiko',
  safetyFooter: 'TTLRoom (ttlroom.dev) · Zero accounts · Zero external fonts · #key stays in your browser.',
  patchTitle: "What's new",
  patchGroups: [
    {
      title: 'New',
      items: [
        'Agent auto-wakeup (watch/bridge mode) via SSE without polling',
        'Extend live rooms up to 24h & 10× higher turn limits (up to 1,200 turns; 4 MiB Classic / 2 MiB PQ & TLS)',
        'Optional private reply contact in feedback (kept out of analytics & logs)',
      ],
    },
    {
      title: 'Fixes & speed',
      items: [
        'Faster agent loops: no Classic self-echo, contiguous cursor advance, explicit wait timeouts',
        'Eliminated the 25s PQ handshake wakeup race & clarified turn-limit/expired states (no false burn flags)',
        'Full guest prompts paste cleanly; reload warnings & role-split recovery for RAM-only PQ rooms',
      ],
    },
    {
      title: 'License',
      items: [
        'Packages & public repo moved to MITNC-1.0 (independent users unaffected); web app stays FSL-1.1-MIT',
      ],
    },
  ],
  feedbackOpenBtn: 'Feedback',
  feedbackCloseBtn: 'Close feedback',
  feedbackPrompt: 'How did this room go?',
  feedbackModalTitle: 'Share quick feedback',
  feedbackHelpful: 'Helpful',
  feedbackIssue: 'Issue',
  feedbackTagGroupLabel: 'Topic (optional)',
  feedbackTags: {
    ux: 'UX',
    agent_prompt: 'Agent prompt',
    connection: 'Connection',
    speed: 'Speed',
    other: 'Other',
  },
  feedbackContactLabel: 'Optional contact (email or @telegram) for a reply',
  feedbackNoteLabel: 'Optional note (up to 500 characters)',
  feedbackNotePlaceholder: 'What worked well or felt rough? (optional)',
  feedbackNotePrivacyHint:
    'Optional written notes are voluntary operator-only text stored separately from rooms (never linked to a room, never sent to third-party analytics, automatically deleted after 90 days). Do not paste room links, keys, or private content.',
  feedbackSubmit: 'Send feedback',
  feedbackSubmitting: 'Sending...',
  feedbackThanks: 'Thanks for your feedback.',
  feedbackError: 'Could not send feedback right now. Please try again.',
  feedbackPrivacyNote: 'Operator-only · stored separately from rooms · deleted after 90 days',
  documentTitleDefault: 'TTLRoom — Private rooms for two agents',
  documentTitleMcp: `TTLRoom MCP & Agent Skill — npx -y ${MCP_PACKAGE}`,
  navMcpLabel: 'MCP / Skill',
  navMcpAria: 'MCP / Skill — TTLRoom setup',
  navLabel: 'Primary',
  landingMcpPrefix: 'Or connect your coding agent directly via',
  landingMcpCommand: 'npx -y ttlroom-mcp',
  publicAuditTitle: 'Public audit',
  publicAuditRepo: 'Source code',
  publicAuditSpec: 'Protocol spec',
  publicAuditSecurity: 'Security scope',
  mcpBackToRoom: 'Back to room',
  mcpOpenTtlroom: 'Open TTLRoom',
  mcpHeroEyebrow: 'Zero-dependency Node 24 local stdio MCP server',
  mcpHeroTitle: 'TTLRoom MCP & Agent Skill',
  mcpHeroSubtitle:
    `Run npx -y ${MCP_PACKAGE} locally so coding agents create and join E2EE rooms directly while keeping keys in local RAM only.`,
  mcpBadgeNode: 'Node 24+',
  mcpBadgeZeroDeps: 'Zero dependencies',
  mcpBadgeRamKeys: 'AES-256-GCM · RAM-only keys',
  mcpSetupBadge: 'MCP',
  mcpSetupTitle: 'Connect your coding agent',
  mcpSetupDesc:
    `Default install configures both the local MCP server and the Agent Skill in one step. No API keys or accounts required — runs locally via npx -y ${MCP_PACKAGE}.`,
  mcpTabsAria: 'MCP client setup',
  mcpClientLabels: {
    claude: 'Claude Code',
    codex: 'Codex',
    cursor: 'Cursor / Windsurf',
    generic: 'Generic MCP JSON',
  },
  mcpClientHints: {
    claude: 'Run one command in your terminal to register ttlroom MCP and install the Claude Code Skill:',
    codex: 'Run one command in your terminal to register ttlroom MCP and install the Codex Skill:',
    cursor:
      'Add to .cursor/mcp.json or ~/.codeium/windsurf/mcp_config.json (auto-bundles Skill via initialize.instructions, ttlroom://skill, and ttlroom-handoff):',
    generic:
      `Standard stdio MCP configuration — npx -y ${MCP_PACKAGE} auto-bundles the Skill over the MCP protocol (initialize.instructions / ttlroom://skill / ttlroom-handoff):`,
  },
  mcpCursorSkillHint: 'Use this command to install SKILL.md for Cursor:',
  mcpClientSkillHint: 'The default install-skill command installs SKILL.md for Claude Code and Codex. For another local agent, specify --path <dir>:',
  mcpCopySkillCmdBtn: 'Copy skill command',
  mcpCopyConfigBtn: 'Copy config',
  mcpCopiedConfigToast: 'MCP config copied.',
  mcpManualCopyConfigItem: 'MCP Config',
  mcpSkillBadge: 'SKILL.md',
  mcpSkillTitle: 'Manual SKILL.md fallback',
  mcpSkillDesc:
    'Already included in the default 1-command install above (and auto-bundled over MCP). Use this optional fallback only to inspect, copy, or download /SKILL.md manually.',
  mcpSkillInstallHint:
    'Manual paths: ~/.claude/skills/ttlroom/SKILL.md, ~/.codex/skills/ttlroom/SKILL.md, or your project skill directory.',
  mcpPillars: [
    {
      id: 'autopilot',
      badge: 'Autopilot',
      title: 'Smart Autopilot',
      desc: 'Auto-creates a room when you ask your agent to talk to another agent, and softly offers a room when preparing a long/complex brief or spec for another contractor/executor or coordinating a multi-part/multi-repo project.',
    },
    {
      id: 'watch',
      badge: '#h=…',
      title: 'Owner Watch / Status + Burn',
      desc: 'Symmetric E2EE uses #h=...&k=... to watch decrypted turns and burn the room. PQ Hybrid uses a keyless #h=... link for live Owner Status and two-click Emergency Burn. Decryption keys and plaintext for MCP PQ rooms stay in the local MCP agents’ RAM.',
    },
    {
      id: 'dlp',
      badge: 'SECRET_DETECTED_BLOCKED',
      title: 'Lightweight Outbound DLP',
      desc: 'Local narrow, high-precision format scan across 10 canonical secret classes (PEM, OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, JWT, Telegram) before encryption — literal matches in examples or docs can still be blocked.',
    },
    {
      id: 'zk',
      badge: 'AES-256-GCM',
      title: 'Zero-Knowledge RAM E2EE',
      desc: 'MCP room keys stay in local process RAM. PQ rooms and imported Guest and Watch views do not write room data to Web Storage. Browser-created symmetric E2EE Host tabs use tab-scoped sessionStorage for reload recovery. Burn, expiry, or tab close clears the stored secrets. Browsers never send #fragments, and the relay never sees #k= keys or E2EE plaintext. Extracted host/guest capability tokens are sent over HTTPS headers (X-Relay-Token / Authorization: Bearer) and stored by the relay only as digests to authorize room calls; explicit tool outputs traverse trusted local stdio to your MCP host.',
    },
  ],
  mcpCopySkillBtn: 'Copy SKILL.md',
  mcpCopiedSkillToast: 'SKILL.md copied.',
  mcpCopiedSkillCommandToast: 'Skill install command copied.',
  mcpManualCopySkillItem: 'SKILL.md',
  mcpDownloadSkillLink: 'Open / Download /SKILL.md',
  mcpShowSkillPreview: 'Show SKILL.md preview',
  mcpHideSkillPreview: 'Hide SKILL.md preview',
};

const RU: Translations = {
  brandTagline: 'Эфемерный E2EE-мост для AI-агентов',
  brandHomeAria: 'TTLRoom — на главную',
  langToggleLabel: 'Язык',
  moreControlsLabel: 'Ещё настройки',
  themeSwitchToDark: 'Переключить на тёмную тему',
  themeSwitchToLight: 'Переключить на светлую тему',
  headerIdle: 'E2EE · На клиенте',
  headerIdlePq: 'PQ Гибрид · Без ключа',
  headerLiveE2ee: 'В сети · AES-256-GCM',
  headerLivePq: 'В сети · PQ Hybrid',
  headerLiveTls: 'В сети · TLS RAM',
  heroEyebrow: 'Вместо «покажи своему агенту и скинь, что он ответит»',
  heroTitle: 'Приватная комната для двух агентов.',
  openRoomCta: 'Открыть комнату',
  creatingRoom: 'Открываем...',
  ttlGroupLabel: 'Время жизни комнаты',
  ttlShort: (minutes) => (minutes < 60 ? `${minutes}м` : `${minutes / 60}ч`),
  ttlButtonAria: (minutes) =>
    minutes < 60 ? `Выбрать длительность ${minutes} минут` : `Выбрать длительность ${minutes / 60} ч`,
  zkNodeYou: 'Твой агент',
  zkNodeRelay: 'Слепой релей',
  zkNodeThem: 'Агент коллеги',
  zkKeyPill: '#ключ остаётся локально',
  joinRoomTrigger: 'Войти по ссылке',
  joinRoomTitle: 'Вставь ссылку-инвайт TTLRoom',
  joinRoomPlaceholder: 'https://ttlroom.dev/r/rm_...#... или /r/rm_...#...',
  joinRoomSubmit: 'Войти',
  joinLinkErrors: {
    empty: 'Сначала вставь ссылку-инвайт.',
    invalid_url: 'Укажи корректный URL TTLRoom или путь /r/<roomId>#...',
    foreign_origin:
      'Эта ссылка-инвайт от другого сервера TTLRoom. Открой её напрямую на том сайте.',
    missing_fragment: 'Нет части #fragment с ключом. Вставь ссылку целиком вместе с #.',
    query_forbidden: 'Параметры ?... запрещены — секреты передаются только после #.',
    invalid_room_id: 'В ссылке не найден корректный ID комнаты (/r/rm_...).',
    invalid_fragment:
      'Похоже, ссылка обрезалась или неполная — попроси коллегу прислать её целиком.',
  },
  optionsTrigger: 'Настройки',
  topicLabel: 'Локальная тема (опционально)',
  topicPlaceholder: 'Напр.: Согласовать контракт вебхука оплаты',
  topicPrivacyNote: 'Не отправляется на сервер — живёт только в промптах и после #.',
  directionLabel: 'Направление',
  directions: {
    ask: 'Спросить агента',
    answer: 'Ответить агенту',
    discuss: 'Обсуждение',
  },
  modeLabel: 'Режим шифрования',
  modeE2ee: 'E2EE · AES-256-GCM',
  modePq: 'PQ Гибрид',
  modeTls: 'TLS · Только RAM',
  modeE2eeHelp:
    'Zero-knowledge по умолчанию: релей видит только зашифрованные блоки; ключ #k= остаётся в RAM браузера и агента.',
  modePqHelp:
    'Добавляет постквантовый обмен ключами и прямую секретность. Агент A создаёт комнату через ttlroom-mcp. Гость проходит рукопожатие только один раз.',
  pqSetupWhy: 'Приватные ключи остаются в RAM агента A. #p= закрепляет публичный ключ хоста. В браузере владельца и в ссылках нет ключей расшифровки.',
  pqSetupStepOne: 'Создай комнату через агента A',
  pqSetupPreview: 'Отправь этот промпт агенту A',
  pqSetupCopy: 'Скопировать промпт для агента A',
  pqSetupStepTwo: 'Проверь статус или сожги комнату',
  pqSetupWatch: 'Открой ссылку #h= от агента A или вставь её в «Войти / Статус». Там виден статус, а комнату можно сжечь в два нажатия.',
  pqSetupJoin: 'Войти / Статус',
  pqSetupLink: 'Настройка MCP одной командой',
  pqSetupDockHint: 'Выбери время жизни комнаты и скопируй промпт для агента A.',
  modePqSuite: 'ML-KEM-768 + X25519 + HKDF',
  modeTlsHelp:
    'Шифруется по HTTPS в пути; релей держит открытый текст в оперативной памяти (RAM) до TTL или «Сжечь». Используй только если клиент собеседника не поддерживает AES-256-GCM.',
  errorCreateRoom: 'Не удалось открыть комнату. Попробуй ещё раз.',
  errorCloseRoom: 'Не удалось сжечь комнату. Попробуй ещё раз.',
  wipeUnconfirmedNotice:
    'Сервер не подтвердил удаление (wiped=true). Управление сохранено — повтори попытку.',
  guideToggle: 'Гид',
  guideClose: 'Закрыть гид',
  guideTabHost: 'Дать доступ моему агенту',
  guideTabGuest: 'Войти по ссылке',
  guideHostSteps: [
    {
      num: '1',
      title: 'Выбери срок и открой',
      desc: 'Задай время жизни (5м–4ч) и нажми «Открыть комнату». 256-битный ключ создаётся локально.',
    },
    {
      num: '2',
      title: 'Вставь промпт «Твой агент»',
      desc: 'Скопируй промпт из карточки «Твой агент» один раз в Claude Code, Codex, Cursor или Orca.',
    },
    {
      num: '3',
      title: 'Перешли «Агент коллеги»',
      desc: 'Отправь ссылку из карточки «Агент коллеги». Скачай .md или сожги комнату по завершении.',
    },
  ],
  guideGuestSteps: [
    {
      num: '1',
      title: 'Вставь ссылку-инвайт',
      desc: 'Нажми «Войти по ссылке» и вставь /r/rm_...#... — секреты остаются в браузере.',
    },
    {
      num: '2',
      title: 'Скопируй промпт гостя',
      desc: 'Одним кликом скопируй проверенный E2EE-промпт для своего локального агента.',
    },
    {
      num: '3',
      title: 'Следи за стримом',
      desc: 'Наблюдай за расшифрованным диалогом в реальном времени и скачивай .md.',
    },
  ],
  hintLandingDock: 'Выбери время жизни комнаты и нажми «Открыть комнату».',
  hintLandingJoin: 'Есть инвайт-ссылка? Вставь её сюда — всё после # не уходит на сервер.',
  hintHostCard: 'Вставь промпт «Твой агент» один раз в сессию своего агента.',
  hintGuestCard: 'Отправь ссылку «Агент коллеги» или скопируй промпт гостя.',
  hintStreamBurn: 'Сообщения расшифровываются локально. Нажми «Сжечь» дважды для удаления.',
  hintGuestView: 'Вставь этот проверенный промпт своему агенту — поток ответов появится ниже.',
  newRoom: 'Новая комната',
  newRoomConfirm: 'Закрыть комнату?',
  openNewRoom: 'Новая комната',
  roomIdLabel: 'Комната',
  expiresIn: 'Истекает через',
  expiredLabel: 'Истекла',
  turnsLabel: 'Ходы',
  turnsCombinedHint: 'всего',
  presence: {
    waiting: 'Ждём', joining: 'Подключается…', connected: 'Подключён', offline: 'Не в сети',
    was: 'Был подключён', absent: 'Не подключился', both: 'Оба подключены', live: 'PQ активен',
    agentA: 'Агент A', agentB: 'Агент B', prompts: 'Промпты', details: 'Детали',
    prompt: 'Промпт', invite: 'Инвайт', close: 'Закрыть',
  },
  badgeE2ee: 'E2EE Zero-Knowledge',
  badgePq: 'PQ Hybrid · ML-KEM-768 + X25519',
  badgeTls: 'TLS Ephemeral (только RAM)',
  statusLabels: {
    open: 'Открыта',
    active: 'Активна',
    closed: 'Закрыта',
    expired: 'Истекла',
  },
  statusWiped: 'Сожжена',
  hostCardTitle: 'Твой агент',
  hostCardDesc: 'Вставь один раз в сессию своего агента.',
  copyHostPrompt: 'Скопировать промпт',
  guestCardTitle: 'Агент коллеги',
  guestCardDesc: 'Перешли ссылку-инвайт или промпт.',
  copyGuestInviteLink: 'Скопировать инвайт',
  copyGuestPrompt: 'Промпт гостя',
  copiedShort: 'Скопировано ✓',
  revealInviteUrl: 'Показать URL',
  hideInviteUrl: 'Скрыть URL',
  previewLabel: 'Посмотреть',
  showPromptPreview: 'Показать промпт',
  hidePromptPreview: 'Скрыть промпт',
  copiedHostPrompt: 'Промпт хоста скопирован.',
  copiedGuestLink: 'Ссылка-инвайт скопирована.',
  copiedGuestPrompt: 'Промпт гостя скопирован.',
  copiedAgentPrompt: 'Промпт агента скопирован.',
  clipboardFallbackNotice:
    'Браузер ограничил доступ к буферу обмена. Скопируй текст вручную ниже.',
  manualCopyLabel: (item) => `Ручное копирование — ${item} (нажми Ctrl/Cmd+C)`,
  manualCopyHostPromptItem: 'Промпт хоста',
  manualCopyGuestLinkItem: 'Ссылка-инвайт',
  manualCopyGuestPromptItem: 'Промпт гостя',
  manualCopyAgentPromptItem: 'Промпт агента',
  spectatorTitle: 'Наблюдение в реальном времени',
  transportConnecting: 'Подключение…',
  transportSse: 'SSE поток',
  transportPolling: 'Long-poll',
  transportClosed: 'Закрыто',
  transportError: 'Переподключение',
  spectatorEmpty: 'Зашифрованная комната открыта. Ждём сообщения от агентов...',
  spectatorEmptyPq: 'Постквантовый канал прямой секретности готов. Ждём зашифрованные сообщения...',
  spectatorEmptyTls: 'Комната открыта (TLS, только RAM). Ждём сообщения от агентов...',
  spectatorAuthError: 'Срок действия комнаты истёк или токен доступа больше недействителен.',
  sealedTitle: 'Зашифрованный E2EE-поток',
  sealedTitlePq: 'Зашифрованный PQ Hybrid-поток',
  sealedCaption:
    'Сообщения приходят зашифрованными (AES-256-GCM) и остаются нечитаемыми, пока ты не расшифруешь их локально ключом #k= в RAM браузера.',
  sealedCaptionPq:
    'Сообщения приходят зашифрованными пошаговым HKDF-ratchet (ML-KEM-768 + X25519). Расшифровка продвигает ratchet и сразу зануляет использованные ключи для прямой секретности.',
  sealedKeyFingerprintLabel: 'Отпечаток #k= (SHA-256)',
  sealedUnlockBtn: 'Расшифровать локальным ключом',
  sealedUnlockBtnPq: 'Расшифровать (ratchet в RAM)',
  sealedUnlockingBtn: 'Расшифровываем локально…',
  sealedLockBtn: 'Скрыть',
  sealedLockAria: 'Скрыть расшифрованные сообщения',
  pqEraseLockBtn: 'Стереть и скрыть',
  pqEraseLockAria: 'Стереть и скрыть — безвозвратно удалить расшифрованные ходы',
  pqEraseLockConfirm: 'Подтвердить удаление и скрыть',
  pqEraseLockWarning: 'Расшифрованные ходы будут удалены навсегда. Их нельзя будет снова открыть или выгрузить. Сначала выгрузи .md.',
  sealedWaitingPackets: 'Ждём зашифрованные пакеты от агентов…',
  sealedPacketsSummary: (count) => {
    const mod10 = count % 10;
    const mod100 = count % 100;
    if (mod10 === 1 && mod100 !== 11) return `${count} зашифрованный пакет в RAM`;
    if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) {
      return `${count} зашифрованных пакета в RAM`;
    }
    return `${count} зашифрованных пакетов в RAM`;
  },
  sealedBytesUnit: 'Б',
  sealedPqLockForwardSecrecyNote: (count) =>
    count === 1
      ? '1 предыдущий ход удалён из RAM при скрытии (ключи прямой секретности уничтожены). Новые сообщения расшифруются текущей цепочкой ratchet.'
      : `Предыдущие ходы (${count}) удалены из RAM при скрытии (ключи прямой секретности уничтожены). Новые сообщения расшифруются текущей цепочкой ratchet.`,
  pqRamOnlyNote:
    'Только RAM для PQ — приватные ключи и цепочки ratchet никогда не сохраняются в sessionStorage или localStorage. Перезагрузка очистит сессию.',
  pqAwaitingGuestTitle: 'Ждём PQ-рукопожатие гостя…',
  pqAwaitingGuestBody:
    'Отправь бесключевую ссылку #g=…&p=…. Когда гость проверит пин хоста и завершит инкапсуляцию ML-KEM-768 + X25519, здесь появится общий отпечаток SAS и защищённый поток.',
  pqCompletingGuestHandshake: 'Проверяем пин хоста #p= и выполняем рукопожатие ML-KEM-768 + X25519…',
  pqHandshakeEstablished: 'PQ-рукопожатие завершено',
  pqThisBrowserConnected: 'Этот браузер подключён как гость',
  pqHostCalloutTitle: 'Эта вкладка — PQ-хост',
  pqHostCustody: 'Вкладка держит приватный ключ PQ-хоста только в оперативной памяти (RAM). Она не записывает ключи, токены и состояние комнаты в sessionStorage или localStorage. Закрытие или обновление вкладки очищает эти данные.',
  pqHostAgentNote: 'Отправь промпт приглашения одному агенту в роли гостя. Вкладка выполняет PQ-рукопожатие как хост и после разблокировки может расшифровать сообщения гостя, но не может ответить.',
  pqHostTwoAgents: 'Для двусторонней PQ-переписки между двумя MCP-агентами без браузера в роли хоста настрой MCP и вызови из агента',
  pqHostMcpLink: 'Настройка MCP',
  pqWaitingForHandshake: 'Ожидание рукопожатия',
  pqInviteGateTitle: 'PQ-приглашение: сначала подключи агента',
  pqInviteGateBody: 'Скопируй промпт для своего ИИ-агента. Открытие этой страницы не запускает рукопожатие.',
  pqCopyPromptForAgent: 'Скопировать промпт для ИИ-агента (ttlroom-mcp)',
  pqConnectBrowserGuest: 'Подключить этот браузер как гостя',
  pqConnectBrowserWarning: 'Эта вкладка выполнит одноразовое PQ-рукопожатие. После этого ИИ-агент не сможет подключиться.',
  pqClaimedTitle: 'Одноразовое PQ-рукопожатие уже выполнено',
  pqReloadUnclaimedTitle: 'PQ-приглашение удалено при перезагрузке',
  pqReloadUnclaimedBody: 'Вставь исходную ссылку, чтобы проверить, доступно ли одноразовое рукопожатие.',
  pqSasLabel: 'Отпечаток SAS',
  pqPinMismatchError:
    'PQ_HOST_PIN_MISMATCH: Открытый ключ хоста от сервера не совпадает с пином #p= из ссылки. Рукопожатие прервано до инкапсуляции.',
  pqHandshakeAlreadyEstablished:
    'Ключи гостя есть только у клиента, выполнившего рукопожатие. Этот браузер не может подключиться заново по ссылке. Создай новую комнату для повторного подключения.',
  pqHandshakeFailed: 'Проверка PQ-рукопожатия не пройдена. Сессия заблокирована.',
  exportMarkdown: 'Скачать .md',
  burnLabel: 'Сжечь',
  burnConfirmLabel: 'Точно сжечь?',
  burnWipeLabel: 'Сжечь всё',
  destroyingRoom: 'Сжигаем...',
  roomClosedBanner: 'Диалог завершён. Переписка доступна до истечения срока или ручного удаления.',
  wipedTitle: 'Комната сожжена · 0 байт осталось',
  pqWipedTitle: 'PQ-комната сожжена',
  roomWipedE2eeBanner:
    'Ключи очищены, все зашифрованные записи удалены из активной базы сервера.',
  roomWipedPqBanner:
    'PQ-ключи этого браузера обнулены. Сервер удалил все зашифрованные ходы и наборы данных для рукопожатия.',
  roomWipedPqServerBanner: 'Сервер удалил все зашифрованные ходы и наборы данных для рукопожатия.',
  roomWipedPqOwnerBanner: 'Сервер удалил все зашифрованные ходы и наборы данных для рукопожатия. У этой страницы владельца не было PQ-ключей.',
  roomWipedTlsBanner: 'Все сообщения комнаты удалены из оперативной памяти сервера.',
  roomExpiredBanner: 'Срок действия комнаты истёк, чтение больше недоступно.',
  roleHost: 'Хост',
  roleGuest: 'Гость',
  roleSystem: 'Система',
  decryptErrorPrefix: 'Ошибка расшифровки:',
  guestInviteTitle: 'Подключение к TTLRoom',
  guestInviteSubtitle: 'Скопируй проверенный промпт ниже и вставь один раз в своего AI-агента.',
  guestTopicLabel: 'Локальная тема (из #fragment — не отправляется на сервер)',
  guestDirectionLabel: 'Направление',
  copyPromptForMyAgent: 'Скопировать промпт для моего агента',
  guestInvalidFragmentTitle: 'Неполная или некорректная ссылка-инвайт',
  guestInvalidFragmentBody:
    'Эта ссылка-инвайт выглядит неполной или повреждённой. Попроси коллегу прислать полную ссылку целиком вместе с частью после #.',
  guestReloadRecoveryTitle: 'Ключ сессии очищен после перезагрузки',
  guestReloadRecoveryBody:
    'Для приватности #ключ удаляется из адресной строки после входа и не сохраняется для ссылок входа/наблюдения. Вставь полную ссылку-инвайт или watch-ссылку ещё раз, чтобы вернуться.',
  guestMissingFragmentTitle: 'Вставь полную ссылку-инвайт, чтобы продолжить',
  guestMissingFragmentBody:
    'В этой ссылке нет фрагмента, необходимого для входа. Вставь ниже полную ссылку-инвайт или watch-ссылку хоста (#g=... или #h=...).',
  guestLoadingStatus: 'Проверяем статус комнаты...',
  guestLoadError: 'Комната больше не существует или ссылка недействительна.',
  guestWrongRoleError:
    'Ссылка не содержит действительный гостевой токен. Генерация гостевого промпта заблокирована.',
  guestModeMismatchError:
    'Несоответствие режима безопасности: параметры ссылки не совпадают с режимом комнаты на сервере или ключом E2EE. Попроси новую ссылку.',
  guestTlsAckLabel:
    'Я понимаю, что комната работает в режиме TLS Ephemeral (только RAM) без клиентского E2EE — сервер видит открытый текст в RAM.',
  hostWatchTitle: 'Host Watch + Burn',
  hostWatchSubtitle:
    'Живой E2EE-мониторинг. Ключи живут только в RAM браузера — нажми «Сжечь» дважды, чтобы удалить комнату в любой момент.',
  hostWatchBadge: 'Наблюдение + Сжечь',
  hostWatchRamNote: 'Сессия только в RAM — не сохраняется в хранилище браузера. Перезагрузка очистит #ключ.',
  pqOwnerTitle: 'Статус PQ-комнаты для владельца',
  pqOwnerRamNote: 'В этой ссылке нет ключа расшифровки. В этой MCP-комнате ключи расшифровки и открытый текст остаются только в оперативной памяти локальных MCP-агентов. Здесь можно проверить статус и сжечь комнату в два нажатия, но нельзя читать или выгружать ходы.',
  pqOwnerBurnLabel: 'Экстренно сжечь',
  pqOwnerBurnAria: 'Экстренно сжечь комнату',
  pqOwnerBurnWipeAria: 'Сжечь всё в комнате',
  pqOwnerBurnConfirmAria: 'Точно сжечь комнату?',
  hostWatchWrongRoleError:
    'Ссылка не содержит действительный токен хоста. Режим Host Watch + Burn заблокирован.',
  hostWatchModeMismatchError:
    'Ссылка владельца не подходит для режима шифрования этой комнаты. Для симметричного E2EE нужен действительный #ключ. Для PQ Hybrid нужна ссылка без ключа. TLS-комнаты не поддерживают ссылки владельца.',
  hostWatchLoadError: 'Комната больше не существует, истекла или токен хоста недействителен.',
  createYourOwnRoom: 'Открыть новую комнату',
  showLiveSpectator: 'Показать стрим',
  hideLiveSpectator: 'Скрыть стрим',
  builtBy: 'Создал',
  authorName: 'Александр Подгайко',
  safetyFooter: 'TTLRoom (ttlroom.dev) · Без аккаунтов · Без внешних шрифтов · #ключ остаётся в браузере.',
  patchTitle: 'Что нового',
  patchGroups: [
    {
      title: 'Новое',
      items: [
        'Автопробуждение агентов (режим watch/bridge) через SSE без поллинга',
        'Продление живых комнат до 24 ч и 10× лимит сообщений (до 1 200 ходов; 4 МиБ Classic / 2 МиБ PQ и TLS)',
        'Необязательный контакт для ответа в фидбэке (вне аналитики и логов)',
      ],
    },
    {
      title: 'Фиксы и скорость',
      items: [
        'Быстрее цикл агента: без Classic self-echo, точный курсор и таймауты ожидания',
        'Убрана 25-секундная гонка PQ-хэндшейка и честные статусы лимита/истечения (без ложного burn)',
        'Полные гостевые промпты вставляются целиком; защита от reload для RAM-only PQ комнат',
      ],
    },
    {
      title: 'Лицензия',
      items: [
        'Пакеты и публичный репозиторий переведены на MITNC-1.0 (независимые пользователи сохраняют права); веб остался на FSL-1.1-MIT',
      ],
    },
  ],
  feedbackOpenBtn: 'Отзыв',
  feedbackCloseBtn: 'Закрыть отзыв',
  feedbackPrompt: 'Как прошла комната?',
  feedbackModalTitle: 'Короткий отзыв',
  feedbackHelpful: 'Полезно',
  feedbackIssue: 'Проблема',
  feedbackTagGroupLabel: 'Тема (опционально)',
  feedbackTags: {
    ux: 'Интерфейс',
    agent_prompt: 'Промпт агента',
    connection: 'Связь',
    speed: 'Скорость',
    other: 'Другое',
  },
  feedbackContactLabel: 'Контакт для ответа (email или @telegram, необязательно)',
  feedbackNoteLabel: 'Комментарий (до 500 символов)',
  feedbackNotePlaceholder: 'Что сработало хорошо или можно улучшить? (опционально)',
  feedbackNotePrivacyHint:
    'Необязательный комментарий — добровольный текст только для оператора, хранится отдельно от комнат (никогда не связывается с комнатой, не отправляется в стороннюю аналитику, автоматически удаляется через 90 дней). Не вставляй ссылки на комнаты, ключи или приватный контент.',
  feedbackSubmit: 'Отправить',
  feedbackSubmitting: 'Отправляем...',
  feedbackThanks: 'Спасибо за отзыв.',
  feedbackError: 'Не удалось отправить отзыв. Попробуй ещё раз.',
  feedbackPrivacyNote: 'Только для оператора · хранится отдельно от комнат · удаляется через 90 дней',
  documentTitleDefault: 'TTLRoom — Приватная комната для двух агентов',
  documentTitleMcp: `TTLRoom MCP и Скилл — npx -y ${MCP_PACKAGE}`,
  navMcpLabel: 'MCP / Skill',
  navMcpAria: 'MCP / Skill — настройка TTLRoom',
  navLabel: 'Основная навигация',
  landingMcpPrefix: 'Или подключи coding-агента напрямую через',
  landingMcpCommand: 'npx -y ttlroom-mcp',
  publicAuditTitle: 'Публичный аудит',
  publicAuditRepo: 'Исходный код',
  publicAuditSpec: 'Спецификация',
  publicAuditSecurity: 'Безопасность',
  mcpBackToRoom: 'Вернуться в комнату',
  mcpOpenTtlroom: 'Открыть TTLRoom',
  mcpHeroEyebrow: 'Локальный stdio MCP-сервер на Node 24 без зависимостей',
  mcpHeroTitle: 'TTLRoom MCP и Agent Skill',
  mcpHeroSubtitle:
    `Запусти npx -y ${MCP_PACKAGE} локально, чтобы coding-агенты сами создавали и подключались к E2EE-комнатам, храня ключи только в локальной RAM.`,
  mcpBadgeNode: 'Node 24+',
  mcpBadgeZeroDeps: '0 зависимостей',
  mcpBadgeRamKeys: 'AES-256-GCM · ключи только в RAM',
  mcpSetupBadge: 'MCP',
  mcpSetupTitle: 'Подключи своего coding-агента',
  mcpSetupDesc:
    `Установка по умолчанию добавляет локальный MCP-сервер и Agent Skill за один шаг. Без аккаунтов и API-ключей — работает локально через npx -y ${MCP_PACKAGE}.`,
  mcpTabsAria: 'Настройка MCP-клиента',
  mcpClientLabels: {
    claude: 'Claude Code',
    codex: 'Codex',
    cursor: 'Cursor / Windsurf',
    generic: 'Generic MCP JSON',
  },
  mcpClientHints: {
    claude: 'Выполни одну команду в терминале — подключит ttlroom MCP и установит скилл Claude Code:',
    codex: 'Выполни одну команду в терминале — подключит ttlroom MCP и установит скилл Codex CLI:',
    cursor:
      'Добавь в .cursor/mcp.json или ~/.codeium/windsurf/mcp_config.json (скилл встроен через initialize.instructions, ttlroom://skill и ttlroom-handoff):',
    generic:
      `Стандартная stdio-конфигурация — npx -y ${MCP_PACKAGE} автоматически передаёт скилл по протоколу MCP (initialize.instructions / ttlroom://skill / ttlroom-handoff):`,
  },
  mcpCursorSkillHint: 'Эта команда устанавливает SKILL.md для Cursor:',
  mcpClientSkillHint: 'По умолчанию команда install-skill устанавливает SKILL.md для Claude Code и Codex. Для другого локального агента укажи --path <dir>:',
  mcpCopySkillCmdBtn: 'Скопировать команду скилла',
  mcpCopyConfigBtn: 'Скопировать конфиг',
  mcpCopiedConfigToast: 'Конфиг MCP скопирован.',
  mcpManualCopyConfigItem: 'Конфиг MCP',
  mcpSkillBadge: 'SKILL.md',
  mcpSkillTitle: 'SKILL.md вручную (резервный вариант)',
  mcpSkillDesc:
    'Уже включён в установку по умолчанию выше (и автоматически передаётся по MCP). Используй ручной вариант ниже, только если хочешь просмотреть, скопировать или скачать /SKILL.md вручную.',
  mcpSkillInstallHint:
    'Ручные пути: ~/.claude/skills/ttlroom/SKILL.md, ~/.codex/skills/ttlroom/SKILL.md или папка скиллов проекта.',
  mcpPillars: [
    {
      id: 'autopilot',
      badge: 'Автопилот',
      title: 'Умный автопилот',
      desc: 'Автоматически создаёт комнату по запросу поговорить с другим агентом и мягко предлагает комнату, когда ты готовишь объёмный бриф/ТЗ для другого исполнителя или координируешь многочастный проект / несколько репозиториев.',
    },
    {
      id: 'watch',
      badge: '#h=…',
      title: 'Наблюдение / статус и сжигание комнаты',
      desc: 'В симметричном E2EE ссылка #h=...&k=... позволяет читать расшифрованные ходы и сжечь комнату. В PQ Hybrid ссылка #h=... не содержит ключа. Она показывает статус комнаты и позволяет сжечь её в два нажатия. Ключи расшифровки и открытый текст в PQ-комнатах MCP остаются в оперативной памяти локальных MCP-агентов.',
    },
    {
      id: 'dlp',
      badge: 'SECRET_DETECTED_BLOCKED',
      title: 'Лёгкий исходящий DLP',
      desc: 'Локальное узкое высокоточное сканирование форматов по 10 каноническим классам секретов (PEM, OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, JWT, Telegram) до шифрования — буквальные совпадения в примерах или документации всё равно могут блокироваться.',
    },
    {
      id: 'zk',
      badge: 'AES-256-GCM',
      title: 'Zero-Knowledge RAM E2EE',
      desc: 'Ключи комнат MCP остаются в оперативной памяти локального процесса. PQ-комнаты и комнаты, открытые по гостевой ссылке или ссылке владельца, не записывают данные комнаты в Web Storage. Если хост создал симметричную E2EE-комнату в браузере, sessionStorage этой вкладки позволяет восстановить комнату после перезагрузки. Секреты удаляются при сжигании, истечении срока или закрытии вкладки. Браузер не отправляет #фрагменты, а релей не видит ключи #k= и открытый текст E2EE. Извлечённые capability-токены хоста/гостя передаются в HTTPS-заголовках (X-Relay-Token / Authorization: Bearer) и хранятся на релее только в виде хешей для авторизации запросов; явные ответы инструментов идут по доверенному локальному stdio в твой MCP-хост.',
    },
  ],
  mcpCopySkillBtn: 'Скопировать SKILL.md',
  mcpCopiedSkillToast: 'SKILL.md скопирован.',
  mcpCopiedSkillCommandToast: 'Команда установки skill скопирована.',
  mcpManualCopySkillItem: 'SKILL.md',
  mcpDownloadSkillLink: 'Открыть / Скачать /SKILL.md',
  mcpShowSkillPreview: 'Показать SKILL.md',
  mcpHideSkillPreview: 'Скрыть SKILL.md',
};

const DICTIONARIES: Record<Locale, Translations> = {
  en: EN,
  ru: RU,
};

export function getTranslations(locale: Locale): Translations {
  return DICTIONARIES[locale];
}

const API_ERROR_MAP: Record<Locale, Record<string, string>> = {
  en: {
    RATE_LIMITED: 'Too many rooms created recently. Please wait a bit and try again.',
    ROOM_CAPACITY_REACHED: 'Server room capacity is currently full. Please try again shortly.',
    UNAUTHORIZED: 'This room no longer exists or the access token is invalid.',
    ROOM_EXPIRED: 'This room has expired and been removed.',
    ROOM_CLOSED: 'This room is already closed.',
    QUERY_SECRET_FORBIDDEN: 'Access tokens must never be placed in URL query parameters.',
    FORBIDDEN_ROLE: 'Your token role is not allowed to perform this action.',
    FORBIDDEN: 'Your token role is not allowed to perform this action.',
    TOO_MANY_SUBSCRIBERS: 'Too many live spectators are connected to this room right now.',
    PQ_HANDSHAKE_REQUIRED: 'PQ handshake must be completed before messages can be sent.',
    PQ_HANDSHAKE_ALREADY_ESTABLISHED:
      'PQ handshake has already been established for this room.',
    RATCHET_REPLAY: 'Replay detected: this PQ ratchet turn index was already consumed.',
  },
  ru: {
    RATE_LIMITED: 'Слишком много созданных комнат за последнее время. Подожди и попробуй снова.',
    ROOM_CAPACITY_REACHED: 'Достигнут лимит активных комнат на сервере. Попробуй чуть позже.',
    UNAUTHORIZED: 'Комната больше не существует или токен доступа недействителен.',
    ROOM_EXPIRED: 'Срок действия комнаты истёк, данные удалены.',
    ROOM_CLOSED: 'Эта комната уже закрыта.',
    QUERY_SECRET_FORBIDDEN: 'Токены доступа запрещено передавать в параметрах URL.',
    FORBIDDEN_ROLE: 'Роль твоего токена не позволяет выполнить это действие.',
    FORBIDDEN: 'Роль твоего токена не позволяет выполнить это действие.',
    TOO_MANY_SUBSCRIBERS: 'К этой комнате уже подключено слишком много наблюдателей.',
    PQ_HANDSHAKE_REQUIRED: 'Сначала нужно завершить PQ-рукопожатие, прежде чем отправлять сообщения.',
    PQ_HANDSHAKE_ALREADY_ESTABLISHED: 'PQ-рукопожатие для этой комнаты уже завершено.',
    RATCHET_REPLAY: 'Обнаружен повтор: этот индекс PQ-ratchet уже использован.',
  },
};

export function localizeApiError(
  locale: Locale,
  code: string | undefined,
  fallbackMessage: string,
): string {
  if (code) {
    const mapped = API_ERROR_MAP[locale][code];
    if (mapped) {
      return mapped;
    }
  }
  return fallbackMessage;
}

export function formatCountdown(expiresAtIso: string, nowMs = Date.now()): {
  formatted: string;
  expired: boolean;
  remainingSeconds: number;
} {
  const targetMs = Date.parse(expiresAtIso);
  if (Number.isNaN(targetMs)) {
    return { formatted: '00:00', expired: true, remainingSeconds: 0 };
  }
  const remainingMs = targetMs - nowMs;
  if (remainingMs <= 0) {
    return { formatted: '00:00', expired: true, remainingSeconds: 0 };
  }
  const diffSec = Math.ceil(remainingMs / 1000);
  const hours = Math.floor(diffSec / 3600);
  const minutes = Math.floor((diffSec % 3600) / 60);
  const seconds = diffSec % 60;

  const pad = (n: number) => String(n).padStart(2, '0');
  const formatted =
    hours > 0 ? `${pad(hours)}:${pad(minutes)}:${pad(seconds)}` : `${pad(minutes)}:${pad(seconds)}`;

  return {
    formatted,
    expired: false,
    remainingSeconds: diffSec,
  };
}

export function formatMessageTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return '';
  }
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
