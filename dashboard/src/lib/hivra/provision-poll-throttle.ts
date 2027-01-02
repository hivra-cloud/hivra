import {
  formatProvisionStageLabel,
  isProvisionStage,
  type ProvisionStage,
} from "@/lib/hivra/provision-callback";

// When signed host callbacks (`POST /api/hivra/internal/provision-callback`)
// are actively updating `operation_payload.stage_updated_at` with a
// non-terminal stage, skip redundant 2-second Proxmox SSH log greps while the
// callback is fresh and cap fallback SSH probes to one per 10s. Terminal
// callbacks (`ready`/`failed`) always bypass throttling for instant convergence.
const CALLBACK_FRESH_SSH_SKIP_MS = 12_000;
const CALLBACK_STARTING_TUNNEL_SSH_SKIP_MS = 4_000;
const CALLBACK_FALLBACK_SSH_COOLDOWN_MS = 10_000;
const CALLBACK_MAX_THROTTLED_STREAK_MS = 60_000;
const CALLBACK_FUTURE_SKEW_TOLERANCE_MS = 5_000;
const MAX_TRACKED_FALLBACK_POLL_KEYS = 500;

type CallbackPollThrottleRecord = {
  lastFallbackAtMs: number | null;
  lastFallbackStage: ProvisionStage | null;
  lastFallbackStageUpdatedAtMs: number | null;
  throttledStreakStartedAtMs: number | null;
};

const callbackPollThrottleState = new Map<string, CallbackPollThrottleRecord>();

export function resetProxmoxProvisionPollThrottleForTests(): void {
  callbackPollThrottleState.clear();
}

export function clearProxmoxProvisionPollThrottle(pollKey: string): void {
  callbackPollThrottleState.delete(pollKey);
}

function recordCallbackPollThrottleState(
  pollKey: string,
  record: CallbackPollThrottleRecord,
): void {
  if (callbackPollThrottleState.has(pollKey)) {
    callbackPollThrottleState.delete(pollKey);
  } else if (callbackPollThrottleState.size >= MAX_TRACKED_FALLBACK_POLL_KEYS) {
    const oldestKey = callbackPollThrottleState.keys().next().value;
    if (oldestKey !== undefined) callbackPollThrottleState.delete(oldestKey);
  }
  callbackPollThrottleState.set(pollKey, record);
}

function isNonTerminalProvisionStage(
  stage: ProvisionStage | null,
): stage is Exclude<ProvisionStage, "ready" | "failed"> {
  return stage !== null && stage !== "ready" && stage !== "failed";
}

export function extractPayloadProvisionStage(
  payload: Record<string, unknown> | null,
): ProvisionStage | null {
  return typeof payload?.stage === "string" && isProvisionStage(payload.stage)
    ? payload.stage
    : null;
}

export function evaluateCallbackBackedPollThrottle(input: {
  convergenceOperationKind: "provision" | "start" | "restart" | "resize";
  pollKey: string;
  payload: Record<string, unknown> | null;
  nowMs?: number;
}): { throttle: true; stage: ProvisionStage; stageLabel: string } | { throttle: false; payloadStage: ProvisionStage | null } {
  const payloadStage = extractPayloadProvisionStage(input.payload);
  const rawStageUpdatedAt =
    typeof input.payload?.stage_updated_at === "string"
      ? Date.parse(input.payload.stage_updated_at)
      : Number.NaN;
  const nowMs = input.nowMs ?? Date.now();
  const hasActiveCallbackProgress =
    input.convergenceOperationKind === "provision" &&
    isNonTerminalProvisionStage(payloadStage) &&
    Number.isFinite(rawStageUpdatedAt) &&
    rawStageUpdatedAt <= nowMs + CALLBACK_FUTURE_SKEW_TOLERANCE_MS;

  if (!hasActiveCallbackProgress || !payloadStage) {
    return { throttle: false, payloadStage };
  }

  const freshSkipWindowMs =
    payloadStage === "starting_tunnel"
      ? CALLBACK_STARTING_TUNNEL_SSH_SKIP_MS
      : CALLBACK_FRESH_SSH_SKIP_MS;
  const callbackAgeMs = nowMs - rawStageUpdatedAt;
  const existing = callbackPollThrottleState.get(input.pollKey);
  const throttledStreakMs =
    existing?.throttledStreakStartedAtMs != null
      ? nowMs - existing.throttledStreakStartedAtMs
      : 0;
  // Never let continuous non-terminal callback replays suppress SSH convergence
  // indefinitely: force a real SSH observation at least once per 60s.
  const forcedSshCeilingReached =
    existing?.throttledStreakStartedAtMs != null &&
    (!Number.isFinite(throttledStreakMs) ||
      throttledStreakMs < 0 ||
      throttledStreakMs >= CALLBACK_MAX_THROTTLED_STREAK_MS);

  const withinFreshCallbackWindow =
    callbackAgeMs >= -CALLBACK_FUTURE_SKEW_TOLERANCE_MS &&
    callbackAgeMs < freshSkipWindowMs;
  const fallbackAgeMs =
    existing?.lastFallbackAtMs != null ? nowMs - existing.lastFallbackAtMs : Number.NaN;
  const withinFallbackCooldown =
    existing !== undefined &&
    existing.lastFallbackAtMs !== null &&
    existing.lastFallbackStage === payloadStage &&
    existing.lastFallbackStageUpdatedAtMs === rawStageUpdatedAt &&
    Number.isFinite(fallbackAgeMs) &&
    fallbackAgeMs >= 0 &&
    fallbackAgeMs < CALLBACK_FALLBACK_SSH_COOLDOWN_MS;

  if (!forcedSshCeilingReached && (withinFreshCallbackWindow || withinFallbackCooldown)) {
    recordCallbackPollThrottleState(input.pollKey, {
      lastFallbackAtMs: existing?.lastFallbackAtMs ?? null,
      lastFallbackStage: existing?.lastFallbackStage ?? null,
      lastFallbackStageUpdatedAtMs: existing?.lastFallbackStageUpdatedAtMs ?? null,
      throttledStreakStartedAtMs: existing?.throttledStreakStartedAtMs ?? nowMs,
    });
    return {
      throttle: true,
      stage: payloadStage,
      stageLabel: formatProvisionStageLabel(payloadStage),
    };
  }

  recordCallbackPollThrottleState(input.pollKey, {
    lastFallbackAtMs: nowMs,
    lastFallbackStage: payloadStage,
    lastFallbackStageUpdatedAtMs: rawStageUpdatedAt,
    throttledStreakStartedAtMs: null,
  });
  return { throttle: false, payloadStage };
}

const TERMINAL_CONVERGENCE_COOLDOWN_MS = 3_000;
const MAX_TRACKED_TERMINAL_CONVERGENCES = 500;

type TerminalConvergenceState = {
  inFlight: boolean;
  ownerToken: symbol | null;
  lastCompletedAtMs: number | null;
};

const terminalConvergenceState = new Map<string, TerminalConvergenceState>();

export function resetProvisionCallbackConvergenceGuardForTests(): void {
  terminalConvergenceState.clear();
}

export function tryAcquireTerminalConvergenceSlot(key: string, nowMs = Date.now()): symbol | null {
  const existing = terminalConvergenceState.get(key);
  if (existing) {
    if (existing.inFlight) return null;
    if (
      existing.lastCompletedAtMs !== null &&
      nowMs >= existing.lastCompletedAtMs &&
      nowMs - existing.lastCompletedAtMs < TERMINAL_CONVERGENCE_COOLDOWN_MS
    ) {
      return null;
    }
    terminalConvergenceState.delete(key);
  } else if (terminalConvergenceState.size >= MAX_TRACKED_TERMINAL_CONVERGENCES) {
    let evictKey: string | undefined;
    for (const [candidateKey, candidateState] of terminalConvergenceState.entries()) {
      if (!candidateState.inFlight) {
        evictKey = candidateKey;
        break;
      }
    }
    if (evictKey === undefined) return null;
    terminalConvergenceState.delete(evictKey);
  }
  const ownerToken = Symbol("terminal-convergence");
  terminalConvergenceState.set(key, {
    inFlight: true,
    ownerToken,
    lastCompletedAtMs: null,
  });
  return ownerToken;
}

export function releaseTerminalConvergenceSlot(
  key: string,
  ownerToken: symbol,
  nowMs = Date.now(),
): void {
  const existing = terminalConvergenceState.get(key);
  if (!existing || existing.ownerToken !== ownerToken) return;
  terminalConvergenceState.delete(key);
  terminalConvergenceState.set(key, {
    inFlight: false,
    ownerToken: null,
    lastCompletedAtMs: nowMs,
  });
}
