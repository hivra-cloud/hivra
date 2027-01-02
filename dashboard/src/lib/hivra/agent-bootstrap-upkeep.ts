import "server-only";

import { trimTrailingSlashes } from "@/lib/string-utils";
import { getAccountMemory } from "@/lib/account-memory";
import {
  brainLinkRuntimeForType,
  isSharedMemoryCompatibleType,
} from "@/lib/agent-network/brain-compatibility";
import {
  getOrgBrainConfig,
  issueBrainNonce,
  recordBrainEnrollment,
} from "@/lib/agent-network/brain-store";
import { beginJoin } from "@/lib/agent-network/store";
import { decryptApiKey } from "@/lib/crypto";
import { seedAgentBox } from "@/lib/hivra/agent-bootstrap";
import { logHivraAgentEvent } from "@/lib/hivra/agent-events";
import { type HivraAgentExecutionContext } from "@/lib/hivra/agent-execution-context";
import { buildBoxLlmPayload, readStoredLlmConfig, type BoxLlmPayload } from "@/lib/hivra/agent-llm";
import { bankrSkillsDirForType, seedBankrSkillsOntoBox } from "@/lib/hivra/bankr-skills-seed";
import { seedBrainLinkOntoBox } from "@/lib/hivra/brain-link-seed";
import { installCuratedSkillsOnBox } from "@/lib/hivra/skill-install";
import { coerceSkillIds } from "@/lib/hivra/template-skills";
import { isAgentAwake } from "@/lib/hivra/agent-sleep-store";
import { log } from "@/lib/logger";
import { supabaseAdmin } from "@/lib/supabase";

const MAX_IN_FLIGHT_POST_READY_SEEDS = 500;
const inFlightPostReadySeeds = new Map<string, Promise<boolean>>();
const inFlightBootstrapLanes = new Map<string, { token: symbol; inputKey: string; promise: Promise<boolean> }>();

export function resetInFlightPostReadySeedsForTests(): void {
  inFlightPostReadySeeds.clear();
  inFlightBootstrapLanes.clear();
}

function isAgentEligibleForPostReadySeeding(agent: Record<string, unknown>): boolean {
  return (
    isAgentAwake(agent) &&
    agent.status === "running" &&
    (agent.desired_state === undefined || agent.desired_state === "running") &&
    agent.operation_id == null &&
    Boolean(agent.ip)
  );
}

function bootstrapInputFingerprint(agent: Record<string, unknown>): string {
  const llmConfig = readStoredLlmConfig(agent.llm_config);
  return JSON.stringify([
    (agent.updated_at as string | null) ?? null,
    (agent.name as string | null) ?? null,
    (agent.goal as string | null) ?? null,
    (agent.context as string | null) ?? null,
    (agent.personality as string | null) ?? null,
    (agent.emoji as string | null) ?? null,
    (agent.soul_prompt_id as string | null) ?? null,
    llmConfig?.provider ?? null,
    llmConfig?.mode ?? null,
    llmConfig?.model ?? null,
    llmConfig?.proxyKeyId ?? null,
    llmConfig?.enabledAt ?? null,
    Boolean(agent.llm_api_key_encrypted),
  ]);
}

type NullableFilterQuery<T> = {
  eq: (column: string, value: unknown) => T;
  is: (column: string, value: null) => T;
};

function applyNullableColumnMatch<T extends NullableFilterQuery<T>>(
  query: T,
  agent: Record<string, unknown>,
  column: string,
): T {
  if (!Object.prototype.hasOwnProperty.call(agent, column) || agent[column] === undefined) {
    return query;
  }
  return agent[column] === null ? query.is(column, null) : query.eq(column, agent[column]);
}

export async function maybeSeedBootstrap(
  agent: Record<string, unknown>,
  userId: string,
  authority: HivraAgentExecutionContext,
  options?: { laneToken?: symbol },
): Promise<boolean> {
  if (!supabaseAdmin) return false;
  if (!isAgentEligibleForPostReadySeeding(agent) || agent.bootstrapped_at) return false;
  let llm: BoxLlmPayload | null = null;
  const llmConfig = readStoredLlmConfig(agent.llm_config);
  if (llmConfig && typeof agent.llm_api_key_encrypted === "string" && agent.llm_api_key_encrypted) {
    try {
      llm = buildBoxLlmPayload(llmConfig, decryptApiKey(agent.llm_api_key_encrypted));
    } catch (e) {
      log.warn("hivra bootstrap could not decrypt llm key; seeding without llm config", {
        source: "hivra/agents/[id]",
        failureType: "hivra_agent_llm_key_decrypt_failed",
        userId,
        agentId: String(agent.id),
        errorMessage: e instanceof Error ? e.message : String(e),
      });
    }
  }

  let sharedMemoryLinkEnabled = false;
  let sharedMemoryOrgId: string | null = null;
  let sharedMemoryIdentityId: string | null = null;
  const agentType = (agent.type as string | null) ?? null;
  const brainRuntime = brainLinkRuntimeForType(agentType);
  const checkSharedMemory = Boolean(supabaseAdmin && isSharedMemoryCompatibleType(agentType));
  const [sharedMemory, personalOrgRes, mappingRes] = await Promise.all([
    getAccountMemory(userId),
    checkSharedMemory
      ? Promise.resolve(
          supabaseAdmin
            .from("hivra_orgs")
            .select("id")
            .eq("kind", "personal")
            .eq("personal_owner_user_id", userId)
            .maybeSingle(),
        ).catch(() => ({ data: null }))
      : Promise.resolve({ data: null }),
    checkSharedMemory
      ? Promise.resolve(
          supabaseAdmin
            .from("hivra_canonical_source_mappings")
            .select("agent_identity_id")
            .eq("user_id", userId)
            .eq("source_kind", "hivra")
            .eq("source_id", String(agent.id))
            .maybeSingle(),
        ).catch(() => ({ data: null }))
      : Promise.resolve({ data: null }),
  ]);
  if (checkSharedMemory && personalOrgRes?.data?.id) {
    try {
      const orgId = String(personalOrgRes.data.id);
      const identityId = mappingRes?.data?.agent_identity_id
        ? String(mappingRes.data.agent_identity_id)
        : null;
      const [brainConfig, enrollmentRes] = await Promise.all([
        getOrgBrainConfig(supabaseAdmin, orgId),
        identityId
          ? supabaseAdmin
              .from("hivra_brain_enrollments")
              .select("opted_out, status")
              .eq("agent_identity_id", identityId)
              .eq("org_id", orgId)
              .maybeSingle()
          : Promise.resolve({ data: null }),
      ]);
      if (
        brainConfig?.sharedMemoryOptedInAt &&
        !brainConfig.sharedMemoryOptedOutAt &&
        brainConfig.autoJoinPersonalDefault
      ) {
        const enrollment = enrollmentRes?.data;
        const optedOutOrRevoked =
          enrollment?.opted_out === true ||
          enrollment?.status === "opted_out" ||
          enrollment?.status === "revoked";
        if (!optedOutOrRevoked) {
          sharedMemoryLinkEnabled = true;
          sharedMemoryOrgId = orgId;
          sharedMemoryIdentityId = identityId;
        }
      }
    } catch (err) {
      log.warn("shared memory helper failed during agent bootstrap", {
        source: "hivra/agent-bootstrap-upkeep",
        userId,
        agentId: String(agent.id),
        errorMessage: err instanceof Error ? err.message : String(err),
      });
    }
  }
  const res = await seedAgentBox(
    {
      id: String(agent.id),
      name: (agent.name as string | null) ?? null,
      type: agentType,
      ip: (agent.ip as string | null) ?? null,
      vmid: (agent.vmid as number | null) ?? null,
      goal: (agent.goal as string | null) ?? null,
      context: (agent.context as string | null) ?? null,
      personality: (agent.personality as string | null) ?? null,
      emoji: (agent.emoji as string | null) ?? null,
      soulPromptId: (agent.soul_prompt_id as string | null) ?? null,
      llm,
      sharedMemory,
      ...(sharedMemoryLinkEnabled ? { sharedMemoryLinkEnabled: true } : {}),
    },
    authority,
  );
  if (!res.ok) return false;

  if (sharedMemoryLinkEnabled && brainRuntime && sharedMemoryOrgId && sharedMemoryIdentityId) {
    try {
      const { data: liveRow, error: liveRowErr } = await supabaseAdmin
        .from("hivra_agents")
        .select("status, desired_state, operation_id, sleep_state")
        .eq("id", agent.id as string)
        .eq("user_id", userId)
        .maybeSingle();
      if (
        liveRowErr ||
        !liveRow ||
        !isAgentAwake(liveRow as Record<string, unknown>) ||
        liveRow.status !== "running" ||
        liveRow.desired_state !== "running" ||
        liveRow.operation_id != null
      ) {
        return false;
      }
      const principalId = await beginJoin(supabaseAdmin, {
        orgId: sharedMemoryOrgId,
        agentIdentityId: sharedMemoryIdentityId,
        ownerUserId: userId,
        actorUserId: userId,
      });
      const { nonce } = await issueBrainNonce(supabaseAdmin, {
        orgId: sharedMemoryOrgId,
        principalId,
        purpose: "join",
        ttlSeconds: 900,
      });
      const gatewayUrl = trimTrailingSlashes(
        process.env.NEXT_PUBLIC_APP_URL?.trim() || "https://hivra.cloud",
      );
      const linkRes = await seedBrainLinkOntoBox(
        {
          ip: (agent.ip as string | null) ?? null,
          vmid: (agent.vmid as number | null) ?? null,
        },
        {
          runtime: brainRuntime,
          gatewayUrl,
          orgId: sharedMemoryOrgId,
          principalId,
          joinNonce: nonce,
        },
        authority,
      );
      if (linkRes.ok) {
        await recordBrainEnrollment(supabaseAdmin, {
          agentIdentityId: sharedMemoryIdentityId,
          orgId: sharedMemoryOrgId,
          userId,
          principalId,
          optedOut: false,
          status: "enrolled",
          linkSeeded: true,
        });
        log.info("hivra shared memory link seeded on box", {
          source: "hivra/agents/[id]",
          userId,
          agentId: agent.id as string,
          agentType: agentType ?? null,
          runtime: brainRuntime,
        });
      } else {
        log.warn("hivra shared memory link seed failed", {
          source: "hivra/agent-bootstrap-upkeep",
          failureType: "brain_link_seed_failed",
          userId,
          agentId: String(agent.id),
          agentType: agentType ?? null,
          runtime: brainRuntime,
          errorMessage: linkRes.error,
        });
      }
    } catch (err) {
      log.warn("shared memory helper failed during agent bootstrap", {
        source: "hivra/agent-bootstrap-upkeep",
        userId,
        agentId: String(agent.id),
        errorMessage: err instanceof Error ? err.message : String(err),
      });
    }
  }
  if (options?.laneToken !== undefined) {
    const activeLane = inFlightBootstrapLanes.get(`${userId}:${String(agent.id)}:bootstrap`);
    if (!activeLane || activeLane.token !== options.laneToken) {
      return false;
    }
  }
  let bootStampQuery = supabaseAdmin
    .from("hivra_agents")
    .update({ bootstrapped_at: new Date().toISOString() })
    .eq("id", agent.id as string)
    .eq("user_id", userId)
    .eq("status", "running")
    .eq("desired_state", "running")
    .is("operation_id", null)
    .is("bootstrapped_at", null);
  for (const col of ["name", "goal", "context", "personality", "emoji", "soul_prompt_id"]) {
    bootStampQuery = applyNullableColumnMatch(bootStampQuery, agent, col);
  }
  const { data: bootStampRow, error: bootStampErr } = await bootStampQuery
    .select("id")
    .maybeSingle();
  if (bootStampErr) {
    log.warn("failed to persist bootstrapped_at timestamp", { source: "hivra/agent-bootstrap-upkeep", userId, agentId: String(agent.id), code: bootStampErr.code });
    return false;
  }
  if (!bootStampRow) return false;
  await logHivraAgentEvent({ userId, event: "bootstrapped", agentId: agent.id as string, agentType: agent.type as string });
  return true;
}

async function seedBankrSkillsWithOutcome(
  agent: Record<string, unknown>,
  userId: string,
  authority: HivraAgentExecutionContext,
): Promise<{ stamped: boolean; leaseLost: boolean }> {
  if (!supabaseAdmin) return { stamped: false, leaseLost: false };
  if (!isAgentEligibleForPostReadySeeding(agent) || agent.bankr_skills_seeded_at) {
    return { stamped: false, leaseLost: false };
  }
  if (!bankrSkillsDirForType(agent.type as string | null)) {
    return { stamped: false, leaseLost: false };
  }
  const res = await seedBankrSkillsOntoBox(
    {
      id: String(agent.id),
      type: (agent.type as string | null) ?? null,
      ip: (agent.ip as string | null) ?? null,
      vmid: (agent.vmid as number | null) ?? null,
    },
    authority,
  );
  if (!res.ok) return { stamped: false, leaseLost: false };
  const { data: bankrStampRow, error: bankrStampErr } = await supabaseAdmin
    .from("hivra_agents")
    .update({ bankr_skills_seeded_at: new Date().toISOString() })
    .eq("id", agent.id as string)
    .eq("user_id", userId)
    .eq("status", "running")
    .eq("desired_state", "running")
    .is("operation_id", null)
    .select("id")
    .maybeSingle();
  if (bankrStampErr) {
    log.warn("failed to persist bankr_skills_seeded_at timestamp", { source: "hivra/agent-bootstrap-upkeep", userId, agentId: String(agent.id), code: bankrStampErr.code });
    return { stamped: false, leaseLost: false };
  }
  if (!bankrStampRow) return { stamped: false, leaseLost: true };
  await logHivraAgentEvent({
    userId,
    event: "bankr_skills_seeded",
    agentId: agent.id as string,
    agentType: agent.type as string,
    detail: { count: res.count },
  });
  return { stamped: true, leaseLost: false };
}

export async function maybeSeedBankrSkills(
  agent: Record<string, unknown>,
  userId: string,
  authority: HivraAgentExecutionContext,
): Promise<boolean> {
  return (await seedBankrSkillsWithOutcome(agent, userId, authority)).stamped;
}

export async function maybeSeedTemplateSkills(
  agent: Record<string, unknown>,
  userId: string,
  authority: HivraAgentExecutionContext,
): Promise<boolean> {
  if (!supabaseAdmin) return false;
  if (!isAgentEligibleForPostReadySeeding(agent) || agent.template_skills_seeded_at) return false;
  if (!bankrSkillsDirForType(agent.type as string | null)) return false;
  const skillIds = coerceSkillIds(agent.template_skills);
  if (skillIds.length === 0) return false;
  const res = await installCuratedSkillsOnBox(
    {
      id: String(agent.id),
      type: (agent.type as string | null) ?? null,
      ip: (agent.ip as string | null) ?? null,
      vmid: (agent.vmid as number | null) ?? null,
    },
    skillIds,
    authority,
  );
  if (!res.ok) return false;
  const { data: tmplStampRow, error: tmplStampErr } = await supabaseAdmin
    .from("hivra_agents")
    .update({ template_skills_seeded_at: new Date().toISOString() })
    .eq("id", agent.id as string)
    .eq("user_id", userId)
    .eq("status", "running")
    .eq("desired_state", "running")
    .is("operation_id", null)
    .select("id")
    .maybeSingle();
  if (tmplStampErr) {
    log.warn("failed to persist template_skills_seeded_at timestamp", { source: "hivra/agent-bootstrap-upkeep", userId, agentId: String(agent.id), code: tmplStampErr.code });
    return false;
  }
  if (!tmplStampRow) return false;
  await logHivraAgentEvent({
    userId,
    event: "template_skills_seeded",
    agentId: agent.id as string,
    agentType: agent.type as string,
    detail: { count: res.installed.length, installed: res.installed, skipped: res.skipped },
  });
  return true;
}

export function agentPostReadySeedNeeds(agent: Record<string, unknown>): {
  needsBootstrap: boolean;
  needsBankrSkills: boolean;
  needsTemplateSkills: boolean;
} {
  const runningWithIp = isAgentEligibleForPostReadySeeding(agent);
  const supportsBoxSkills = Boolean(bankrSkillsDirForType(agent.type as string | null));
  return {
    needsBootstrap: runningWithIp && agent.type !== "linux-desktop" && !agent.bootstrapped_at,
    needsBankrSkills: runningWithIp && !agent.bankr_skills_seeded_at && supportsBoxSkills,
    needsTemplateSkills:
      runningWithIp &&
      !agent.template_skills_seeded_at &&
      supportsBoxSkills &&
      coerceSkillIds(agent.template_skills).length > 0,
  };
}

export function hasAgentPostReadySeedNeeds(agent: Record<string, unknown>): boolean {
  const { needsBootstrap, needsBankrSkills, needsTemplateSkills } = agentPostReadySeedNeeds(agent);
  return needsBootstrap || needsBankrSkills || needsTemplateSkills;
}

function runSingleFlightSeedLane(
  laneKey: string,
  fn: () => Promise<boolean>,
): Promise<boolean> {
  const existing = inFlightPostReadySeeds.get(laneKey);
  if (existing) return existing;
  // Never evict an active in-flight lane at the cap; execute untracked instead
  // so existing mutual-exclusion entries remain intact.
  if (inFlightPostReadySeeds.size >= MAX_IN_FLIGHT_POST_READY_SEEDS) {
    return fn();
  }

  const task = fn().finally(() => {
    if (inFlightPostReadySeeds.get(laneKey) === task) {
      inFlightPostReadySeeds.delete(laneKey);
    }
  });

  inFlightPostReadySeeds.set(laneKey, task);
  return task;
}

function runBootstrapLane(
  laneKey: string,
  inputKey: string,
  fn: (laneToken: symbol | undefined, waitedForPrevious: boolean) => Promise<boolean>,
): Promise<boolean> {
  const existing = inFlightBootstrapLanes.get(laneKey);
  if (existing && existing.inputKey === inputKey) {
    return existing.promise;
  }
  if (!existing && inFlightBootstrapLanes.size >= MAX_IN_FLIGHT_POST_READY_SEEDS) {
    return fn(undefined, false);
  }

  const token = Symbol("bootstrap-lane");
  const runAfterPrevious = existing
    ? () => existing.promise.catch(() => false).then(() => fn(token, true))
    : () => fn(token, false);
  const entry = {
    token,
    inputKey,
    promise: Promise.resolve(false),
  };
  const task = runAfterPrevious().finally(() => {
    if (inFlightBootstrapLanes.get(laneKey) === entry) {
      inFlightBootstrapLanes.delete(laneKey);
    }
  });
  entry.promise = task;

  inFlightBootstrapLanes.delete(laneKey);
  inFlightBootstrapLanes.set(laneKey, entry);
  return task;
}

/**
 * Single-flight post-ready bootstrap & skills seeder shared between the
 * host-pushed `ready` callback and `GET /api/hivra/agents/[id]`.
 *
 * Identity bootstrap runs in parallel with skills seeding (different files),
 * while Bankr skills strictly precede template skills (same skills directory).
 * Separate `:bootstrap` and `:skills` single-flight lanes per `(userId, agentId)`
 * let an in-flight skills-only run stay deduplicated without dropping a
 * concurrent onboarding re-bootstrap (`bootstrapped_at = null`), and onboarding
 * input changes chain sequentially behind an opaque lane token (re-verifying
 * live row eligibility before executing) instead of coalescing onto stale inputs.
 */
export async function runAgentPostReadySeedsOnce(
  agent: Record<string, unknown>,
  userId: string,
  context: HivraAgentExecutionContext,
): Promise<boolean> {
  const { needsBootstrap, needsBankrSkills, needsTemplateSkills } = agentPostReadySeedNeeds(agent);
  if (!needsBootstrap && !needsBankrSkills && !needsTemplateSkills) return false;
  const agentKey = `${userId}:${String(agent.id)}`;
  const lanePromises: Array<Promise<boolean>> = [];

  if (needsBootstrap) {
    const inputKey = bootstrapInputFingerprint(agent);
    lanePromises.push(
      runBootstrapLane(`${agentKey}:bootstrap`, inputKey, async (laneToken, waitedForPrevious) => {
        let targetAgent = agent;
        if (waitedForPrevious && supabaseAdmin) {
          const { data: liveRow, error: liveErr } = await supabaseAdmin
            .from("hivra_agents")
            .select("*")
            .eq("id", String(agent.id))
            .eq("user_id", userId)
            .maybeSingle();
          if (liveErr || !liveRow) return false;
          targetAgent = liveRow as Record<string, unknown>;
          if (!isAgentEligibleForPostReadySeeding(targetAgent) || targetAgent.bootstrapped_at) {
            return false;
          }
        }
        return maybeSeedBootstrap(targetAgent, userId, context, { laneToken });
      }),
    );
  }
  if (needsBankrSkills || needsTemplateSkills) {
    lanePromises.push(
      runSingleFlightSeedLane(`${agentKey}:skills`, async () => {
        let bankrStamped = false;
        if (needsBankrSkills) {
          const outcome = await seedBankrSkillsWithOutcome(agent, userId, context);
          bankrStamped = outcome.stamped;
          if (outcome.leaseLost) return false;
        }
        const templateStamped = needsTemplateSkills && await maybeSeedTemplateSkills(agent, userId, context);
        return bankrStamped || templateStamped;
      }),
    );
  }

  const seeds = await Promise.allSettled(lanePromises);
  const seedFailure = seeds.find((seed): seed is PromiseRejectedResult => seed.status === "rejected");
  if (seedFailure) throw seedFailure.reason;
  return seeds.some((seed) => seed.status === "fulfilled" && seed.value);
}

export async function runAgentBootstrapUpkeep(
  agent: Record<string, unknown>,
  userId: string,
  getExecCtx: () => Promise<HivraAgentExecutionContext>,
): Promise<boolean> {
  if (!hasAgentPostReadySeedNeeds(agent)) return false;
  const execCtx = await getExecCtx();
  return runAgentPostReadySeedsOnce(agent, userId, execCtx);
}
