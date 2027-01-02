import { NextRequest } from "next/server";

const mockMaybeSingle = jest.fn();
const mockSelectEq = jest.fn();
const mockUpdateSelectMaybeSingle = jest.fn();
const mockUpdate = jest.fn();
const mockAdvanceProxmoxProvisionPoll = jest.fn();
const mockScheduleWorkspaceOpenSpan = jest.fn();
const mockAfterResponse = jest.fn();
const mockRunAgentPostReadySeedsOnce = jest.fn();
const mockResolveHivraAgentExecutionContext = jest.fn();

jest.mock("@/lib/supabase", () => ({
  supabaseAdmin: {
    from: jest.fn(() => ({
      select: jest.fn(() => {
        const query = {
          eq: (...args: unknown[]) => {
            mockSelectEq(...args);
            return query;
          },
          maybeSingle: mockMaybeSingle,
        };
        return query;
      }),
      update: mockUpdate,
    })),
  },
}));

jest.mock("@/lib/hivra/proxmox-provision-poll", () => ({
  advanceProxmoxProvisionPoll: (...args: unknown[]) => mockAdvanceProxmoxProvisionPoll(...args),
}));

jest.mock("@/lib/hivra/after-response", () => ({
  runAfterResponse: (...args: unknown[]) => mockAfterResponse(...args),
}));

jest.mock("@/lib/hivra/agent-bootstrap-upkeep", () => ({
  ...jest.requireActual("@/lib/hivra/agent-bootstrap-upkeep"),
  runAgentPostReadySeedsOnce: (...args: unknown[]) => mockRunAgentPostReadySeedsOnce(...args),
}));

jest.mock("@/lib/hivra/agent-execution-context", () => ({
  resolveHivraAgentExecutionContext: (...args: unknown[]) => mockResolveHivraAgentExecutionContext(...args),
}));

jest.mock("@/lib/telemetry/workspace-open-latency", () => ({
  ...jest.requireActual("@/lib/telemetry/workspace-open-latency"),
  scheduleWorkspaceOpenSpan: (...args: unknown[]) => mockScheduleWorkspaceOpenSpan(...args),
}));

import { POST } from "../route";
import { resetRateLimitStoreForTest } from "@/lib/rate-limit";
import {
  issueProvisionCallbackToken,
  verifyProvisionCallbackToken,
} from "@/lib/hivra/provision-callback";
import { resetProvisionCallbackConvergenceGuardForTests } from "@/lib/hivra/provision-poll-throttle";

describe("POST /api/hivra/internal/provision-callback", () => {
  const ORIGINAL_SECRET = process.env.HIVRA_PROVISION_CALLBACK_SECRET;

  beforeEach(() => {
    jest.clearAllMocks();
    resetRateLimitStoreForTest();
    resetProvisionCallbackConvergenceGuardForTests();
    process.env.HIVRA_PROVISION_CALLBACK_SECRET = "test-callback-signing-secret-32-chars";
    mockUpdate.mockReturnValue({
      eq: jest.fn(() => ({
        eq: jest.fn(() => ({
          in: jest.fn(() => ({
            eq: jest.fn(() => ({
              select: jest.fn(() => ({
                maybeSingle: mockUpdateSelectMaybeSingle,
              })),
            })),
          })),
        })),
      })),
    });
  });

  afterAll(() => {
    if (ORIGINAL_SECRET === undefined) delete process.env.HIVRA_PROVISION_CALLBACK_SECRET;
    else process.env.HIVRA_PROVISION_CALLBACK_SECRET = ORIGINAL_SECRET;
  });

  it("rejects requests without a bearer token", async () => {
    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "vm_booting" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(401);
  });

  it("rejects requests with an invalid or expired token", async () => {
    const expiredToken = issueProvisionCallbackToken({
      agentId: "agent-1",
      operationId: "op-1",
      expiresAtMs: Date.now() - 10_000,
    });
    expect(expiredToken).toBeTruthy();
    expect(
      verifyProvisionCallbackToken({
        token: expiredToken!,
        agentId: "agent-1",
        operationId: "op-1",
      }),
    ).toBe(false);

    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${expiredToken}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "vm_booting" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(401);
  });

  it("rejects unknown stages", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "not_a_stage" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(400);
  });

  it("updates operation_payload stage without converging on intermediate stage", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      status: "provisioning",
      operation_id: "op-1",
      operation_kind: "provision",
      operation_payload: { vmid: 123 },
    };
    mockMaybeSingle.mockResolvedValue({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValue({ data: row, error: null });

    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "installing_app" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.data.stage).toBe("installing_app");
    expect(json.data.converged).toBe(false);
    expect(mockAdvanceProxmoxProvisionPoll).not.toHaveBeenCalled();
  });

  it("triggers immediate convergence when stage is ready", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      status: "provisioning",
      operation_id: "op-1",
      operation_kind: "provision",
      operation_payload: {},
    };
    mockMaybeSingle.mockResolvedValue({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValue({ data: row, error: null });
    mockAdvanceProxmoxProvisionPoll.mockResolvedValue({
      agent: { ...row, status: "running" },
      stop: false,
    });

    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.data.converged).toBe(true);
    expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledWith(
      "user-1",
      row,
      expect.any(Function),
    );
  });

  it("ignores stale callbacks whose operationId no longer matches operation_id", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-old" })!;
    mockMaybeSingle.mockResolvedValue({
      data: {
        id: "agent-1",
        user_id: "user-1",
        status: "running",
        operation_id: "op-new",
        operation_payload: {},
      },
      error: null,
    });

    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-old", stage: "ready" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.data.ignored).toBe(true);
    expect(mockUpdate).not.toHaveBeenCalled();
    expect(mockAdvanceProxmoxProvisionPoll).not.toHaveBeenCalled();
  });

  it("accepts Authorization: Bearer fallback for N-1 provisioner hosts", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    mockMaybeSingle.mockResolvedValueOnce({
      data: {
        id: "agent-1",
        status: "provisioning",
        operation_id: "op-1",
        operation_kind: "provision",
        metadata: {},
      },
      error: null,
    });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: { id: "agent-1" }, error: null });

    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "vm_booting" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(200);
  });

  it("maps ssh_attested/cloud_init_ready/guest_bundle_transferred and stamps container_ready_at only post-cloud-init", async () => {
    const agentId = "11111111-1111-4111-8111-111111111111";
    const operationId = "22222222-2222-4222-8222-222222222222";
    const token = issueProvisionCallbackToken({ agentId, operationId })!;
    const row = {
      id: agentId,
      user_id: "user-1",
      type: "codex",
      status: "provisioning",
      operation_id: operationId,
      operation_kind: "provision",
      created_at: new Date(Date.now() - 12_000).toISOString(),
      operation_payload: { vmid: 123 },
    };

    // Pre-cloud-init ssh_attested maps to guest_ssh_wait UI stage but must NOT stamp container_ready_at yet.
    mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    const attestedRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId, operationId, stage: "ssh_attested" }),
    }));
    expect(attestedRes.status).toBe(200);
    expect((await attestedRes.json()).data.stage).toBe("guest_ssh_wait");
    expect(mockUpdate).toHaveBeenCalledWith(
      expect.objectContaining({
        operation_payload: expect.not.objectContaining({ container_ready_at: expect.anything() }),
      }),
    );

    // Post-cloud-init cloud_init_ready stamps container_ready_at.
    mockUpdate.mockClear();
    mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    const cloudInitRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId, operationId, stage: "cloud_init_ready" }),
    }));
    expect(cloudInitRes.status).toBe(200);
    expect((await cloudInitRes.json()).data.stage).toBe("guest_ssh_wait");
    expect(mockUpdate).toHaveBeenCalledWith(
      expect.objectContaining({
        operation_payload: expect.objectContaining({
          stage: "guest_ssh_wait",
          container_ready_at: expect.any(String),
        }),
      }),
    );

    // Subsequent guest_bundle_transferred preserves the existing container_ready_at timestamp.
    const existingReadyAt = "2027-01-02T04:00:00.000Z";
    mockUpdate.mockClear();
    mockMaybeSingle.mockResolvedValueOnce({
      data: { ...row, operation_payload: { vmid: 123, container_ready_at: existingReadyAt } },
      error: null,
    });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });

    const bundleRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId, operationId, stage: "guest_bundle_transferred" }),
    }));
    expect(bundleRes.status).toBe(200);
    expect((await bundleRes.json()).data.stage).toBe("bundle_handoff");
    expect(mockUpdate).toHaveBeenCalledWith(
      expect.objectContaining({
        operation_payload: expect.objectContaining({
          stage: "bundle_handoff",
          container_ready_at: existingReadyAt,
        }),
      }),
    );
  });

  it("falls back cleanly to legacy update when record_hivra_provision_stage RPC is not yet deployed (PGRST202)", async () => {
    const { supabaseAdmin } = jest.requireMock("@/lib/supabase") as {
      supabaseAdmin: { rpc?: jest.Mock };
    };
    supabaseAdmin.rpc = jest.fn().mockResolvedValueOnce({
      data: null,
      error: { code: "PGRST202", message: "Could not find the function" },
    });
    try {
      const agentId = "11111111-1111-4111-8111-111111111111";
      const operationId = "22222222-2222-4222-8222-222222222222";
      const token = issueProvisionCallbackToken({ agentId, operationId })!;
      const row = {
        id: agentId,
        user_id: "user-1",
        type: "codex",
        status: "provisioning",
        operation_id: operationId,
        operation_kind: "provision",
        created_at: new Date(Date.now() - 8_000).toISOString(),
        operation_payload: { vmid: 123 },
      };
      mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
      mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });

      const res = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId, operationId, stage: "cloud_init_ready" }),
      }));
      expect(res.status).toBe(200);
      expect(supabaseAdmin.rpc).toHaveBeenCalledTimes(1);
      expect(mockUpdate).toHaveBeenCalledTimes(1);
    } finally {
      delete supabaseAdmin.rpc;
    }
  });

  it("ignores delayed callbacks on deleted or non-provision operations without mutating operation_payload", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;

    for (const row of [
      { id: "agent-1", user_id: "user-1", status: "deleted", operation_id: "op-1", operation_kind: "provision", operation_payload: {} },
      { id: "agent-1", user_id: "user-1", status: "provisioning", operation_id: "op-1", operation_kind: "desktop_prepare", operation_payload: {} },
    ]) {
      mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
      const res = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "cloud_init_ready" }),
      }));
      expect(res.status).toBe(200);
      expect((await res.json()).data.ignored).toBe(true);
    }
    expect(mockUpdate).not.toHaveBeenCalled();
  });

  it("uses record_hivra_provision_stage RPC happy path, emits container_ready span once, and re-fetches fresh row on ready", async () => {
    const { supabaseAdmin } = jest.requireMock("@/lib/supabase") as {
      supabaseAdmin: { rpc?: jest.Mock };
    };
    const agentId = "11111111-1111-4111-8111-111111111111";
    const operationId = "22222222-2222-4222-8222-222222222222";
    const token = issueProvisionCallbackToken({ agentId, operationId })!;
    const initialRow = {
      id: agentId,
      user_id: "user-1",
      type: "codex",
      status: "provisioning",
      vmid: null,
      operation_id: operationId,
      operation_kind: "provision",
      created_at: new Date(Date.now() - 10_000).toISOString(),
      operation_payload: {},
    };
    const refreshedRow = {
      ...initialRow,
      vmid: 942,
      operation_payload: {
        stage: "ready",
        container_ready_at: "2027-01-02T05:00:00.000Z",
      },
    };

    supabaseAdmin.rpc = jest.fn()
      .mockResolvedValueOnce({
        data: [{
          operation_payload: { stage: "guest_ssh_wait", container_ready_at: "2027-01-02T05:00:00.000Z" },
          container_ready_newly_marked: true,
        }],
        error: null,
      })
      .mockResolvedValueOnce({
        data: [{
          operation_payload: { stage: "ready", container_ready_at: "2027-01-02T05:00:00.000Z" },
          container_ready_newly_marked: false,
        }],
        error: null,
      });

    try {
      // 1. First post-cloud-init callback via RPC emits container_ready span.
      mockMaybeSingle.mockResolvedValueOnce({ data: initialRow, error: null });
      const cloudRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId, operationId, stage: "cloud_init_ready" }),
      }));
      expect(cloudRes.status).toBe(200);
      expect(cloudRes.headers.get("cache-control")).toBe("no-store");
      expect(mockUpdate).not.toHaveBeenCalled();
      expect(mockScheduleWorkspaceOpenSpan).toHaveBeenCalledTimes(1);
      expect(mockScheduleWorkspaceOpenSpan).toHaveBeenCalledWith(expect.objectContaining({
        openId: operationId,
        resourceId: agentId,
        stage: "container_ready",
        outcome: "ok",
        source: "provision-callback",
        runtime: "codex",
      }));

      // 2. Ready callback via RPC re-fetches fresh agent row (picking up vmid=942) before convergence.
      mockScheduleWorkspaceOpenSpan.mockClear();
      mockMaybeSingle
        .mockResolvedValueOnce({ data: initialRow, error: null })
        .mockResolvedValueOnce({ data: refreshedRow, error: null });
      mockAdvanceProxmoxProvisionPoll.mockResolvedValueOnce({
        agent: { ...refreshedRow, status: "running" },
        stop: false,
      });

      const readyRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId, operationId, stage: "ready" }),
      }));
      expect(readyRes.status).toBe(200);
      expect((await readyRes.json()).data.converged).toBe(true);
      expect(mockScheduleWorkspaceOpenSpan).not.toHaveBeenCalled();
      expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledWith(
        "user-1",
        refreshedRow,
        expect.any(Function),
      );
      expect(mockSelectEq).toHaveBeenCalledWith("id", agentId);
      expect(mockSelectEq).toHaveBeenCalledWith("operation_id", operationId);
      expect(mockSelectEq).toHaveBeenCalledWith("operation_kind", "provision");
    } finally {
      delete supabaseAdmin.rpc;
    }
  });

  it("rejects oversized callback payloads above 4KB with 413 before parsing", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const req = new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "vm_booting", pad: "a".repeat(5_000) }),
    });
    const res = await POST(req);
    expect(res.status).toBe(413);
    expect(res.headers.get("cache-control")).toBe("no-store");
  });

  it.each([
    ["standby_guest_attested", "guest_ssh_wait"],
    ["encrypted_workspace_mounted", "installing_base"],
    ["lockdown_verified", "starting_tunnel"],
  ] as const)("maps host launch stage %s to %s without stamping container_ready_at", async (rawStage, expectedStage) => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      status: "provisioning",
      operation_id: "op-1",
      operation_kind: "provision",
      operation_payload: {},
    };
    mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });

    const res = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: rawStage }),
    }));
    expect(res.status).toBe(200);
    expect((await res.json()).data).toMatchObject({ ok: true, stage: expectedStage, converged: false });
    expect(mockUpdate).toHaveBeenCalledWith(
      expect.objectContaining({
        operation_payload: expect.not.objectContaining({ container_ready_at: expect.anything() }),
      }),
    );
  });

  it("triggers immediate convergence when stage is failed", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      status: "provisioning",
      operation_id: "op-1",
      operation_kind: "provision",
      operation_payload: {},
    };
    mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    mockAdvanceProxmoxProvisionPoll.mockResolvedValueOnce({
      agent: { ...row, status: "error" },
      stop: false,
    });

    const res = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "failed" }),
    }));
    expect(res.status).toBe(200);
    expect((await res.json()).data).toMatchObject({ ok: true, stage: "failed", converged: true });
    expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledWith(
      "user-1",
      row,
      expect.any(Function),
    );
    expect(mockAfterResponse).not.toHaveBeenCalled();
  });

  it("schedules single-flight post-ready seeds after response with fresh execution context and strict running/no-op lifecycle gates", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      type: "codex",
      status: "provisioning",
      desired_state: "running",
      ip: "10.253.0.42",
      operation_id: "op-1",
      operation_kind: "provision",
      bootstrapped_at: null,
      bankr_skills_seeded_at: null,
      operation_payload: {},
    };
    const runningRow = {
      ...row,
      status: "running",
      desired_state: "running",
      operation_id: null,
      operation_kind: null,
    };
    const initialExecCtx = { kind: "self-managed", host: "pve-old", env: { PROXMOX_NODE: "pve-old" } };
    const refreshedExecCtx = { kind: "self-managed", host: "pve-rotated", env: { PROXMOX_NODE: "pve-rotated" } };
    mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
    mockResolveHivraAgentExecutionContext
      .mockResolvedValueOnce(initialExecCtx)
      .mockResolvedValueOnce(refreshedExecCtx);
    mockRunAgentPostReadySeedsOnce.mockResolvedValueOnce(true);
    mockAdvanceProxmoxProvisionPoll.mockImplementationOnce(async (_uid, _agent, getCtx) => {
      await getCtx();
      return { agent: runningRow, stop: false };
    });

    const res = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
    }));
    expect(res.status).toBe(200);
    expect((await res.json()).data.converged).toBe(true);
    expect(mockAfterResponse).toHaveBeenCalledTimes(1);
    expect(mockAfterResponse.mock.calls[0][1]).toMatchObject({
      failureType: "provision_callback_post_ready_seed_failed",
      agentId: "agent-1",
      operationId: "op-1",
    });

    // Running the scheduled background callback re-reads the latest DB row and
    // re-resolves a fresh execution context (never reusing pre-convergence memoizedContext).
    mockMaybeSingle.mockResolvedValueOnce({ data: runningRow, error: null });
    await (mockAfterResponse.mock.calls[0][0] as () => Promise<void>)();
    expect(mockResolveHivraAgentExecutionContext).toHaveBeenCalledTimes(2);
    expect(mockResolveHivraAgentExecutionContext).toHaveBeenNthCalledWith(2, "user-1", runningRow);
    expect(mockRunAgentPostReadySeedsOnce).toHaveBeenCalledWith(runningRow, "user-1", refreshedExecCtx);

    // If a concurrent poll already stamped seeds, DELETE marked desired_state=deleted,
    // or a concurrent stop/snapshot/restore changed desired_state or claimed operation_id
    // before runAfterResponse executes, re-running skips SSH seeding cleanly.
    mockRunAgentPostReadySeedsOnce.mockClear();
    mockResolveHivraAgentExecutionContext.mockClear();
    for (const staleLatestRow of [
      {
        ...runningRow,
        bootstrapped_at: "2027-01-02T05:00:05.000Z",
        bankr_skills_seeded_at: "2027-01-02T05:00:06.000Z",
      },
      { ...runningRow, desired_state: "deleted" },
      { ...runningRow, desired_state: "stopped" },
      { ...runningRow, operation_id: "op-stop-2", operation_kind: "stop" },
    ]) {
      mockMaybeSingle.mockResolvedValueOnce({ data: staleLatestRow, error: null });
      await (mockAfterResponse.mock.calls[0][0] as () => Promise<void>)();
    }
    expect(mockResolveHivraAgentExecutionContext).not.toHaveBeenCalled();
    expect(mockRunAgentPostReadySeedsOnce).not.toHaveBeenCalled();
  });

  it("skips scheduling post-ready seeds when poll.stop is true, desired_state !== running, or operation_id is active", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      type: "codex",
      status: "provisioning",
      desired_state: "running",
      ip: "10.253.0.42",
      operation_id: "op-1",
      operation_kind: "provision",
      bootstrapped_at: null,
      bankr_skills_seeded_at: null,
      operation_payload: {},
    };

    for (const pollResult of [
      { agent: { ...row, status: "running", desired_state: "running", operation_id: null }, stop: true },
      { agent: { ...row, status: "running", desired_state: "deleted", operation_id: null }, stop: false },
      { agent: { ...row, status: "running", desired_state: "stopped", operation_id: null }, stop: false },
      { agent: { ...row, status: "running", desired_state: "running", operation_id: "op-snapshot-2" }, stop: false },
    ]) {
      resetProvisionCallbackConvergenceGuardForTests();
      mockMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
      mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: row, error: null });
      mockAdvanceProxmoxProvisionPoll.mockResolvedValueOnce(pollResult);
      const res = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
      }));
      expect(res.status).toBe(200);
    }
    expect(mockAfterResponse).not.toHaveBeenCalled();
  });

  it("ignores delayed non-terminal callbacks once operation_payload.stage is already ready or failed", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    for (const existingTerminalStage of ["ready", "failed"] as const) {
      mockMaybeSingle.mockResolvedValueOnce({
        data: {
          id: "agent-1",
          user_id: "user-1",
          status: "provisioning",
          operation_id: "op-1",
          operation_kind: "provision",
          operation_payload: { stage: existingTerminalStage },
        },
        error: null,
      });
      const res = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "lockdown_verified" }),
      }));
      expect(res.status).toBe(200);
      expect((await res.json()).data).toMatchObject({ ignored: true, reason: "already_terminal_stage" });
    }
    expect(mockUpdate).not.toHaveBeenCalled();
    expect(mockAdvanceProxmoxProvisionPoll).not.toHaveBeenCalled();
  });

  it("deduplicates concurrent and rapid-replay terminal callbacks per (agentId, operationId) and skips blank ownerId", async () => {
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      status: "provisioning",
      desired_state: "running",
      operation_id: "op-1",
      operation_kind: "provision",
      operation_payload: {},
    };

    // Concurrent in-flight terminal callback is deduplicated.
    let finishFirstPoll: (value: { agent: Record<string, unknown>; stop: boolean }) => void = () => undefined;
    mockMaybeSingle.mockResolvedValue({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValue({ data: row, error: null });
    mockAdvanceProxmoxProvisionPoll.mockImplementationOnce(
      () => new Promise((resolve) => { finishFirstPoll = resolve; }),
    );
    const p1 = POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
    }));
    for (let i = 0; i < 20 && mockAdvanceProxmoxProvisionPoll.mock.calls.length === 0; i += 1) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    const p2 = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
    }));
    expect((await p2.json()).data.converged).toBe(false);
    finishFirstPoll({ agent: { ...row, status: "running", operation_id: null }, stop: false });
    expect((await (await p1).json()).data.converged).toBe(true);
    expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledTimes(1);

    // Immediate replay within 3s cooldown is also suppressed.
    const p3 = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
    }));
    expect((await p3.json()).data.converged).toBe(false);
    expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledTimes(1);

    // Blank/missing user_id skips convergence safely.
    resetProvisionCallbackConvergenceGuardForTests();
    mockMaybeSingle.mockResolvedValueOnce({ data: { ...row, user_id: "   " }, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValueOnce({ data: { ...row, user_id: "   " }, error: null });
    const blankOwnerRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
    }));
    expect(blankOwnerRes.status).toBe(200);
    expect((await blankOwnerRes.json()).data.converged).toBe(false);
    expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledTimes(1);
  });

  it("bails out without converging when scoped RPC re-read returns null or errors, and converges immediately on out-of-order stage", async () => {
    const { supabaseAdmin } = jest.requireMock("@/lib/supabase") as {
      supabaseAdmin: { rpc?: jest.Mock };
    };
    const agentId = "11111111-1111-4111-8111-111111111111";
    const operationId = "22222222-2222-4222-8222-222222222222";
    const token = issueProvisionCallbackToken({ agentId, operationId })!;
    const initialRow = {
      id: agentId,
      user_id: "user-1",
      type: "codex",
      status: "provisioning",
      desired_state: "running",
      vmid: 942,
      operation_id: operationId,
      operation_kind: "provision",
      operation_payload: {},
    };
    supabaseAdmin.rpc = jest.fn().mockResolvedValue({
      data: [{ operation_payload: { stage: "ready" }, container_ready_newly_marked: false }],
      error: null,
    });

    try {
      // Scoped re-read returns null (operation superseded by a newer restart/resize) -> must not fall back to updatedAgent.
      mockMaybeSingle
        .mockResolvedValueOnce({ data: initialRow, error: null })
        .mockResolvedValueOnce({ data: null, error: null });
      const supersededRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId, operationId, stage: "ready" }),
      }));
      expect(supersededRes.status).toBe(200);
      expect((await supersededRes.json()).data.converged).toBe(false);
      expect(mockAdvanceProxmoxProvisionPoll).not.toHaveBeenCalled();

      // Scoped re-read errors -> must not fall back to updatedAgent.
      mockMaybeSingle
        .mockResolvedValueOnce({ data: initialRow, error: null })
        .mockResolvedValueOnce({ data: null, error: { message: "transient db error" } });
      const errorRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId, operationId, stage: "ready" }),
      }));
      expect(errorRes.status).toBe(200);
      expect((await errorRes.json()).data.converged).toBe(false);
      expect(mockAdvanceProxmoxProvisionPoll).not.toHaveBeenCalled();

      // Out-of-order host callback overwrote operation_payload.stage with fresh starting_tunnel -> still converges without enabling poll throttle.
      const outOfOrderRow = {
        ...initialRow,
        operation_payload: {
          stage: "starting_tunnel",
          stage_updated_at: new Date().toISOString(),
        },
      };
      mockMaybeSingle
        .mockResolvedValueOnce({ data: initialRow, error: null })
        .mockResolvedValueOnce({ data: outOfOrderRow, error: null });
      mockAdvanceProxmoxProvisionPoll.mockResolvedValueOnce({
        agent: { ...outOfOrderRow, status: "running", operation_id: null },
        stop: false,
      });
      const outOfOrderRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
        method: "POST",
        headers: { "x-hivra-callback-token": `${token}` },
        body: JSON.stringify({ agentId, operationId, stage: "ready" }),
      }));
      expect(outOfOrderRes.status).toBe(200);
      expect((await outOfOrderRes.json()).data.converged).toBe(true);
      expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledWith(
        "user-1",
        outOfOrderRow,
        expect.any(Function),
      );
    } finally {
      delete supabaseAdmin.rpc;
    }
  });

  it("keys terminal convergence slots by stage and protects in-flight entries from cap eviction or stale releases", async () => {
    const {
      releaseTerminalConvergenceSlot,
      tryAcquireTerminalConvergenceSlot,
    } = await import("@/lib/hivra/provision-poll-throttle");
    const token = issueProvisionCallbackToken({ agentId: "agent-1", operationId: "op-1" })!;
    const row = {
      id: "agent-1",
      user_id: "user-1",
      status: "provisioning",
      desired_state: "running",
      operation_id: "op-1",
      operation_kind: "provision",
      operation_payload: {},
    };

    // 1. A recent "ready" convergence attempt does not block a subsequent "failed" callback for the same (agentId, operationId).
    mockMaybeSingle.mockResolvedValue({ data: row, error: null });
    mockUpdateSelectMaybeSingle.mockResolvedValue({ data: row, error: null });
    mockAdvanceProxmoxProvisionPoll
      .mockResolvedValueOnce({ agent: row, stop: false })
      .mockResolvedValueOnce({ agent: { ...row, status: "error" }, stop: false });

    const readyRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "ready" }),
    }));
    expect(readyRes.status).toBe(200);
    expect((await readyRes.json()).data.converged).toBe(false);

    const failedRes = await POST(new NextRequest("https://example.test/api/hivra/internal/provision-callback", {
      method: "POST",
      headers: { "x-hivra-callback-token": `${token}` },
      body: JSON.stringify({ agentId: "agent-1", operationId: "op-1", stage: "failed" }),
    }));
    expect(failedRes.status).toBe(200);
    expect((await failedRes.json()).data.converged).toBe(true);
    expect(mockAdvanceProxmoxProvisionPoll).toHaveBeenCalledTimes(2);

    // 2. Cap eviction prefers completed entries and never evicts active in-flight slots; wrong ownerToken cannot release an active slot.
    resetProvisionCallbackConvergenceGuardForTests();
    const activeToken = tryAcquireTerminalConvergenceSlot("active:op:ready", 1_000);
    expect(activeToken).not.toBeNull();
    releaseTerminalConvergenceSlot("active:op:ready", Symbol("wrong-owner"), 1_001);
    expect(tryAcquireTerminalConvergenceSlot("active:op:ready", 10_000)).toBeNull();

    for (let i = 0; i < 499; i += 1) {
      const t = tryAcquireTerminalConvergenceSlot(`done-${i}:op:ready`, 1_000);
      expect(t).not.toBeNull();
      releaseTerminalConvergenceSlot(`done-${i}:op:ready`, t!, 1_001);
    }
    // 501st entry evicts a completed entry, NOT "active:op:ready".
    const overflowToken = tryAcquireTerminalConvergenceSlot("overflow:op:ready", 1_002);
    expect(overflowToken).not.toBeNull();
    expect(tryAcquireTerminalConvergenceSlot("active:op:ready", 10_000)).toBeNull();
    releaseTerminalConvergenceSlot("active:op:ready", activeToken!, 10_001);
    releaseTerminalConvergenceSlot("overflow:op:ready", overflowToken!, 10_001);

    // 3. 500-all-inFlight saturation: fails closed (returns null) without evicting any active inFlight entry,
    //    and allows acquisition once an active slot completes.
    resetProvisionCallbackConvergenceGuardForTests();
    const activeTokens: Array<{ key: string; token: symbol }> = [];
    for (let i = 0; i < 500; i += 1) {
      const key = `sat-${i}:op:ready`;
      const t = tryAcquireTerminalConvergenceSlot(key, 2_000);
      expect(t).not.toBeNull();
      activeTokens.push({ key, token: t! });
    }
    expect(tryAcquireTerminalConvergenceSlot("sat-500:op:ready", 2_001)).toBeNull();
    // Every single one of the 500 active slots remains protected (cannot be re-acquired).
    expect(tryAcquireTerminalConvergenceSlot("sat-0:op:ready", 20_000)).toBeNull();
    expect(tryAcquireTerminalConvergenceSlot("sat-499:op:ready", 20_000)).toBeNull();
    // Releasing one slot allows the 501st key to evict the completed slot and acquire cleanly.
    releaseTerminalConvergenceSlot(activeTokens[0].key, activeTokens[0].token, 2_002);
    const acquiredAfterRelease = tryAcquireTerminalConvergenceSlot("sat-500:op:ready", 2_003);
    expect(acquiredAfterRelease).not.toBeNull();
    expect(tryAcquireTerminalConvergenceSlot("sat-499:op:ready", 20_000)).toBeNull();
    releaseTerminalConvergenceSlot("sat-500:op:ready", acquiredAfterRelease!, 2_004);
    for (const { key, token: t } of activeTokens.slice(1)) {
      releaseTerminalConvergenceSlot(key, t, 2_005);
    }
  });
});
