import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { auditA2AAgent, AuditA2AAgentInputSchema } from '../tools/a2aSecurityAudit.js';
import {
  preflightTxGuard,
  PreflightTxGuardInputSchema,
} from '../tools/bundledPreflight.js';
import {
  decodeAndSimulateTx,
  DecodeAndSimulateInputSchema,
} from '../tools/decodeAndSimulate.js';
import {
  checkApprovalAndDrainerRisk,
  DrainerRiskAuditInputSchema,
} from '../tools/drainerRiskAudit.js';
import { buildA2AAgentCard } from './manifests.js';

export const A2A_SKILLS = [
  'preflight_tx_guard',
  'decode_and_simulate_tx',
  'check_approval_and_drainer_risk',
  'audit_a2a_agent',
] as const;

export type A2ASkillId = (typeof A2A_SKILLS)[number];

const A2A_SKILL_SET = new Set<string>(A2A_SKILLS);

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  error: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface A2ATaskResult {
  kind: 'task';
  id: string;
  contextId: string;
  status: {
    state: 'completed';
    timestamp: string;
  };
  artifacts: Array<{
    artifactId: string;
    name: A2ASkillId;
    parts: Array<{
      kind: 'data';
      data: unknown;
    }>;
  }>;
  metadata: {
    skill: A2ASkillId;
    deterministic: true;
    llm_tokens_used: 0;
  };
}

export interface JsonRpcSuccessResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result: A2ATaskResult | ReturnType<typeof buildA2AAgentCard>;
}

export type A2AResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

const A2APartSchema = z.union([
  z.object({
    kind: z.literal('data').optional(),
    type: z.literal('data').optional(),
    data: z.record(z.unknown()),
  }),
  z.object({
    kind: z.literal('text').optional(),
    type: z.literal('text').optional(),
    text: z.string(),
  }),
]);

const A2AMessageSchema = z.object({
  role: z.enum(['user', 'agent']).optional(),
  messageId: z.string().optional(),
  contextId: z.string().optional(),
  taskId: z.string().optional(),
  parts: z.array(A2APartSchema).min(1),
});

const A2ASendParamsSchema = z.object({
  id: z.string().optional(),
  contextId: z.string().optional(),
  message: A2AMessageSchema,
  metadata: z.record(z.unknown()).optional(),
});

const JsonRpcRequestSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  method: z.string().min(1),
  params: z.unknown().optional(),
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isA2ASkillId(value: unknown): value is A2ASkillId {
  return typeof value === 'string' && A2A_SKILL_SET.has(value);
}

function extractPayloadFromParts(
  parts: Array<z.infer<typeof A2APartSchema>>,
): { payload: Record<string, unknown> } | { error: string } {
  // Prefer structured DataPart first
  for (const part of parts) {
    if ('data' in part && isRecord(part.data)) {
      return { payload: part.data };
    }
  }

  // Fallback to JSON-encoded TextPart
  for (const part of parts) {
    if ('text' in part) {
      try {
        const parsed: unknown = JSON.parse(part.text);
        if (isRecord(parsed)) {
          return { payload: parsed };
        }
        return { error: 'TextPart JSON must be an object containing transaction parameters' };
      } catch {
        return {
          error:
            'TextPart must contain a valid JSON object (e.g. {"skill":"preflight_tx_guard","chain_id":8453,"to_address":"0x...","calldata":"0x"})',
        };
      }
    }
  }

  return { error: 'Message must include a DataPart or JSON TextPart' };
}

/**
 * Lightweight pre-inspection helper for billing middleware to map an A2A
 * message/send (or tasks/send) request to its skill tier without mutating state.
 */
export function extractA2ASkillFromBody(body: unknown): A2ASkillId | null {
  if (!isRecord(body)) return null;
  const method = body.method;
  if (method !== 'message/send' && method !== 'tasks/send') {
    return null;
  }

  const parsedParams = A2ASendParamsSchema.safeParse(body.params);
  if (!parsedParams.success) {
    return 'preflight_tx_guard';
  }

  const metaSkill = parsedParams.data.metadata?.skill ?? parsedParams.data.metadata?.tool;
  if (isA2ASkillId(metaSkill)) {
    return metaSkill;
  }

  const extracted = extractPayloadFromParts(parsedParams.data.message.parts);
  if ('payload' in extracted) {
    const requested = extracted.payload.skill ?? extracted.payload.tool;
    if (isA2ASkillId(requested)) {
      return requested;
    }
  }

  return 'preflight_tx_guard';
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcErrorResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: data === undefined ? { code, message } : { code, message, data },
  };
}

export async function handleA2ARequest(body: unknown): Promise<{
  status: 200 | 400;
  body: A2AResponse;
}> {
  const rawId =
    isRecord(body) && (typeof body.id === 'string' || typeof body.id === 'number')
      ? body.id
      : null;

  const parsedReq = JsonRpcRequestSchema.safeParse(body);
  if (!parsedReq.success) {
    return {
      status: 400,
      body: jsonRpcError(rawId, -32600, 'Invalid JSON-RPC 2.0 request', parsedReq.error.issues),
    };
  }

  const { method, params } = parsedReq.data;
  const id = parsedReq.data.id ?? null;

  if (method === 'agent/getAuthenticatedExtendedCard') {
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: buildA2AAgentCard(),
      },
    };
  }

  if (method !== 'message/send' && method !== 'tasks/send') {
    return {
      status: 200,
      body: jsonRpcError(
        id,
        -32601,
        `Method not found: ${method}. Supported methods: message/send, tasks/send, agent/getAuthenticatedExtendedCard`,
      ),
    };
  }

  const parsedParams = A2ASendParamsSchema.safeParse(params);
  if (!parsedParams.success) {
    return {
      status: 200,
      body: jsonRpcError(
        id,
        -32602,
        'Invalid params: expected { message: { parts: [...] } }',
        parsedParams.error.issues,
      ),
    };
  }

  const extracted = extractPayloadFromParts(parsedParams.data.message.parts);
  if ('error' in extracted) {
    return {
      status: 200,
      body: jsonRpcError(id, -32602, extracted.error),
    };
  }

  const { skill: payloadSkill, tool: payloadTool, ...toolArgs } = extracted.payload;
  const metaSkill = parsedParams.data.metadata?.skill ?? parsedParams.data.metadata?.tool;
  const requestedSkill = payloadSkill ?? payloadTool ?? metaSkill ?? 'preflight_tx_guard';

  if (!isA2ASkillId(requestedSkill)) {
    return {
      status: 200,
      body: jsonRpcError(
        id,
        -32602,
        `Unsupported skill "${String(requestedSkill)}". Supported skills: ${A2A_SKILLS.join(', ')}`,
      ),
    };
  }

  try {
    let toolResult: unknown;
    switch (requestedSkill) {
      case 'decode_and_simulate_tx':
        toolResult = await decodeAndSimulateTx(DecodeAndSimulateInputSchema.parse(toolArgs));
        break;
      case 'check_approval_and_drainer_risk':
        toolResult = await checkApprovalAndDrainerRisk(
          DrainerRiskAuditInputSchema.parse(toolArgs),
        );
        break;
      case 'preflight_tx_guard':
        toolResult = await preflightTxGuard(PreflightTxGuardInputSchema.parse(toolArgs));
        break;
      case 'audit_a2a_agent':
        toolResult = await auditA2AAgent(AuditA2AAgentInputSchema.parse(toolArgs));
        break;
    }

    const taskId = parsedParams.data.id || parsedParams.data.message.taskId || randomUUID();
    const contextId =
      parsedParams.data.contextId || parsedParams.data.message.contextId || randomUUID();

    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          kind: 'task',
          id: taskId,
          contextId,
          status: {
            state: 'completed',
            timestamp: new Date().toISOString(),
          },
          artifacts: [
            {
              artifactId: `${requestedSkill}-${taskId}`,
              name: requestedSkill,
              parts: [{ kind: 'data', data: toolResult }],
            },
          ],
          metadata: {
            skill: requestedSkill,
            deterministic: true,
            llm_tokens_used: 0,
          },
        },
      },
    };
  } catch (err: unknown) {
    if (err instanceof z.ZodError) {
      return {
        status: 200,
        body: jsonRpcError(id, -32602, 'Invalid tool input parameters', err.issues),
      };
    }
    const msg = err instanceof Error ? err.message : 'Deterministic tool execution failed';
    return {
      status: 200,
      body: jsonRpcError(id, -32603, msg),
    };
  }
}
