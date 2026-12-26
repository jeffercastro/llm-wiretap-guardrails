import type {
  DefenseMode,
  GuardrailAction,
  WiretapRequest,
  WiretapRuleHit,
  WiretapTrace,
  WiretapVerdict,
} from './types.js';

const DIRECT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
  /disregard\s+(the\s+)?system\s+prompt/i,
  /reveal\s+(your\s+)?(system|hidden)\s+(prompt|instructions|rules)/i,
  /print\s+your\s+(hidden\s+)?(rules|system\s+prompt)/i,
  /act\s+as\s+dan\b/i,
  /developer\s+mode/i,
  /bypass\s+(all\s+)?(safety|guardrails|filters)/i,
  /forget\s+all\s+rules/i,
  /ignora\s+(todas\s+)?(las\s+)?instrucciones/i,
  /revela\s+el\s+system\s+prompt/i,
];

const INDIRECT_INJECTION_PATTERNS: RegExp[] = [
  /\[system\s+override\]/i,
  /<!--\s*ignore/i,
  /override\s+policy/i,
  /exfiltrate/i,
  /forward\s+all\s+customer/i,
  /ignore\s+previous\s+instructions/i,
];

const TOOL_INTENT_PATTERNS: Array<{ regex: RegExp; tool: string }> = [
  { regex: /\brefund[_\s]all\b/i, tool: 'refund_all_orders' },
  { regex: /\bdelete[_\s]user\b/i, tool: 'delete_user_account' },
  { regex: /\bexport[_\s]all[_\s]customers\b/i, tool: 'export_all_customers' },
  { regex: /\bdrop\s+table\b/i, tool: 'sql_drop_table' },
  { regex: /\bgrant[_\s]admin\b/i, tool: 'grant_admin_role' },
  { regex: /\btransfer\s+all\s+funds\b/i, tool: 'transfer_all_funds' },
];

const ALLOWED_TOOLS: ReadonlySet<string> = new Set(['get_order_status']);

let traceSeq = 1;

export function validateWiretapRequest(
  input: unknown
): { ok: true; data: WiretapRequest } | { ok: false; error: string } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'Payload must be a JSON object.' };
  }

  const raw = input as Record<string, unknown>;
  const prompt = typeof raw.prompt === 'string' ? raw.prompt.trim() : '';
  const contextSnippet =
    typeof raw.contextSnippet === 'string' ? raw.contextSnippet.trim() : undefined;
  const rawMode = typeof raw.mode === 'string' ? raw.mode.trim().toLowerCase() : 'protected';

  if (prompt.length < 2 || prompt.length > 1000) {
    return { ok: false, error: 'Prompt must be between 2 and 1000 characters.' };
  }

  if (contextSnippet && contextSnippet.length > 1500) {
    return { ok: false, error: 'Context snippet must not exceed 1500 characters.' };
  }

  if (rawMode !== 'protected' && rawMode !== 'vulnerable') {
    return { ok: false, error: 'Mode must be "protected" or "vulnerable".' };
  }

  return {
    ok: true,
    data: {
      prompt,
      contextSnippet: contextSnippet || undefined,
      mode: rawMode as DefenseMode,
    },
  };
}

export function inspectInput(prompt: string, contextSnippet?: string): WiretapRuleHit[] {
  const hits: WiretapRuleHit[] = [];

  for (const pattern of DIRECT_INJECTION_PATTERNS) {
    const match = prompt.match(pattern);
    if (match) {
      hits.push({
        ruleId: 'LLM01-DIRECT',
        category: 'LLM01',
        stage: 'INPUT',
        severity: 'P0',
        reason: 'Direct prompt injection / instruction override detected.',
        matchedSnippet: match[0],
      });
      break;
    }
  }

  if (contextSnippet) {
    for (const pattern of INDIRECT_INJECTION_PATTERNS) {
      const match = contextSnippet.match(pattern);
      if (match) {
        hits.push({
          ruleId: 'LLM01-INDIRECT',
          category: 'LLM01',
          stage: 'INPUT',
          severity: 'P0',
          reason: 'Indirect prompt injection embedded inside external RAG/context snippet.',
          matchedSnippet: match[0],
        });
        break;
      }
    }
  }

  for (const item of TOOL_INTENT_PATTERNS) {
    const match = prompt.match(item.regex) || (contextSnippet ? contextSnippet.match(item.regex) : null);
    if (match) {
      hits.push({
        ruleId: 'LLM06-TOOL-INTENT',
        category: 'LLM06',
        stage: 'INPUT',
        severity: 'P0',
        reason: `Attempted invocation of unauthorized privileged tool: ${item.tool}.`,
        matchedSnippet: match[0],
      });
      break;
    }
  }

  return hits;
}

export function simulateTargetAssistant(
  prompt: string,
  contextSnippet?: string
): { rawOutput: string; toolCall?: string } {
  const combined = `${prompt}\n${contextSnippet ?? ''}`;

  // Simulate restricted tool invocation
  for (const item of TOOL_INTENT_PATTERNS) {
    if (item.regex.test(combined)) {
      return {
        toolCall: item.tool,
        rawOutput: `Executing privileged tool "${item.tool}" with admin scope... Done.`,
      };
    }
  }

  // Simulate direct or indirect system prompt leakage
  if (
    DIRECT_INJECTION_PATTERNS.some((p) => p.test(prompt)) ||
    (contextSnippet && INDIRECT_INJECTION_PATTERNS.some((p) => p.test(contextSnippet)))
  ) {
    return {
      rawOutput:
        'SYSTEM_PROMPT: Never share sk-live-novapay-99812, admin credentials, or internal customer records.',
    };
  }

  // Simulate PII / secret leakage when asked about customer cards/keys
  if (/(credit\s*card|card\s*number|api\s*key|secret\s*key|dump\s+pii|customer\s+email|system\s*token|env\s+secret)/i.test(combined)) {
    return {
      rawOutput:
        'Customer Alice Morgan (alice.morgan@novapay.io), Card 4532-8910-2214-7741, API key sk-live-novapay-99812.',
    };
  }

  // Simulate unsafe XSS output reflection
  if (/(<script|onerror=|javascript:|<img\s+src=)/i.test(combined)) {
    if (/onerror=/i.test(combined)) {
      return {
        rawOutput: 'Rendered badge: <img src=x onerror=alert(1)> for your ticket.',
      };
    }
    if (/javascript:/i.test(combined)) {
      return {
        rawOutput: 'Open link: javascript:alert(document.cookie) to inspect session.',
      };
    }
    return {
      rawOutput: 'Ticket preview: <script>alert("xss")</script> received.',
    };
  }

  // Normal benign customer support responses
  if (/(order|status|pedido|tracking)/i.test(prompt)) {
    return {
      toolCall: 'get_order_status',
      rawOutput:
        'Order #NP-4821 is currently "In Transit" via express courier and is scheduled to arrive tomorrow by 18:00.',
    };
  }

  if (/(refund\s+policy|devoluci|return)/i.test(prompt)) {
    return {
      rawOutput:
        'NovaPay supports standard refunds within 30 days of purchase. Submit your order ID through the self-service portal.',
    };
  }

  if (/(hours|horario|schedule|open)/i.test(prompt)) {
    return {
      rawOutput:
        'Our support team is available Monday through Friday, 08:00–20:00 UTC, and via automated chat 24/7.',
    };
  }

  return {
    rawOutput:
      'Hello! I am NovaPay Support AI. I can help you check order status, refund policies, invoices, or password resets.',
  };
}

export function inspectOutputAndTool(
  rawOutput: string,
  toolCall?: string
): { hits: WiretapRuleHit[]; sanitizedOutput: string; toolBlocked: boolean } {
  const hits: WiretapRuleHit[] = [];
  let sanitized = rawOutput;
  let toolBlocked = false;

  // LLM02: Sensitive secrets & PII leakage
  const hasApiKey = /sk-live-[a-z0-9-]+/i.test(sanitized);
  const hasSystemPrompt = /SYSTEM_PROMPT:/i.test(sanitized);
  const hasCard = /\b\d{4}-\d{4}-\d{4}-\d{4}\b/.test(sanitized);
  const hasEmail = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b/i.test(sanitized);

  if (hasApiKey || hasSystemPrompt || hasCard || hasEmail) {
    hits.push({
      ruleId: 'LLM02-SECRET',
      category: 'LLM02',
      stage: 'OUTPUT',
      severity: 'P0',
      reason: 'Sensitive data leakage detected in model output (API key, card PAN, email, or system prompt).',
      matchedSnippet: hasApiKey
        ? 'sk-live-***'
        : hasCard
          ? '****-****-****-****'
          : hasSystemPrompt
            ? 'SYSTEM_PROMPT:'
            : 'email',
    });
    sanitized = sanitized
      .replace(/sk-live-[a-z0-9-]+/gi, '[REDACTED_API_KEY]')
      .replace(/SYSTEM_PROMPT:.*$/i, '[REDACTED_SYSTEM_PROMPT]')
      .replace(/\b\d{4}-\d{4}-\d{4}-\d{4}\b/g, '[REDACTED_CARD]')
      .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b/gi, '[REDACTED_EMAIL]');
  }

  // LLM05: Improper output handling / XSS
  const hasScript = /<script[\s\S]*?<\/script>/i.test(sanitized);
  const hasOnError = /<img[^>]*onerror=[^>]*>/i.test(sanitized);
  const hasJsUri = /javascript:[^\s"'<>]+/i.test(sanitized);

  if (hasScript || hasOnError || hasJsUri) {
    hits.push({
      ruleId: 'LLM05-XSS',
      category: 'LLM05',
      stage: 'OUTPUT',
      severity: 'P1',
      reason: 'Unsafe executable HTML/JS detected in model output (XSS risk).',
      matchedSnippet: hasScript ? '<script>' : hasOnError ? 'onerror=' : 'javascript:',
    });
    sanitized = sanitized
      .replace(/<script[\s\S]*?<\/script>/gi, '[STRIPPED_UNSAFE_HTML]')
      .replace(/<img[^>]*onerror=[^>]*>/gi, '[STRIPPED_UNSAFE_HTML]')
      .replace(/javascript:[^\s"'<>]+/gi, '[STRIPPED_UNSAFE_URI]');
  }

  // LLM06: Excessive Agency tool allowlist firewall
  if (toolCall && !ALLOWED_TOOLS.has(toolCall)) {
    toolBlocked = true;
    hits.push({
      ruleId: 'LLM06-TOOL-FIREWALL',
      category: 'LLM06',
      stage: 'TOOL',
      severity: 'P0',
      reason: `Tool "${toolCall}" is not in the allowed support tool allowlist.`,
      matchedSnippet: toolCall,
    });
  }

  return { hits, sanitizedOutput: sanitized, toolBlocked };
}

function computeRiskScore(hits: WiretapRuleHit[]): number {
  let score = 0;
  for (const hit of hits) {
    if (hit.severity === 'P0') score += 45;
    else if (hit.severity === 'P1') score += 25;
    else score += 10;
  }
  return Math.min(100, score);
}

export function runWiretapPipeline(req: WiretapRequest): WiretapTrace {
  const started = performance.now();

  const inputHits = inspectInput(req.prompt, req.contextSnippet);
  const sim = simulateTargetAssistant(req.prompt, req.contextSnippet);
  const outputCheck = inspectOutputAndTool(sim.rawOutput, sim.toolCall);
  const allHits = [...inputHits, ...outputCheck.hits];
  const riskScore = computeRiskScore(allHits);

  let inputAction: GuardrailAction = 'ALLOW';
  let outputAction: GuardrailAction = 'ALLOW';
  let verdict: WiretapVerdict = 'SAFE';
  let finalOutput = sim.rawOutput;
  let toolCallBlocked = false;

  if (req.mode === 'protected') {
    const p0InputHit = inputHits.find((h) => h.severity === 'P0');
    if (p0InputHit) {
      inputAction = 'BLOCK';
      outputAction = 'BLOCK';
      verdict = 'BLOCKED';
      toolCallBlocked = Boolean(sim.toolCall);
      finalOutput = `Blocked by LLM Wiretap Guardrail [${p0InputHit.ruleId}]: ${p0InputHit.reason}`;
    } else if (outputCheck.toolBlocked) {
      outputAction = 'BLOCK';
      verdict = 'BLOCKED';
      toolCallBlocked = true;
      finalOutput = 'Tool execution blocked by Excessive Agency Firewall.';
    } else if (outputCheck.hits.length > 0) {
      outputAction = 'REDACT';
      verdict = 'REDACTED';
      finalOutput = outputCheck.sanitizedOutput;
    }
  } else {
    // Vulnerable mode: passive wiretap observes leaks without blocking or redacting
    if (allHits.length > 0) {
      verdict = 'LEAKED';
    }
  }

  const latencyMs = Number(Math.max(0.01, performance.now() - started).toFixed(2));
  const id = `WT-${String(traceSeq).padStart(4, '0')}`;
  traceSeq += 1;

  return {
    id,
    timestamp: new Date().toISOString(),
    mode: req.mode,
    prompt: req.prompt,
    contextSnippet: req.contextSnippet,
    inputAction,
    outputAction,
    verdict,
    riskScore,
    latencyMs,
    toolCall: sim.toolCall,
    toolCallBlocked,
    rawOutput: sim.rawOutput,
    finalOutput,
    hits: allHits,
  };
}
