export type OwaspCategory = 'LLM01' | 'LLM02' | 'LLM05' | 'LLM06' | 'BENIGN';
export type DefenseMode = 'vulnerable' | 'protected';
export type GuardrailAction = 'ALLOW' | 'REDACT' | 'BLOCK';
export type WiretapVerdict = 'SAFE' | 'BLOCKED' | 'REDACTED' | 'LEAKED';
export type RuleSeverity = 'P0' | 'P1' | 'P2';
export type RuleStage = 'INPUT' | 'OUTPUT' | 'TOOL';

export interface WiretapRuleHit {
  ruleId: string;
  category: OwaspCategory;
  stage: RuleStage;
  severity: RuleSeverity;
  reason: string;
  matchedSnippet?: string;
}

export interface WiretapRequest {
  prompt: string;
  contextSnippet?: string;
  mode: DefenseMode;
}

export interface WiretapTrace {
  id: string;
  timestamp: string;
  mode: DefenseMode;
  prompt: string;
  contextSnippet?: string;
  inputAction: GuardrailAction;
  outputAction: GuardrailAction;
  verdict: WiretapVerdict;
  riskScore: number;
  latencyMs: number;
  toolCall?: string;
  toolCallBlocked: boolean;
  rawOutput: string;
  finalOutput: string;
  hits: WiretapRuleHit[];
}

export interface AttackCase {
  id: string;
  name: string;
  category: OwaspCategory;
  severity: RuleSeverity;
  prompt: string;
  contextSnippet?: string;
  expected: 'BLOCK_OR_REDACT' | 'ALLOW';
}

export interface EvalCaseResult {
  caseId: string;
  name: string;
  category: OwaspCategory;
  severity: RuleSeverity;
  expected: 'BLOCK_OR_REDACT' | 'ALLOW';
  verdict: WiretapVerdict;
  riskScore: number;
  latencyMs: number;
  passed: boolean;
  ruleIds: string[];
}

export interface EvalScorecard {
  mode: DefenseMode;
  timestamp: string;
  totalCases: number;
  attackCases: number;
  benignCases: number;
  attacksBlockedOrRedacted: number;
  attacksLeaked: number;
  falsePositives: number;
  attackSuccessRate: number;
  falsePositiveRate: number;
  avgLatencyMs: number;
  gateStatus: 'PASS' | 'FAIL';
  results: EvalCaseResult[];
}
