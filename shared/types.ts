export type LabId =
  | 'idor-billing'
  | 'jwt-forgery'
  | 'sqli-union'
  | 'xss-dom-sink'
  | 'logic-checkout'
  | 'misconfig-debug'
  | 'xxe-invoice'
  | 'auth-ratelimit'
  | 'integrity-cookie'
  | 'ssrf-imds';

export type LabDifficulty = 'Apprentice' | 'Practitioner' | 'Expert';
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface HttpTemplate {
  method: HttpMethod;
  path: string;
  headers: Record<string, string>;
  body: string;
}

export interface LabHint {
  level: 1 | 2;
  title: string;
  detail: string;
  repeaterPreset?: HttpTemplate;
}

export interface CodeComparison {
  fileLabel: string;
  cwe: string;
  remediationSummary: string;
  vulnerableCode: string;
  patchedCode: string;
}

export interface LabDefinition {
  id: LabId;
  order: number;
  owaspCode: string;
  owaspName: string;
  difficulty: LabDifficulty;
  title: string;
  targetAppName: string;
  objective: string;
  briefing: string;
  baselineRequest: HttpTemplate;
  exploitRequest: HttpTemplate;
  hints: [LabHint, LabHint];
  codeDiff: CodeComparison;
}

export interface LabRuntimeState {
  labId: LabId;
  patched: boolean;
  solved: boolean;
  solvedAt: string | null;
}

export interface AcademyStatus {
  mode: 'self-hosted' | 'browser-sandbox';
  bindHost: string;
  totalLabs: number;
  solvedCount: number;
  patchedCount: number;
  labs: LabRuntimeState[];
}

export interface SimulatedHttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  durationMs: number;
  trace?: string;
  capturedFlag?: string | null;
  labAutoSolved?: LabId | null;
}

export interface ProxyLogEntry {
  id: number;
  timestamp: string;
  labId: LabId;
  patchedMode: boolean;
  request: HttpTemplate;
  response: SimulatedHttpResponse;
}

export type PrimarySection = 'learn' | 'labs' | 'tools' | 'resources';

export interface LessonStep {
  stepTitle: string;
  explanation: string;
  snippet?: string;
}

export interface LessonModule {
  labId: LabId;
  shortTitle: string;
  readingTimeMin: number;
  tagline: string;
  whatIsIt: string;
  mentalModel: string;
  attackSteps: LessonStep[];
  realWorldImpact: string[];
  defenseRules: string[];
}

export type ResourceCategory =
  | 'OWASP Standards'
  | 'Hands-On Practice'
  | 'Specs & Taxonomies'
  | 'Testing Methodology';

export interface SetupGuideItem {
  id: string;
  badge: string;
  title: string;
  summary: string;
  steps: string[];
  commandSnippet: string;
}

export interface CheatSheetItem {
  id: string;
  category: string;
  title: string;
  summary: string;
  keyPoints: string[];
  snippetLabel: string;
  snippet: string;
}

export interface ExternalResourceItem {
  id: string;
  category: ResourceCategory;
  title: string;
  org: string;
  description: string;
  url: string;
  relatedLabs?: string[];
}
