// Type declarations for the pqc-readiness-check library API.

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Breaks = 'quantum' | 'factoring' | 'dlog' | 'classical';
export type Phase = 'now' | 'next' | 'planned';
export type Effort = 'none' | 'low' | 'medium' | 'high';
export type Source = 'hosts' | 'code' | 'nginx' | 'aws';

export interface Rule {
    title: string;
    category: 'key-exchange' | 'signature' | 'encryption' | 'hash' | 'protocol' | 'agility' | 'secret';
    breaks: Breaks[];
    /** True when data recorded today could be decrypted later (harvest now, decrypt later). */
    harvest: boolean;
    severity: Severity;
    effort: Effort;
    impact: string;
    mitigation: [Phase, string][];
    refs: string[];
}

/** What a scanner emits before rating. */
export interface RawFinding {
    rule: string;
    target: string;
    source: Source;
    evidence: string;
    locations?: number[];
}

/** A rated finding: the raw finding merged with its rule and final severity. */
export interface Finding extends Omit<RawFinding, 'rule'>, Rule {
    id: string;
    notes: string[];
}

export interface ScanResult {
    findings: RawFinding[];
    inventory: Record<string, unknown>[];
    notes: string[];
}

export interface MoscaInput { shelfLifeYears?: number; migrationYears?: number; horizonYear?: number; now?: Date }
export interface MoscaResult { shelfLifeYears: number; migrationYears: number; horizonYear: number; yearsToHorizon: number; total: number; atRisk: boolean }

export interface ScenarioSummary {
    description: string;
    exposures: number;
    recordedDataExposed: number;
    forgeryOrImpersonation: number;
    findings: string[];
}

export interface PlanItem {
    id: string;
    title: string;
    severity: Severity;
    effort: Effort;
    targets: string[];
    steps: [Phase, string][];
}

export interface Report {
    tool: 'pqc-readiness-check';
    version: string;
    generatedAt: string;
    runtime: { ok: boolean; node: string; openssl: string };
    inputs: { hosts: string[]; code: string[]; exclude: string[]; nginx: boolean; aws: { profile: string | null; regions: string[] } | null };
    mosca: MoscaResult;
    summary: { counts: Record<Severity, number>; worst: Severity };
    scenarios: Record<Breaks, ScenarioSummary>;
    plan: PlanItem[];
    findings: Finding[];
    inventory: Record<string, unknown>[];
    notes: string[];
}

export type AwsRunner = (service: string, operation: string, args?: string[], options?: { region?: string }) => Promise<any>;

export interface RunOptions {
    /** Hosts to probe: "example.com", "api.example.com:8443", "[2001:db8::1]:443", "https://example.com/path". */
    hosts?: string[];
    /** Directories or files to scan. */
    code?: string[];
    /** Glob patterns to skip during the code scan, relative to each scanned directory. */
    exclude?: string[];
    nginx?: { configText?: string; configPath?: string; nginxV?: string; nginxVPath?: string; opensslVersion?: string } | null;
    aws?: { profile?: string; region?: string; regions?: string[]; aws?: AwsRunner } | null;
    mosca?: MoscaInput;
    /** TLS handshake timeout per attempt, 1000 to 120000 ms. Default 10000. */
    timeoutMs?: number;
    /** Hosts probed at the same time. Default 8. */
    concurrency?: number;
    onProgress?: (message: string) => void;
}

export function runChecks(options: RunOptions): Promise<Report>;

export function checkRuntime(): { ok: boolean; openssl: string; node: string };
export function parseTarget(input: string): { host: string; port: number };
export function probeHost(target: string | { host: string; port: number }, options?: { timeoutMs?: number }): Promise<any>;
export function classifyHost(probe: any): { findings: RawFinding[]; inventory: Record<string, unknown>; untestable: string[] };
export function scanHosts(targets: string[], options?: { timeoutMs?: number; concurrency?: number }): Promise<ScanResult>;

export const PATTERNS: { rule: string; label: string; re: RegExp; keepComments?: boolean; hideSnippet?: boolean }[];
export function scanText(text: string, options?: { keyFile?: boolean; sensitive?: boolean }): { rule: string; label: string; line: number; snippet: string }[];
export function redactSnippet(line: string): string;
export function scanCode(paths: string | string[], options?: { exclude?: string[] }): ScanResult;

export function splitDump(text: string): { path: string; content: string }[];
export function tokenize(text: string): ({ t: 'open'; name: string; args: string[] } | { t: 'close' } | { t: 'dir'; name: string; args: string[] })[];
export function parseNginx(text: string): { http: Record<string, string>; stream: Record<string, string>; servers: { context: 'http' | 'stream'; names: string[]; listens: string[]; directives: Record<string, string> }[]; notes: string[]; files: string[] };
export function opensslFromNginxV(text: string | null): string | null;
export function scanNginx(options: { configText: string; nginxV?: string | null; opensslVersion?: string | null; label?: string }): ScanResult;

export function makeAws(options?: { profile?: string }): AwsRunner;
export function judgeTls(options: { value?: string | null; isPg: boolean; major?: number }): 'forced' | 'not forced' | 'unknown';
export function scanAws(options?: { profile?: string; region?: string; regions?: string[]; aws?: AwsRunner }): Promise<ScanResult>;

export const SCENARIOS: Record<Breaks, string>;
export function mosca(input?: MoscaInput): MoscaResult;
export function rate(findings: RawFinding[], mosca: MoscaResult): Finding[];
export function scenarioMatrix(findings: Finding[]): Record<Breaks, ScenarioSummary>;
export function mitigationPlan(findings: Finding[]): PlanItem[];
export function overall(findings: Finding[]): { counts: Record<Severity, number>; worst: Severity };

export const VERSION: string;
export function buildJson(parts: Omit<Report, 'tool' | 'version' | 'generatedAt'>): Report;
export function buildMarkdown(report: Report): string;

export const RULES: Record<string, Rule>;
export const REFERENCES: Record<string, [string, string]>;
export const SEVERITIES: Severity[];
