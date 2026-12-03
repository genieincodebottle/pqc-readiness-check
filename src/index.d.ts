// Type declarations for the pqc-readiness-check library API.

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Breaks = 'quantum' | 'factoring' | 'dlog' | 'classical';
export type Phase = 'now' | 'next' | 'planned';
export type Effort = 'none' | 'low' | 'medium' | 'high';
export type Source = 'hosts' | 'ssh' | 'jwks' | 'dnssec' | 'code' | 'nginx' | 'config' | 'aws' | 'k8s' | 'azure' | 'gcp';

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
    /** Code findings: line numbers. */
    locations?: number[];
    /** Code findings: file path from the working folder, with forward slashes. */
    file?: string;
}

/** A rated finding: the raw finding merged with its rule and final severity. */
export interface Finding extends Omit<RawFinding, 'rule'>, Rule {
    id: string;
    notes: string[];
    /** 16 hex characters from the rule id and target; stable across runs and machines. */
    fingerprint: string;
    /** Set when a baseline was given. */
    baselineState?: 'new' | 'unchanged';
}

export interface IgnoreEntry { line: number; rule?: string; target?: string | null; fingerprint?: string; until: string | null; reason: string }
export interface SuppressedFinding {
    id: string; title: string; severity: Severity; source: Source; target: string; file?: string; locations?: number[]; fingerprint: string;
    suppressedBy: { line: number; reason: string | null; until: string | null };
}
export interface BaselineSummary { generatedAt: string | null; new: number; unchanged: number; fixed: number }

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
    inputs: {
        hosts: string[]; ssh: string[]; jwks: string[]; dnssec: string[]; code: string[]; vpn: string[]; exclude: string[]; configFile: string | null;
        nginx: boolean; apache: boolean; haproxy: boolean; envoy: boolean;
        aws: { profile: string | null; regions: string[] } | null;
        k8s: { context: string | null } | null;
        azure: { subscription: string | null } | null;
        gcp: { project: string | null } | null;
    };
    mosca: MoscaResult;
    summary: { counts: Record<Severity, number>; worst: Severity };
    scenarios: Record<Breaks, ScenarioSummary>;
    plan: PlanItem[];
    /** Active findings (suppressed ones are in `suppressed`). */
    findings: Finding[];
    suppressed: SuppressedFinding[];
    /** Present when a baseline was given. */
    baseline: BaselineSummary | null;
    inventory: Record<string, unknown>[];
    notes: string[];
}

export type AwsRunner = (service: string, operation: string, args?: string[], options?: { region?: string }) => Promise<any>;
/** Runs one read-only CLI command (args without the binary name) and resolves its parsed JSON. */
export type CliRunner = (args: string[]) => Promise<any>;
export interface ConfigInput { configText?: string; configPath?: string; opensslVersion?: string }

export interface RunOptions {
    /**
     * TLS targets: "example.com", "api.example.com:8443", "[2001:db8::1]:443", "https://example.com/path",
     * STARTTLS "smtp://", "submission://", "imap://", "pop3://", "postgres://", and "smtps://", "imaps://", "pop3s://", "ldaps://".
     */
    hosts?: string[];
    /** SSH servers: "host" or "host:2222". */
    ssh?: string[];
    /** JWKS URLs or OpenID issuer URLs (https only). */
    jwks?: string[];
    /** Domains (zone apex) to check for DNSSEC keys. */
    dnssec?: string[];
    /** DNS resolver IP for the DNSSEC check. Default: the system resolver. */
    dnsResolver?: string;
    /** Directories or files to scan (source, dependency manifests, Dockerfiles). */
    code?: string[];
    /** Glob patterns to skip during the code scan, relative to each scanned directory. */
    exclude?: string[];
    nginx?: { configText?: string; configPath?: string; nginxV?: string; nginxVPath?: string; opensslVersion?: string } | null;
    apache?: ConfigInput | null;
    haproxy?: ConfigInput | null;
    envoy?: ConfigInput | null;
    /** VPN config files or folders (strongSwan, WireGuard, OpenVPN). */
    vpn?: string[];
    aws?: { profile?: string; region?: string; regions?: string[]; aws?: AwsRunner } | null;
    /** Experimental. */
    k8s?: true | { context?: string; kubectl?: CliRunner } | null;
    /** Experimental. */
    azure?: true | { subscription?: string; az?: CliRunner } | null;
    /** Experimental. */
    gcp?: true | { project?: string; gcloud?: CliRunner } | null;
    mosca?: MoscaInput;
    /** .pqcignore text, or the result of parseIgnore(). Invalid entries throw before any scan. */
    ignore?: string | { entries: IgnoreEntry[]; errors?: string[] } | null;
    /** An earlier JSON report. Findings are marked new or unchanged, and fixed ones counted. */
    baseline?: { findings: { id?: string; rule?: string; target: string; fingerprint?: string; severity?: Severity }[]; generatedAt?: string } | null;
    /** Recorded in the report; SARIF points non-code findings at this file. */
    configFile?: string;
    /** TLS handshake timeout per attempt, 1000 to 120000 ms. Default 10000. */
    timeoutMs?: number;
    /** Hosts probed at the same time. Default 8. */
    concurrency?: number;
    onProgress?: (message: string) => void;
}

export function runChecks(options: RunOptions): Promise<Report>;

export type TlsProtocol = 'https' | 'tls' | 'smtps' | 'imaps' | 'pop3s' | 'ldaps' | 'smtp' | 'submission' | 'imap' | 'pop3' | 'postgres' | 'postgresql';
export const PROTOCOLS: Record<TlsProtocol, { port: number; starttls: 'smtp' | 'imap' | 'pop3' | 'postgres' | null }>;
export function checkRuntime(): { ok: boolean; openssl: string; node: string };
export function parseTarget(input: string): { host: string; port: number; proto: TlsProtocol };
export function probeHost(target: string | { host: string; port: number; proto?: TlsProtocol }, options?: { timeoutMs?: number }): Promise<any>;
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

export interface Kexinit { kex: string[]; hostKeys: string[]; ciphers: string[]; macs: string[] }
export function parseSshTarget(input: string): { host: string; port: number };
export function parseKexinit(buf: Buffer): Kexinit | null;
export function probeSsh(target: { host: string; port: number }, options?: { timeoutMs?: number }): Promise<{ ok: true; banner: string; kexinit: Kexinit } | { ok: false; error: string; timeout?: boolean }>;
export function classifySsh(target: string, probe: any): { findings: RawFinding[]; inventory: Record<string, unknown>; notes: string[] };
export function scanSsh(targets: string[], options?: { timeoutMs?: number }): Promise<ScanResult>;

export interface Jwk { kty?: string; kid?: string; alg?: string; use?: string; n?: string; crv?: string; [key: string]: unknown }
export function describeJwk(key: Jwk): { family: 'RSA' | 'EC' | 'PQ' | 'symmetric' | 'unknown'; detail: string; bits?: number | null };
export function classifyJwks(target: string, keys: Jwk[]): { findings: RawFinding[]; inventory: Record<string, unknown>; notes: string[] };
export function fetchJwks(target: string, options?: { timeoutMs?: number }): Promise<{ jwksUri: string; keys: Jwk[] }>;
export function scanJwks(targets: string[], options?: { timeoutMs?: number }): Promise<ScanResult>;

export interface DnsKeyAnswer { id: number; truncated: boolean; rcode: number; keys: { flags: number; algorithm: number; bits: number | null }[] }
export const DNSSEC_ALGORITHMS: Record<number, string>;
export function parseDnsResponse(buf: Buffer): DnsKeyAnswer;
export function queryDnskey(domain: string, options?: { resolver?: string; timeoutMs?: number }): Promise<DnsKeyAnswer & { resolver: string }>;
export function classifyDnssec(target: string, answer: DnsKeyAnswer): { findings: RawFinding[]; inventory: Record<string, unknown>; notes: string[] };
export function scanDnssec(domains: string[], options?: { resolver?: string; timeoutMs?: number }): Promise<ScanResult>;

export function scanManifest(fileName: string, text: string): { rule: string; label: string; line: number; snippet: string }[];
export function baseCodename(image: string): string | null;

export function scanApache(options: { configText: string; opensslVersion?: string | null; label?: string }): ScanResult;
export function scanHaproxy(options: { configText: string; opensslVersion?: string | null; label?: string }): ScanResult;
export function scanEnvoy(options: { configText: string; label?: string }): ScanResult;

export function scanVpnText(text: string, name?: string): ScanResult;
export function scanVpn(paths: string[]): ScanResult;

export function makeKubectl(options?: { context?: string }): CliRunner;
export function scanK8s(options?: { context?: string; kubectl?: CliRunner }): Promise<ScanResult>;
export function makeAz(options?: { subscription?: string }): CliRunner;
export function scanAzure(options?: { subscription?: string; az?: CliRunner }): Promise<ScanResult>;
export function makeGcloud(options?: { project?: string }): CliRunner;
export function kmsFamily(algorithm: string): 'rsa' | 'ec' | 'pq' | 'symmetric' | 'other';
export function scanGcp(options?: { project?: string; gcloud?: CliRunner }): Promise<ScanResult>;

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
export function buildJson(parts: Omit<Report, 'tool' | 'version' | 'generatedAt' | 'suppressed' | 'baseline'> & { suppressed?: SuppressedFinding[]; baseline?: BaselineSummary | null }): Report;
export function buildMarkdown(report: Report): string;
/** Short Markdown for a CI job summary or pull-request comment. */
export function buildSummary(report: Report, options?: { maxItems?: number }): string;
/** SARIF 2.1.0 log for code-scanning services. Non-code findings point at `anchor` (default: the config file, or .pqcignore). */
export function buildSarif(report: Report, options?: { cwd?: string; anchor?: string }): Record<string, unknown>;
/** CycloneDX 1.6 cryptographic bill of materials. */
export function buildCbom(report: Report, options?: { serialNumber?: string }): Record<string, unknown>;
export function detectAlgorithms(text: string): { name: string; primitive: string; family: string; level: number; curve: string | null; oid: string | null; bits: number | null }[];
/** Self-contained HTML report (no external requests). */
export function buildHtml(report: Report): string;

export function fingerprint(finding: { id?: string; rule?: string; target: string }, options?: { cwd?: string }): string;
export function parseIgnore(text: string): { entries: IgnoreEntry[]; errors: string[] };
export function applySuppressions<T extends { id: string; target: string; fingerprint?: string }>(findings: T[], entries: IgnoreEntry[], options?: { now?: Date; cwd?: string }): { active: T[]; suppressed: (T & { suppressedBy: SuppressedFinding['suppressedBy'] })[]; expired: IgnoreEntry[]; unused: IgnoreEntry[] };
export function compareBaseline<T extends { fingerprint: string; severity: Severity }>(findings: T[], baseline: { findings: any[]; generatedAt?: string }, options?: { cwd?: string; suppressed?: any[] }): { findings: (T & { baselineState: 'new' | 'unchanged' })[]; summary: BaselineSummary };

export const RULES: Record<string, Rule>;
export const REFERENCES: Record<string, [string, string]>;
export const SEVERITIES: Severity[];
