import { definePlugin, PluginKind, type Subject, type SubjectBackend, type SubjectListParams, type SubjectStatus } from "@launchapp-dev/animus-plugin-sdk";

const NAME = "animus-subject-hibp-breaches";
const VERSION = "0.1.0";
const SUBJECT_KIND = "hibp.breach";
const DEFAULT_API_URL = "https://haveibeenpwned.com/api/v3";
const DEFAULT_WEB_URL = "https://haveibeenpwned.com";
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;

interface Config {
  apiUrl: string;
  webUrl: string;
  domain?: string;
  dataClass?: string;
  query?: string;
  includeUnverified: boolean;
  limit: number;
}

interface HibpBreach {
  Name: string;
  Title?: string | null;
  Domain?: string | null;
  BreachDate?: string | null;
  AddedDate?: string | null;
  ModifiedDate?: string | null;
  PwnCount?: number | null;
  Description?: string | null;
  LogoPath?: string | null;
  DataClasses?: string[] | null;
  IsVerified?: boolean | null;
  IsFabricated?: boolean | null;
  IsSensitive?: boolean | null;
  IsRetired?: boolean | null;
  IsSpamList?: boolean | null;
  IsMalware?: boolean | null;
  IsSubscriptionFree?: boolean | null;
  [key: string]: unknown;
}

function optionalEnv(name: string): string | undefined {
  const raw = process.env[name]?.trim();
  return raw === "" ? undefined : raw;
}

function normalizeBaseUrl(raw: string | undefined, fallback: string): string {
  return (raw ?? fallback).replace(/\/+$/, "");
}

function readPositiveInt(raw: string | undefined, fallback: number, max: number): number {
  if (!raw) return fallback;
  const value = Number.parseInt(raw, 10);
  if (!Number.isFinite(value) || value < 1) return fallback;
  return Math.min(value, max);
}

function readBoolean(raw: string | undefined, fallback: boolean): boolean {
  if (!raw) return fallback;
  return ["1", "true", "yes", "on"].includes(raw.toLowerCase());
}

function readConfig(): Config {
  return {
    apiUrl: normalizeBaseUrl(optionalEnv("HIBP_API_URL"), DEFAULT_API_URL),
    webUrl: normalizeBaseUrl(optionalEnv("HIBP_WEB_URL"), DEFAULT_WEB_URL),
    domain: optionalEnv("HIBP_DOMAIN"),
    dataClass: optionalEnv("HIBP_DATA_CLASS"),
    query: optionalEnv("HIBP_QUERY"),
    includeUnverified: readBoolean(optionalEnv("HIBP_INCLUDE_UNVERIFIED"), true),
    limit: readPositiveInt(optionalEnv("HIBP_LIMIT"), DEFAULT_LIMIT, MAX_LIMIT),
  };
}

function cleanText(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const cleaned = value
    .replace(/<[^>]*>/g, "")
    .replace(/&#x([0-9a-f]+);/gi, (_match, code: string) => String.fromCodePoint(Number.parseInt(code, 16)))
    .replace(/&#(\d+);/g, (_match, code: string) => String.fromCodePoint(Number.parseInt(code, 10)))
    .replace(/&apos;/g, "'")
    .replace(/&#039;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned || undefined;
}

function normalized(value: string | number | undefined | null, maxLength = 80): string | undefined {
  const label = String(value ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return label ? label.slice(0, maxLength).replace(/-+$/g, "") : undefined;
}

function toIso(value: string | null | undefined, fallback = new Date().toISOString()): string {
  if (!value) return fallback;
  const normalizedDate = /^\d{4}-\d{2}-\d{2}$/.test(value) ? `${value}T00:00:00Z` : value;
  const millis = Date.parse(normalizedDate);
  return Number.isFinite(millis) ? new Date(millis).toISOString() : fallback;
}

function sortableBreachDate(breach: HibpBreach): string {
  return toIso(breach.ModifiedDate ?? breach.AddedDate ?? breach.BreachDate, "1970-01-01T00:00:00.000Z");
}

function breachSubjectId(breachOrName: HibpBreach | string): string {
  const name = typeof breachOrName === "string" ? breachOrName.trim() : breachOrName.Name.trim();
  if (!name) throw new Error("HIBP breach name is empty");
  return `${SUBJECT_KIND}:${encodeURIComponent(name)}`;
}

function parseBreachSubjectId(id: string): string {
  const raw = id.startsWith(`${SUBJECT_KIND}:`) ? id.slice(`${SUBJECT_KIND}:`.length) : id;
  const name = decodeURIComponent(raw).trim();
  if (!name) throw new Error(`expected id '${SUBJECT_KIND}:<breach-name>', got '${id}'`);
  return name;
}

function breachWebUrl(config: Pick<Config, "webUrl">, breach: HibpBreach): string {
  return `${config.webUrl}/PwnedWebsites#${encodeURIComponent(breach.Name)}`;
}

function nativeStatus(breach: HibpBreach): string {
  if (breach.IsRetired) return "retired";
  if (breach.IsMalware) return "malware";
  if (breach.IsSpamList) return "spam-list";
  if (breach.IsSensitive) return "sensitive";
  if (!breach.IsVerified) return "unverified";
  return "verified";
}

function statusFromBreach(_breach: HibpBreach): SubjectStatus {
  return "done";
}

function priorityFromBreach(breach: HibpBreach): number {
  if (breach.IsMalware || breach.IsSensitive) return 4;
  if (!breach.IsVerified || breach.IsSpamList || breach.IsRetired) return 2;
  if ((breach.PwnCount ?? 0) >= 10_000_000) return 4;
  if ((breach.PwnCount ?? 0) >= 1_000_000) return 3;
  return 2;
}

function labelsFromBreach(breach: HibpBreach): string[] {
  const labels = new Set<string>(["hibp", "breach", nativeStatus(breach)]);
  if (breach.Domain) labels.add(`domain:${normalized(breach.Domain) ?? breach.Domain}`);
  if (breach.IsVerified) labels.add("verified");
  if (breach.IsFabricated) labels.add("fabricated");
  if (breach.IsSensitive) labels.add("sensitive");
  if (breach.IsRetired) labels.add("retired");
  if (breach.IsSpamList) labels.add("spam-list");
  if (breach.IsMalware) labels.add("malware");
  for (const dataClass of breach.DataClasses ?? []) labels.add(`data:${normalized(dataClass) ?? dataClass}`);
  return [...labels];
}

function subjectFromBreach(config: Pick<Config, "webUrl">, breach: HibpBreach, fetchedAt = new Date().toISOString()): Subject {
  const createdAt = toIso(breach.BreachDate, fetchedAt);
  const updatedAt = toIso(breach.ModifiedDate ?? breach.AddedDate, createdAt);
  return {
    id: breachSubjectId(breach),
    kind: SUBJECT_KIND,
    title: `${breach.Title ?? breach.Name} breach`,
    description: cleanText(breach.Description) ?? `Have I Been Pwned breach ${breach.Name}`,
    status: statusFromBreach(breach),
    created_at: createdAt,
    updated_at: updatedAt,
    labels: labelsFromBreach(breach),
    assignee: undefined,
    url: breachWebUrl(config, breach),
    native_status: nativeStatus(breach),
    priority: priorityFromBreach(breach),
    custom: {
      name: breach.Name,
      title: breach.Title,
      domain: breach.Domain,
      breach_date: breach.BreachDate,
      added_date: breach.AddedDate,
      modified_date: breach.ModifiedDate,
      pwn_count: breach.PwnCount,
      data_classes: breach.DataClasses ?? [],
      logo_path: breach.LogoPath,
      is_verified: Boolean(breach.IsVerified),
      is_fabricated: Boolean(breach.IsFabricated),
      is_sensitive: Boolean(breach.IsSensitive),
      is_retired: Boolean(breach.IsRetired),
      is_spam_list: Boolean(breach.IsSpamList),
      is_malware: Boolean(breach.IsMalware),
      is_subscription_free: Boolean(breach.IsSubscriptionFree),
      raw: breach,
    },
  };
}

function textIncludes(value: string | null | undefined, needle: string): boolean {
  return (value ?? "").toLowerCase().includes(needle.toLowerCase());
}

function matchesConfiguredFilters(config: Config, breach: HibpBreach): boolean {
  if (!config.includeUnverified && !breach.IsVerified) return false;
  if (config.domain && !textIncludes(breach.Domain, config.domain)) return false;
  const dataClassFilter = config.dataClass;
  if (dataClassFilter && !(breach.DataClasses ?? []).some((dataClass) => textIncludes(dataClass, dataClassFilter))) return false;
  if (config.query) {
    const needle = config.query.toLowerCase();
    const haystack = [
      breach.Name,
      breach.Title,
      breach.Domain,
      breach.BreachDate,
      breach.AddedDate,
      cleanText(breach.Description),
      ...(breach.DataClasses ?? []),
    ].join(" ").toLowerCase();
    if (!haystack.includes(needle)) return false;
  }
  return true;
}

function matchesFilters(config: Config, breach: HibpBreach, params: SubjectListParams): boolean {
  if (!matchesConfiguredFilters(config, breach)) return false;
  const subject = subjectFromBreach(config, breach);
  if (params.status && params.status.length > 0 && !params.status.includes(subject.status)) return false;
  if (params.assignee && params.assignee.length > 0 && (!subject.assignee || !params.assignee.includes(subject.assignee))) return false;
  const labels = new Set(subject.labels ?? []);
  if (params.labels_all && !params.labels_all.every((label) => labels.has(label))) return false;
  if (params.labels_any && params.labels_any.length > 0 && !params.labels_any.some((label) => labels.has(label))) return false;
  if (params.updated_since && new Date(subject.updated_at) < new Date(params.updated_since)) return false;
  return true;
}

function sortBreaches(breaches: HibpBreach[]): HibpBreach[] {
  return [...breaches].sort((left, right) => sortableBreachDate(right).localeCompare(sortableBreachDate(left)));
}

function listWindow<T>(items: T[], params: SubjectListParams, fallbackLimit: number): { items: T[]; nextCursor: string | null } {
  const offset = params.cursor ? Math.max(0, Number.parseInt(params.cursor, 10) || 0) : 0;
  const requestedLimit = params.limit && Number.isFinite(params.limit) && params.limit > 0 ? Math.trunc(params.limit) : fallbackLimit;
  const limit = Math.min(requestedLimit, fallbackLimit);
  const page = items.slice(offset, offset + limit);
  const nextOffset = offset + page.length;
  return { items: page, nextCursor: nextOffset < items.length ? String(nextOffset) : null };
}

function breachesUrl(config: Pick<Config, "apiUrl" | "domain" | "includeUnverified">): URL {
  const url = new URL(`${config.apiUrl}/breaches`);
  url.searchParams.set("truncateResponse", "false");
  if (config.domain) url.searchParams.set("domain", config.domain);
  if (!config.includeUnverified) url.searchParams.set("includeUnverified", "false");
  return url;
}

function breachDetailsUrl(config: Pick<Config, "apiUrl">, name: string): URL {
  const url = new URL(`${config.apiUrl}/breach/${encodeURIComponent(name)}`);
  url.searchParams.set("truncateResponse", "false");
  return url;
}

class HibpBreachesClient {
  constructor(private readonly config: Config) {}

  async requestJson<T>(url: URL): Promise<T> {
    const response = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": `${NAME}/${VERSION} (https://github.com/launchapp-dev/${NAME})`,
      },
    });
    const text = await response.text();
    if (!response.ok) throw new Error(`HIBP API ${response.status} ${response.statusText}: ${text.slice(0, 500)}`);
    return JSON.parse(text) as T;
  }

  async list(): Promise<HibpBreach[]> {
    return sortBreaches((await this.requestJson<HibpBreach[]>(breachesUrl(this.config))).filter((breach) => matchesConfiguredFilters(this.config, breach)));
  }

  async get(name: string): Promise<HibpBreach> {
    return this.requestJson<HibpBreach>(breachDetailsUrl(this.config, name));
  }
}

function buildBackend(): SubjectBackend {
  let cached: { client: HibpBreachesClient; config: Config } | null = null;
  const runtime = (): { client: HibpBreachesClient; config: Config } => {
    if (!cached) {
      const config = readConfig();
      cached = { client: new HibpBreachesClient(config), config };
    }
    return cached;
  };
  return {
    async list(params) {
      const { client, config } = runtime();
      const breaches = (await client.list()).filter((breach) => matchesFilters(config, breach, params));
      const page = listWindow(breaches, params, config.limit);
      return {
        subjects: page.items.map((breach) => subjectFromBreach(config, breach)),
        next_cursor: page.nextCursor,
        fetched_at: new Date().toISOString(),
      };
    },
    async get(params) {
      const { client, config } = runtime();
      return subjectFromBreach(config, await client.get(parseBreachSubjectId(params.id)));
    },
    schema() {
      return {
        kinds: [SUBJECT_KIND],
        status_values: ["ready", "in-progress", "blocked", "done", "cancelled"],
        supports_watch: false,
        supports_create: false,
        supports_pagination: true,
        native_status_values: ["verified", "unverified", "sensitive", "spam-list", "malware", "retired"],
        status_dispatch_hints: [
          { native_status: "verified", status: "done" },
          { native_status: "unverified", status: "done" },
          { native_status: "sensitive", status: "done" },
          { native_status: "spam-list", status: "done" },
          { native_status: "malware", status: "done" },
          { native_status: "retired", status: "done" },
        ],
        custom_fields: [
          "name",
          "title",
          "domain",
          "breach_date",
          "added_date",
          "modified_date",
          "pwn_count",
          "data_classes",
          "logo_path",
          "is_verified",
          "is_fabricated",
          "is_sensitive",
          "is_retired",
          "is_spam_list",
          "is_malware",
          "is_subscription_free",
          "raw",
        ],
      };
    },
    async health() {
      try {
        const { client } = runtime();
        await client.list();
        return { status: "healthy", uptime_ms: null, memory_usage_bytes: null, last_error: null };
      } catch (err) {
        return { status: "unhealthy", uptime_ms: null, memory_usage_bytes: null, last_error: String(err) };
      }
    },
  };
}

export {
  HibpBreachesClient,
  breachDetailsUrl,
  breachSubjectId,
  breachWebUrl,
  breachesUrl,
  cleanText,
  labelsFromBreach,
  listWindow,
  matchesConfiguredFilters,
  matchesFilters,
  nativeStatus,
  parseBreachSubjectId,
  priorityFromBreach,
  sortBreaches,
  statusFromBreach,
  subjectFromBreach,
  toIso,
};

const plugin = definePlugin({
  kind: PluginKind.SubjectBackend,
  name: NAME,
  version: VERSION,
  description: "Have I Been Pwned breach catalogue subject backend plugin for Animus",
  subject_kinds: [SUBJECT_KIND],
  env_required: [
    { name: "HIBP_API_URL", description: `Optional HIBP API base URL. Defaults to ${DEFAULT_API_URL}.`, required: false },
    { name: "HIBP_WEB_URL", description: `Optional HIBP web base URL. Defaults to ${DEFAULT_WEB_URL}.`, required: false },
    { name: "HIBP_DOMAIN", description: "Optional breach domain filter such as adobe.com.", required: false },
    { name: "HIBP_DATA_CLASS", description: "Optional breached data class filter such as Email addresses or Passwords.", required: false },
    { name: "HIBP_QUERY", description: "Optional local text query applied to breach metadata.", required: false },
    { name: "HIBP_INCLUDE_UNVERIFIED", description: "Set to false to exclude unverified breaches. Defaults to true.", required: false },
    { name: "HIBP_LIMIT", description: `Optional list page size from 1 to ${MAX_LIMIT}. Defaults to ${DEFAULT_LIMIT}.`, required: false },
  ],
  impl: buildBackend(),
});

function isDirectRun(): boolean {
  const entry = process.argv[1] ?? "";
  return entry.endsWith("index.cjs") || entry.endsWith("index.js") || entry.endsWith(NAME);
}

if (isDirectRun()) {
  plugin.run().catch((err) => {
    process.stderr.write(`[${NAME}] fatal: ${String(err)}\n`);
    process.exit(1);
  });
}
