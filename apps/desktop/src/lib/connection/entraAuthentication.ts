import type { ConnectionConfig, DatabaseType } from "@/types/database";
import { parseSqlServerJdbcParams, splitSqlServerJdbcParams } from "@/lib/connection/sqlServerLegacyCompatibility";

export type EntraAuthModeValue =
  | "ActiveDirectoryInteractive"
  | "ActiveDirectoryDefault"
  | "ActiveDirectoryDeviceCode"
  | "ActiveDirectoryServicePrincipal";

export interface EntraTenant {
  tenantId: string;
  displayName: string;
  defaultDomain?: string;
}

export type EntraAccountKind = "interactive" | "deviceCode" | "servicePrincipal";

export interface EntraAccountPublic {
  id: string;
  kind: EntraAccountKind;
  username: string;
  displayName: string;
  homeTenantId?: string;
  tenants: EntraTenant[];
  clientId?: string;
  createdAt: string;
  updatedAt: string;
}

export interface EntraDeviceCodeStart {
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  expiresInSecs: number;
  intervalSecs: number;
  message: string;
  tenantId: string;
  clientId: string;
}

export interface EntraDeviceCodePollResult {
  status: "pending" | "slow_down" | "authorized" | "expired" | "error";
  account?: EntraAccountPublic;
  intervalSecs?: number;
  error?: string;
}

export interface EntraConnectionParams {
  mode: EntraAuthModeValue | null;
  tenantId: string;
  accountId: string;
  clientId: string;
}

export const ENTRA_AUTH_MODE_OPTIONS: readonly EntraAuthModeValue[] = [
  "ActiveDirectoryInteractive",
  "ActiveDirectoryDefault",
  "ActiveDirectoryDeviceCode",
  "ActiveDirectoryServicePrincipal",
];

export function supportsMicrosoftEntraAuthentication(dbType: DatabaseType | string | undefined): boolean {
  return dbType === "sqlserver" || dbType === "postgres" || dbType === "redis";
}

function normalizeEntraMode(raw: string | undefined): EntraAuthModeValue | null {
  if (!raw) return null;
  const compact = raw.replace(/\s+/g, "").toLowerCase();
  if (compact === "activedirectoryinteractive" || compact === "entrainteractive") return "ActiveDirectoryInteractive";
  if (compact === "activedirectorydefault" || compact === "entradefault") return "ActiveDirectoryDefault";
  if (compact === "activedirectorydevicecode" || compact === "entradevicecode") return "ActiveDirectoryDeviceCode";
  if (compact === "activedirectoryserviceprincipal" || compact === "entraserviceprincipal") {
    return "ActiveDirectoryServicePrincipal";
  }
  return null;
}

function readParam(params: string | undefined, keys: readonly string[]): string | undefined {
  if (!params?.trim()) return undefined;
  const targets = keys.map((key) => key.toLowerCase());
  const parsed = parseSqlServerJdbcParams(params);
  let found: string | undefined;
  for (const part of parsed.parts) {
    const equals = part.value.indexOf("=");
    if (equals < 0) continue;
    const rawKey = part.value.slice(0, equals).trim();
    let key = rawKey.toLowerCase();
    try {
      key = decodeURIComponent(rawKey).toLowerCase();
    } catch {
      // Keep raw key when percent-decoding fails.
    }
    if (!targets.includes(key)) continue;
    const rawValue = part.value.slice(equals + 1).trim();
    if (rawValue.startsWith("{") && rawValue.endsWith("}")) {
      found = rawValue.slice(1, -1).replace(/}}/g, "}");
    } else {
      try {
        found = decodeURIComponent(rawValue);
      } catch {
        found = rawValue;
      }
    }
  }
  return found?.trim();
}

function removeParams(params: string | undefined, keys: readonly string[]): string {
  if (!params?.trim()) return "";
  const targets = keys.map((key) => key.toLowerCase());
  const parts = splitSqlServerJdbcParams(params);
  const retained = parts.filter((part) => {
    const trimmed = part.value.trim();
    if (!trimmed) return false;
    const equals = trimmed.indexOf("=");
    const rawKey = (equals < 0 ? trimmed : trimmed.slice(0, equals)).trim();
    let key = rawKey.toLowerCase();
    try {
      key = decodeURIComponent(rawKey).toLowerCase();
    } catch {
      // Keep raw key.
    }
    return !targets.includes(key);
  });
  const prefix = params.trim().startsWith("?") ? "?" : "";
  const body = retained.map((part, index) => `${index === 0 ? "" : part.separator}${part.value}`).join("");
  return body ? `${prefix}${body}` : "";
}

function upsertParam(params: string | undefined, key: string, value: string | undefined, aliases: readonly string[] = []): string {
  const cleaned = removeParams(params, [key, ...aliases]);
  const trimmedValue = value?.trim();
  if (!trimmedValue) return cleaned;
  const parts = splitSqlServerJdbcParams(params);
  const separator = parts.find((part) => part.separator)?.separator ?? "&";
  const encoded = encodeURIComponent(trimmedValue);
  return `${cleaned}${cleaned ? separator : ""}${key}=${encoded}`;
}

export function readEntraConnectionParams(urlParams: string | undefined): EntraConnectionParams {
  if (!urlParams || urlParams.trim().startsWith("__DBX_SAVED_CREDENTIAL__:")) {
    return { mode: null, tenantId: "", accountId: "", clientId: "" };
  }
  return {
    mode: normalizeEntraMode(readParam(urlParams, ["authentication", "entraAuth"])),
    tenantId: readParam(urlParams, ["tenantId", "entraTenantId"]) ?? "",
    accountId: readParam(urlParams, ["entraAccountId"]) ?? "",
    clientId: readParam(urlParams, ["entraClientId", "clientId"]) ?? "",
  };
}

function readEntraMetadataFromExternalConfig(externalConfig: unknown): EntraConnectionParams | null {
  if (!externalConfig || typeof externalConfig !== "object" || Array.isArray(externalConfig)) return null;
  const meta = (externalConfig as Record<string, unknown>).microsoftEntra;
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) return null;
  const record = meta as Record<string, unknown>;
  const mode = normalizeEntraMode(typeof record.mode === "string" ? record.mode : undefined);
  if (!mode) return null;
  return {
    mode,
    tenantId: typeof record.tenantId === "string" ? record.tenantId.trim() : "",
    accountId: typeof record.accountId === "string" ? record.accountId.trim() : "",
    clientId: typeof record.clientId === "string" ? record.clientId.trim() : "",
  };
}

/**
 * Reads Entra settings from `url_params`, falling back to the non-secret
 * `external_config.microsoftEntra` mirror when `url_params` is redacted in Web mode.
 */
export function readEntraConnectionConfig(
  config: Partial<Pick<ConnectionConfig, "url_params" | "external_config">>,
): EntraConnectionParams {
  const fromUrl = readEntraConnectionParams(config.url_params);
  if (fromUrl.mode) return fromUrl;
  return readEntraMetadataFromExternalConfig(config.external_config) ?? fromUrl;
}

/**
 * Mirrors non-secret Entra settings (`mode`, `tenantId`, `accountId`, `clientId`) into
 * `external_config.microsoftEntra` so DBX Web preserves Entra UI state & passwordless detection
 * even when `url_params` is redacted to a saved credential reference.
 */
export function syncEntraExternalConfig(
  externalConfig: Record<string, unknown> | undefined,
  urlParams: string | undefined,
): Record<string, unknown> | undefined {
  if (urlParams?.trim().startsWith("__DBX_SAVED_CREDENTIAL__:")) {
    return externalConfig;
  }
  const parsed = readEntraConnectionParams(urlParams);
  const next: Record<string, unknown> = externalConfig && typeof externalConfig === "object" && !Array.isArray(externalConfig) ? { ...externalConfig } : {};
  if (parsed.mode) {
    const meta: Record<string, string> = { mode: parsed.mode };
    if (parsed.tenantId) meta.tenantId = parsed.tenantId;
    if (parsed.accountId) meta.accountId = parsed.accountId;
    if (parsed.clientId) meta.clientId = parsed.clientId;
    next.microsoftEntra = meta;
    return next;
  }
  if ("microsoftEntra" in next) {
    delete next.microsoftEntra;
  }
  return Object.keys(next).length > 0 ? next : undefined;
}

export function setEntraAuthenticationMode(urlParams: string | undefined, mode: EntraAuthModeValue | null): string {
  let next = urlParams ?? "";
  if (mode) {
    // Clearing sqlserverAuth prevents conflicting SQL Server auth modes.
    next = removeParams(next, ["sqlserverAuth"]);
    next = upsertParam(next, "authentication", mode, ["entraAuth"]);
  } else {
    next = removeParams(next, ["authentication", "entraAuth", "tenantId", "entraTenantId", "entraAccountId", "entraClientId"]);
  }
  return next;
}

export function setEntraTenantId(urlParams: string | undefined, tenantId: string): string {
  return upsertParam(urlParams, "tenantId", tenantId, ["entraTenantId"]);
}

export function setEntraAccountId(urlParams: string | undefined, accountId: string): string {
  return upsertParam(urlParams, "entraAccountId", accountId);
}

export function setEntraClientId(urlParams: string | undefined, clientId: string): string {
  return upsertParam(urlParams, "entraClientId", clientId, ["clientId"]);
}

export function connectionUsesMicrosoftEntra(
  config: Partial<Pick<ConnectionConfig, "db_type" | "url_params" | "external_config">>,
): boolean {
  if (!supportsMicrosoftEntraAuthentication(config.db_type)) return false;
  return readEntraConnectionConfig(config).mode !== null;
}

export function connectionEntraMode(
  config: Partial<Pick<ConnectionConfig, "db_type" | "url_params" | "external_config">>,
): EntraAuthModeValue | null {
  if (!supportsMicrosoftEntraAuthentication(config.db_type)) return null;
  return readEntraConnectionConfig(config).mode;
}

/**
 * Returns true when Entra auth requires no SQL/DB password prompt:
 * - Interactive, Default (az/azd CLI), and DeviceCode never use a database password.
 * - ServicePrincipal is passwordless when backed by a saved Account Manager principal (`entraAccountId`).
 */
export function connectionUsesPasswordlessEntra(
  config: Partial<Pick<ConnectionConfig, "db_type" | "url_params" | "external_config">>,
): boolean {
  if (!supportsMicrosoftEntraAuthentication(config.db_type)) return false;
  const params = readEntraConnectionConfig(config);
  if (!params.mode) return false;
  if (params.mode === "ActiveDirectoryServicePrincipal") {
    return Boolean(params.accountId);
  }
  return true;
}

/** Returns true when a connection may open the system browser for Microsoft Entra sign-in. */
export function connectionUsesEntraBrowserAuth(
  config: Partial<Pick<ConnectionConfig, "db_type" | "url_params" | "external_config">>,
): boolean {
  if (!supportsMicrosoftEntraAuthentication(config.db_type)) return false;
  const mode = readEntraConnectionConfig(config).mode;
  return mode === "ActiveDirectoryInteractive";
}
