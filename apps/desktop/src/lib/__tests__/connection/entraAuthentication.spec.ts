import { describe, expect, it } from "vitest";
import {
  connectionUsesEntraBrowserAuth,
  connectionUsesMicrosoftEntra,
  connectionUsesPasswordlessEntra,
  readEntraConnectionConfig,
  readEntraConnectionParams,
  setEntraAccountId,
  setEntraAuthenticationMode,
  setEntraClientId,
  setEntraTenantId,
  syncEntraExternalConfig,
} from "@/lib/connection/entraAuthentication";
import { connectionNeedsPasswordPrompt } from "@/lib/connection/connectionPassword";
import { connectionAttemptTimeoutMs, CONNECTION_ATTEMPT_TIMEOUT_BUFFER_MS, ENTRA_BROWSER_AUTH_TIMEOUT_MS } from "@/lib/connection/connectionAttemptTimeout";
import type { ConnectionConfig } from "@/types/database";

function makeConn(overrides: Partial<ConnectionConfig>): ConnectionConfig {
  return {
    id: "test-conn",
    name: "Test",
    db_type: "sqlserver",
    host: "example.database.windows.net",
    port: 1433,
    username: "user@company.com",
    password: "",
    save_password: false,
    ...overrides,
  } as ConnectionConfig;
}

describe("Microsoft Entra authentication helpers", () => {
  it("parses and updates Entra parameters cleanly across SQL Server, PostgreSQL, and Redis", () => {
    let params = setEntraAuthenticationMode("sqlserverAuth=windows&encrypt=true", "ActiveDirectoryInteractive");
    expect(params).not.toContain("sqlserverAuth");
    expect(readEntraConnectionParams(params).mode).toBe("ActiveDirectoryInteractive");

    params = setEntraTenantId(params, "tenant-guid-1");
    params = setEntraAccountId(params, "acc-42");
    params = setEntraClientId(params, "client-guid-9");

    expect(readEntraConnectionParams(params)).toEqual({
      mode: "ActiveDirectoryInteractive",
      tenantId: "tenant-guid-1",
      accountId: "acc-42",
      clientId: "client-guid-9",
    });

    const cleared = setEntraAuthenticationMode(params, null);
    expect(readEntraConnectionParams(cleared)).toEqual({
      mode: null,
      tenantId: "",
      accountId: "",
      clientId: "",
    });
    expect(cleared).toContain("encrypt=true");
  });

  it("recognizes Entra authentication on sqlserver, postgres, and redis only", () => {
    for (const db_type of ["sqlserver", "postgres", "redis"] as const) {
      expect(connectionUsesMicrosoftEntra({ db_type, url_params: "authentication=ActiveDirectoryInteractive" })).toBe(true);
      expect(connectionUsesEntraBrowserAuth({ db_type, url_params: "authentication=ActiveDirectoryInteractive" })).toBe(true);
      expect(connectionUsesEntraBrowserAuth({ db_type, url_params: "authentication=ActiveDirectoryDefault" })).toBe(false);
    }
    expect(connectionUsesMicrosoftEntra({ db_type: "mysql", url_params: "authentication=ActiveDirectoryInteractive" })).toBe(false);
  });

  it("skips the password prompt for passwordless Entra modes and requires it only for inline Service Principal", () => {
    for (const db_type of ["sqlserver", "postgres", "redis"] as const) {
      for (const mode of ["ActiveDirectoryInteractive", "ActiveDirectoryDefault", "ActiveDirectoryDeviceCode"]) {
        const conn = makeConn({ db_type, url_params: `authentication=${mode}` });
        expect(connectionUsesPasswordlessEntra(conn)).toBe(true);
        expect(connectionNeedsPasswordPrompt(conn)).toBe(false);
      }
      const savedSp = makeConn({ db_type, url_params: "authentication=ActiveDirectoryServicePrincipal&entraAccountId=sp-1" });
      expect(connectionNeedsPasswordPrompt(savedSp)).toBe(false);

      const inlineSp = makeConn({ db_type, url_params: "authentication=ActiveDirectoryServicePrincipal&tenantId=t-1" });
      expect(connectionNeedsPasswordPrompt(inlineSp)).toBe(true);
    }
  });

  it("adds browser sign-in timeout buffer for ActiveDirectoryInteractive across SQL Server, PostgreSQL, and Redis", () => {
    for (const db_type of ["sqlserver", "postgres", "redis"] as const) {
      const interactiveTimeout = connectionAttemptTimeoutMs({
        db_type,
        connect_timeout_secs: 10,
        url_params: "authentication=ActiveDirectoryInteractive",
        transport_layers: [],
      });
      expect(interactiveTimeout).toBe(10_000 + CONNECTION_ATTEMPT_TIMEOUT_BUFFER_MS + ENTRA_BROWSER_AUTH_TIMEOUT_MS);

      const defaultTimeout = connectionAttemptTimeoutMs({
        db_type,
        connect_timeout_secs: 10,
        url_params: "authentication=ActiveDirectoryDefault",
        transport_layers: [],
      });
      expect(defaultTimeout).toBe(10_000 + CONNECTION_ATTEMPT_TIMEOUT_BUFFER_MS);
    }
  });

  it("preserves Entra detection and passwordless status in Web mode when url_params is redacted", () => {
    const ext = syncEntraExternalConfig(undefined, "authentication=ActiveDirectoryDeviceCode&entraAccountId=acc-9&tenantId=tid-1");
    expect(ext).toEqual({
      microsoftEntra: {
        mode: "ActiveDirectoryDeviceCode",
        tenantId: "tid-1",
        accountId: "acc-9",
      },
    });
    const redactedConn = makeConn({
      db_type: "postgres",
      url_params: "__DBX_SAVED_CREDENTIAL__:fake_redacted_reference",
      external_config: ext,
    });
    expect(readEntraConnectionConfig(redactedConn)).toEqual({
      mode: "ActiveDirectoryDeviceCode",
      tenantId: "tid-1",
      accountId: "acc-9",
      clientId: "",
    });
    expect(connectionUsesMicrosoftEntra(redactedConn)).toBe(true);
    expect(connectionNeedsPasswordPrompt(redactedConn)).toBe(false);
  });
});
