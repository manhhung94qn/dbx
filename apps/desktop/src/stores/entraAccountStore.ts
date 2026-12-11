import { defineStore } from "pinia";
import { ref } from "vue";
import * as api from "@/lib/backend/api";
import type { EntraAccountPublic, EntraDeviceCodePollResult, EntraDeviceCodeStart } from "@/lib/connection/entraAuthentication";

export const useEntraAccountStore = defineStore("entraAccounts", () => {
  const accounts = ref<EntraAccountPublic[]>([]);
  const loading = ref(false);
  const loaded = ref(false);
  const error = ref("");

  function upsertLocal(account: EntraAccountPublic) {
    const index = accounts.value.findIndex((item) => item.id === account.id);
    if (index >= 0) {
      accounts.value.splice(index, 1, account);
    } else {
      accounts.value.push(account);
    }
  }

  async function loadAccounts(force = false): Promise<EntraAccountPublic[]> {
    if (loaded.value && !force) return accounts.value;
    loading.value = true;
    error.value = "";
    try {
      accounts.value = await api.entraListAccounts();
      loaded.value = true;
      return accounts.value;
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err);
      return accounts.value;
    } finally {
      loading.value = false;
    }
  }

  async function signInInteractive(params?: { tenantId?: string; clientId?: string; loginHint?: string }): Promise<EntraAccountPublic> {
    error.value = "";
    const account = await api.entraSignInInteractive(params);
    upsertLocal(account);
    loaded.value = true;
    return account;
  }

  async function startDeviceCode(params?: { tenantId?: string; clientId?: string }): Promise<EntraDeviceCodeStart> {
    error.value = "";
    return api.entraDeviceCodeStart(params);
  }

  async function pollDeviceCode(params: { tenantId: string; clientId: string; deviceCode: string }): Promise<EntraDeviceCodePollResult> {
    const result = await api.entraDeviceCodePoll(params);
    if (result.status === "authorized" && result.account) {
      upsertLocal(result.account);
      loaded.value = true;
    }
    return result;
  }

  async function addServicePrincipal(params: { tenantId: string; clientId: string; clientSecret: string; displayName?: string }): Promise<EntraAccountPublic> {
    error.value = "";
    const account = await api.entraAddServicePrincipal(params);
    upsertLocal(account);
    loaded.value = true;
    return account;
  }

  async function refreshTenants(accountId: string): Promise<EntraAccountPublic> {
    error.value = "";
    const account = await api.entraRefreshAccountTenants(accountId);
    upsertLocal(account);
    return account;
  }

  async function removeAccount(accountId: string): Promise<boolean> {
    error.value = "";
    const removed = await api.entraRemoveAccount(accountId);
    if (removed) {
      accounts.value = accounts.value.filter((item) => item.id !== accountId);
    }
    return removed;
  }

  function findById(accountId: string | undefined): EntraAccountPublic | undefined {
    if (!accountId) return undefined;
    return accounts.value.find((item) => item.id === accountId);
  }

  return {
    accounts,
    loading,
    loaded,
    error,
    loadAccounts,
    signInInteractive,
    startDeviceCode,
    pollDeviceCode,
    addServicePrincipal,
    refreshTenants,
    removeAccount,
    findById,
  };
});
