<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { ShieldCheck, Users } from "@lucide/vue";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useEntraAccountStore } from "@/stores/entraAccountStore";
import { isTauriRuntime } from "@/lib/backend/tauriRuntime";
import {
  readEntraConnectionConfig,
  setEntraAccountId,
  setEntraAuthenticationMode,
  setEntraClientId,
  setEntraTenantId,
  type EntraAuthModeValue,
} from "@/lib/connection/entraAuthentication";

const props = defineProps<{
  dbType: "sqlserver" | "postgres" | "redis";
  urlParams: string;
  externalConfig?: Record<string, unknown>;
  username?: string;
  disabled?: boolean;
}>();

const emit = defineEmits<{
  "update:urlParams": [value: string];
  "update:username": [value: string];
  openAccountManager: [];
}>();

const accountStore = useEntraAccountStore();
const isDesktop = isTauriRuntime();
const showAdvanced = ref(false);

onMounted(() => {
  void accountStore.loadAccounts();
});

const parsed = computed(() => readEntraConnectionConfig({ url_params: props.urlParams, external_config: props.externalConfig }));
const editableBaseUrlParams = computed(() => {
  if (!props.urlParams.trim().startsWith("__DBX_SAVED_CREDENTIAL__:")) return props.urlParams;
  let rebuilt = setEntraAuthenticationMode("", parsed.value.mode);
  if (parsed.value.tenantId) rebuilt = setEntraTenantId(rebuilt, parsed.value.tenantId);
  if (parsed.value.accountId) rebuilt = setEntraAccountId(rebuilt, parsed.value.accountId);
  if (parsed.value.clientId) rebuilt = setEntraClientId(rebuilt, parsed.value.clientId);
  return rebuilt;
});
const mode = computed<EntraAuthModeValue>(() => parsed.value.mode ?? "ActiveDirectoryInteractive");
const selectedAccount = computed(() => accountStore.findById(parsed.value.accountId));
const availableAccounts = computed(() => {
  if (mode.value === "ActiveDirectoryServicePrincipal") {
    return accountStore.accounts.filter((item) => item.kind === "servicePrincipal");
  }
  return accountStore.accounts.filter((item) => item.kind !== "servicePrincipal");
});

const UNSET_SENTINEL = "__dbx_entra_unset__";

function updateMode(next: string) {
  const value = next as EntraAuthModeValue;
  let updated = setEntraAuthenticationMode(editableBaseUrlParams.value, value);
  if (value === "ActiveDirectoryDefault") {
    updated = setEntraAccountId(updated, "");
  }
  emit("update:urlParams", updated);
}

function updateAccount(next: string) {
  const accountId = next === UNSET_SENTINEL ? "" : next;
  let updated = setEntraAccountId(editableBaseUrlParams.value, accountId);
  if (accountId) {
    const account = accountStore.findById(accountId);
    if (account) {
      if (account.homeTenantId && !parsed.value.tenantId) {
        updated = setEntraTenantId(updated, account.homeTenantId);
      }
      if (props.dbType !== "redis" && account.kind !== "servicePrincipal") {
        emit("update:username", account.username);
      }
    }
  }
  emit("update:urlParams", updated);
}

function updateTenantSelect(next: string) {
  const tenantId = next === UNSET_SENTINEL ? "" : next;
  emit("update:urlParams", setEntraTenantId(editableBaseUrlParams.value, tenantId));
}

function updateTenantInput(value: string | number) {
  emit("update:urlParams", setEntraTenantId(editableBaseUrlParams.value, String(value)));
}

function updateClientId(value: string | number) {
  emit("update:urlParams", setEntraClientId(editableBaseUrlParams.value, String(value)));
}

const hintText = computed(() => {
  if (mode.value === "ActiveDirectoryDefault") {
    if (props.dbType === "postgres") {
      return "Uses the signed-in Azure CLI (`az login`) or Azure Developer CLI (`azd auth login`) token for `oss-rdbms` over TLS.";
    }
    if (props.dbType === "redis") {
      return "Uses Azure CLI / azd token for `https://redis.azure.com` over TLS and automatically uses the token's Object ID (`oid`) as the Redis ACL username.";
    }
    return "Uses the signed-in Azure CLI (`az login`) or Azure Developer CLI (`azd auth login`) account. Password is ignored.";
  }
  if (mode.value === "ActiveDirectoryServicePrincipal") {
    return parsed.value.accountId
      ? "Uses the encrypted Service Principal credentials stored in Microsoft Account Manager."
      : "Select a saved Service Principal from Microsoft Account Manager, or enter Tenant ID, Client ID, and Client Secret (in Password).";
  }
  if (mode.value === "ActiveDirectoryDeviceCode") {
    return "Select a Microsoft account signed in via Device Code in Microsoft Account Manager.";
  }
  if (props.dbType === "redis") {
    return "Signs in with Microsoft Entra (or reuses a saved account), enables TLS, and extracts your Entra Object ID (`oid`) automatically for Redis AUTH.";
  }
  if (props.dbType === "postgres") {
    return "Signs in with Microsoft Entra (or reuses a saved account) and refreshes JWT access tokens automatically for every pooled TLS connection.";
  }
  return "Signs in with Microsoft Entra in your browser or silently reuses your signed-in Microsoft account's refresh token. Password is ignored.";
});
</script>

<template>
  <div class="col-span-4 space-y-3 rounded-md border border-primary/25 bg-primary/[0.03] p-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex items-center gap-1.5 text-xs font-medium text-foreground">
        <ShieldCheck class="size-3.5 text-primary" />
        <span>Microsoft Entra ID</span>
      </div>
      <Button type="button" size="sm" variant="outline" class="h-7 px-2.5 text-xs" :disabled="disabled" @click="emit('openAccountManager')">
        <Users class="mr-1.5 size-3.5" />
        Manage Accounts ({{ accountStore.accounts.length }})
      </Button>
    </div>

    <div class="grid grid-cols-4 items-center gap-3">
      <Label class="text-right text-xs text-muted-foreground">Method</Label>
      <div class="col-span-3">
        <Select :model-value="mode" :disabled="disabled" @update:model-value="updateMode(String($event))">
          <SelectTrigger class="h-8 w-full text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ActiveDirectoryInteractive">Interactive (Browser / Saved Account)</SelectItem>
            <SelectItem value="ActiveDirectoryDefault">Azure CLI / azd (Default)</SelectItem>
            <SelectItem value="ActiveDirectoryDeviceCode">Device Code (Saved Account)</SelectItem>
            <SelectItem value="ActiveDirectoryServicePrincipal">Service Principal</SelectItem>
          </SelectContent>
        </Select>
      </div>
    </div>

    <div v-if="mode !== 'ActiveDirectoryDefault'" class="grid grid-cols-4 items-center gap-3">
      <Label class="text-right text-xs text-muted-foreground">Account</Label>
      <div class="col-span-3 flex items-center gap-1.5">
        <Select :model-value="parsed.accountId || UNSET_SENTINEL" :disabled="disabled" @update:model-value="updateAccount(String($event))">
          <SelectTrigger class="h-8 flex-1 text-xs">
            <SelectValue placeholder="Choose account or sign in on connect" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem :value="UNSET_SENTINEL">
              {{ mode === "ActiveDirectoryServicePrincipal" ? "Manual (Tenant ID + Client ID + Secret)" : "Prompt in browser on connect" }}
            </SelectItem>
            <SelectItem v-for="account in availableAccounts" :key="account.id" :value="account.id">
              {{ account.displayName }} ({{ account.username }})
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
    </div>

    <div class="grid grid-cols-4 items-center gap-3">
      <Label class="text-right text-xs text-muted-foreground">Tenant ID</Label>
      <div class="col-span-3 space-y-1.5">
        <Select v-if="selectedAccount && selectedAccount.tenants.length > 0" :model-value="parsed.tenantId || UNSET_SENTINEL" :disabled="disabled" @update:model-value="updateTenantSelect(String($event))">
          <SelectTrigger class="h-8 w-full text-xs">
            <SelectValue placeholder="Select Azure tenant" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem :value="UNSET_SENTINEL">Default (organizations)</SelectItem>
            <SelectItem v-for="tenant in selectedAccount.tenants" :key="tenant.tenantId" :value="tenant.tenantId">
              {{ tenant.defaultDomain ? `${tenant.displayName} (${tenant.defaultDomain})` : tenant.displayName }} — {{ tenant.tenantId }}
            </SelectItem>
          </SelectContent>
        </Select>
        <Input :model-value="parsed.tenantId" :disabled="disabled" class="h-8 text-xs" placeholder="Optional — required for B2B Guest or Service Principal" @update:model-value="updateTenantInput" />
      </div>
    </div>

    <div class="grid grid-cols-4 items-center gap-3">
      <span />
      <div class="col-span-3 space-y-1.5">
        <button type="button" class="text-xs text-muted-foreground underline-offset-2 hover:underline" @click="showAdvanced = !showAdvanced">
          {{ showAdvanced ? "Hide custom Client ID" : "Custom Client ID (optional)" }}
        </button>
        <Input v-if="showAdvanced || parsed.clientId" :model-value="parsed.clientId" :disabled="disabled" class="h-8 text-xs" placeholder="Optional Entra App Registration Client ID" @update:model-value="updateClientId" />
        <p v-if="!isDesktop && mode === 'ActiveDirectoryInteractive' && !parsed.accountId" class="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-700 dark:text-amber-300">
          In Web mode, open <strong>Manage Accounts</strong> and sign in with <strong>Device Code</strong> first, then select that account above.
        </p>
        <p class="text-[11px] leading-4 text-muted-foreground">{{ hintText }}</p>
      </div>
    </div>
  </div>
</template>
