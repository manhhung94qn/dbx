<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";
import { Check, Copy, ExternalLink, KeyRound, Loader2, LogIn, RefreshCw, ShieldCheck, Trash2, UserCheck } from "@lucide/vue";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import PasswordInput from "@/components/ui/PasswordInput.vue";
import { useEntraAccountStore } from "@/stores/entraAccountStore";
import type { EntraAccountPublic, EntraDeviceCodeStart } from "@/lib/connection/entraAuthentication";
import { isTauriRuntime } from "@/lib/backend/tauriRuntime";

function openExternalUrl(url: string) {
  if (isTauriRuntime()) {
    import("@tauri-apps/plugin-shell").then(({ open }) => open(url));
  } else {
    window.open(url, "_blank", "noopener,noreferrer");
  }
}

const open = defineModel<boolean>("open", { default: false });
const emit = defineEmits<{ select: [account: EntraAccountPublic] }>();

const store = useEntraAccountStore();
const isDesktop = isTauriRuntime();

type AddTab = "browser" | "deviceCode" | "servicePrincipal";
const activeTab = ref<AddTab>(isDesktop ? "browser" : "deviceCode");
const tenantIdInput = ref("");
const clientIdInput = ref("");
const loginHintInput = ref("");
const spTenantId = ref("");
const spClientId = ref("");
const spClientSecret = ref("");
const spDisplayName = ref("");

const busy = ref(false);
const refreshingId = ref("");
const statusMessage = ref("");
const errorMessage = ref("");
const copiedCode = ref(false);

const deviceSession = ref<EntraDeviceCodeStart | null>(null);
let devicePollTimer: ReturnType<typeof setTimeout> | null = null;

function stopDevicePolling() {
  if (devicePollTimer) {
    clearTimeout(devicePollTimer);
    devicePollTimer = null;
  }
}

onBeforeUnmount(() => {
  stopDevicePolling();
});

watch(open, (visible) => {
  if (visible) {
    errorMessage.value = "";
    statusMessage.value = "";
    void store.loadAccounts(true);
  } else {
    stopDevicePolling();
    deviceSession.value = null;
  }
});

async function handleInteractiveSignIn() {
  busy.value = true;
  errorMessage.value = "";
  statusMessage.value = "Opening your browser for Microsoft Entra sign-in...";
  try {
    const account = await store.signInInteractive({
      tenantId: tenantIdInput.value.trim() || undefined,
      clientId: clientIdInput.value.trim() || undefined,
      loginHint: loginHintInput.value.trim() || undefined,
    });
    statusMessage.value = `Signed in as ${account.username} (${account.tenants.length} tenant${account.tenants.length === 1 ? "" : "s"}).`;
    emit("select", account);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : String(err);
    statusMessage.value = "";
  } finally {
    busy.value = false;
  }
}

async function handleStartDeviceCode() {
  stopDevicePolling();
  busy.value = true;
  errorMessage.value = "";
  statusMessage.value = "";
  try {
    const started = await store.startDeviceCode({
      tenantId: tenantIdInput.value.trim() || undefined,
      clientId: clientIdInput.value.trim() || undefined,
    });
    deviceSession.value = started;
    statusMessage.value = "Waiting for device code approval in your browser...";
    scheduleDevicePoll(started.intervalSecs);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : String(err);
  } finally {
    busy.value = false;
  }
}

function scheduleDevicePoll(intervalSecs: number) {
  stopDevicePolling();
  devicePollTimer = setTimeout(() => {
    void pollDeviceOnce();
  }, Math.max(3, intervalSecs) * 1000);
}

async function pollDeviceOnce() {
  const session = deviceSession.value;
  if (!session || !open.value) return;
  try {
    const res = await store.pollDeviceCode({
      tenantId: session.tenantId,
      clientId: session.clientId,
      deviceCode: session.deviceCode,
    });
    if (res.status === "authorized" && res.account) {
      stopDevicePolling();
      deviceSession.value = null;
      statusMessage.value = `Signed in as ${res.account.username}.`;
      emit("select", res.account);
      return;
    }
    if (res.status === "pending" || res.status === "slow_down") {
      scheduleDevicePoll(res.intervalSecs ?? session.intervalSecs);
      return;
    }
    stopDevicePolling();
    deviceSession.value = null;
    errorMessage.value = res.error || "Device code sign-in did not complete.";
    statusMessage.value = "";
  } catch (err) {
    stopDevicePolling();
    errorMessage.value = err instanceof Error ? err.message : String(err);
    statusMessage.value = "";
  }
}

async function copyDeviceCode() {
  if (!deviceSession.value) return;
  try {
    await navigator.clipboard.writeText(deviceSession.value.userCode);
    copiedCode.value = true;
    setTimeout(() => {
      copiedCode.value = false;
    }, 1500);
  } catch {
    // Ignore clipboard failure in restricted contexts.
  }
}

async function handleAddServicePrincipal() {
  busy.value = true;
  errorMessage.value = "";
  statusMessage.value = "Validating Service Principal credentials...";
  try {
    const account = await store.addServicePrincipal({
      tenantId: spTenantId.value.trim(),
      clientId: spClientId.value.trim(),
      clientSecret: spClientSecret.value.trim(),
      displayName: spDisplayName.value.trim() || undefined,
    });
    spClientSecret.value = "";
    statusMessage.value = `Saved Service Principal ${account.displayName}.`;
    emit("select", account);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : String(err);
    statusMessage.value = "";
  } finally {
    busy.value = false;
  }
}

async function handleRefreshTenants(accountId: string) {
  refreshingId.value = accountId;
  errorMessage.value = "";
  try {
    const updated = await store.refreshTenants(accountId);
    statusMessage.value = `Refreshed tenants for ${updated.username} (${updated.tenants.length}).`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : String(err);
  } finally {
    refreshingId.value = "";
  }
}

async function handleRemoveAccount(accountId: string) {
  errorMessage.value = "";
  try {
    await store.removeAccount(accountId);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : String(err);
  }
}

function accountKindBadge(kind: EntraAccountPublic["kind"]): string {
  if (kind === "servicePrincipal") return "Service Principal";
  if (kind === "deviceCode") return "Device Code";
  return "Interactive";
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="flex max-h-[min(760px,calc(100dvh-48px))] flex-col gap-4 sm:max-w-[720px]" @interact-outside.prevent>
      <DialogHeader>
        <DialogTitle class="flex items-center gap-2">
          <ShieldCheck class="size-4 text-primary" />
          Microsoft Entra Accounts
        </DialogTitle>
        <DialogDescription>
          Sign in once and reuse your Microsoft Entra accounts and tenants across Azure SQL Server, Azure Database for PostgreSQL, and Azure Cache for Redis. Refresh tokens and secrets are stored encrypted in DBX's local vault.
        </DialogDescription>
      </DialogHeader>

      <div class="min-h-0 flex-1 space-y-4 overflow-y-auto pr-1">
        <!-- Signed-in accounts list -->
        <div class="space-y-2">
          <div class="flex items-center justify-between">
            <h3 class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Signed-in Accounts ({{ store.accounts.length }})</h3>
            <Button type="button" size="sm" variant="ghost" :disabled="store.loading" @click="store.loadAccounts(true)">
              <RefreshCw class="mr-1.5 size-3.5" :class="store.loading ? 'animate-spin' : ''" />
              Refresh
            </Button>
          </div>

          <div v-if="store.accounts.length === 0" class="rounded-md border border-dashed p-4 text-center text-xs text-muted-foreground">
            No Microsoft Entra accounts signed in yet. Add an account below to reuse it across connections.
          </div>

          <div v-else class="space-y-2">
            <div v-for="account in store.accounts" :key="account.id" class="flex flex-col gap-2 rounded-md border p-3 sm:flex-row sm:items-center sm:justify-between">
              <div class="min-w-0 space-y-0.5">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="truncate text-sm font-medium">{{ account.displayName }}</span>
                  <span class="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">{{ accountKindBadge(account.kind) }}</span>
                </div>
                <div class="truncate font-mono text-xs text-muted-foreground">{{ account.username }}</div>
                <div class="text-[11px] text-muted-foreground">
                  <span v-if="account.tenants.length > 0">
                    Tenants ({{ account.tenants.length }}):
                    {{ account.tenants.map((item) => item.defaultDomain ? `${item.displayName} (${item.defaultDomain})` : item.displayName).slice(0, 3).join(", ") }}
                    <span v-if="account.tenants.length > 3"> +{{ account.tenants.length - 3 }} more</span>
                  </span>
                  <span v-else-if="account.homeTenantId">Tenant: {{ account.homeTenantId }}</span>
                </div>
              </div>
              <div class="flex shrink-0 items-center gap-1.5">
                <Button type="button" size="sm" variant="secondary" @click="emit('select', account); open = false">
                  <UserCheck class="mr-1 size-3.5" />
                  Use
                </Button>
                <Button v-if="account.kind !== 'servicePrincipal'" type="button" size="icon" variant="outline" class="size-8" title="Refresh accessible tenants" :disabled="refreshingId === account.id" @click="handleRefreshTenants(account.id)">
                  <RefreshCw class="size-3.5" :class="refreshingId === account.id ? 'animate-spin' : ''" />
                </Button>
                <Button type="button" size="icon" variant="outline" class="size-8 text-destructive hover:text-destructive" title="Sign out / remove account" @click="handleRemoveAccount(account.id)">
                  <Trash2 class="size-3.5" />
                </Button>
              </div>
            </div>
          </div>
        </div>

        <!-- Add account section -->
        <div class="space-y-3 rounded-md border p-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h3 class="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Add Account</h3>
            <div class="inline-flex rounded-md border p-0.5">
              <Button type="button" size="sm" :variant="activeTab === 'browser' ? 'secondary' : 'ghost'" @click="activeTab = 'browser'">
                <LogIn class="mr-1.5 size-3.5" />
                Browser Sign-in
              </Button>
              <Button type="button" size="sm" :variant="activeTab === 'deviceCode' ? 'secondary' : 'ghost'" @click="activeTab = 'deviceCode'">
                Device Code
              </Button>
              <Button type="button" size="sm" :variant="activeTab === 'servicePrincipal' ? 'secondary' : 'ghost'" @click="activeTab = 'servicePrincipal'">
                <KeyRound class="mr-1.5 size-3.5" />
                Service Principal
              </Button>
            </div>
          </div>

          <template v-if="activeTab === 'browser'">
            <p v-if="!isDesktop" class="rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-700 dark:text-amber-300">
              Direct loopback browser sign-in is only available in the desktop app. In Web mode, switch to <strong>Device Code</strong> — it signs in via your browser too and saves the same reusable refresh token for SQL Server, PostgreSQL, and Redis.
            </p>
            <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div class="space-y-1">
                <Label class="text-xs">Tenant ID (optional, for B2B/Guest)</Label>
                <Input v-model="tenantIdInput" :disabled="!isDesktop" placeholder="organizations (default)" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs">Account Hint (optional)</Label>
                <Input v-model="loginHintInput" :disabled="!isDesktop" placeholder="user@company.com" />
              </div>
              <div class="space-y-1 sm:col-span-2">
                <Label class="text-xs">Custom Client ID (optional)</Label>
                <Input v-model="clientIdInput" :disabled="!isDesktop" placeholder="Leave empty to use Microsoft public client" />
              </div>
            </div>
            <Button type="button" size="sm" :disabled="busy || !isDesktop" @click="handleInteractiveSignIn">
              <Loader2 v-if="busy" class="mr-1.5 size-3.5 animate-spin" />
              <LogIn v-else class="mr-1.5 size-3.5" />
              Sign in with Microsoft in Browser
            </Button>
          </template>

          <template v-else-if="activeTab === 'deviceCode'">
            <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div class="space-y-1">
                <Label class="text-xs">Tenant ID (optional)</Label>
                <Input v-model="tenantIdInput" placeholder="organizations (default)" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs">Custom Client ID (optional)</Label>
                <Input v-model="clientIdInput" placeholder="Leave empty to use Microsoft public client" />
              </div>
            </div>

            <div v-if="deviceSession" class="space-y-2 rounded-md bg-muted/60 p-3 text-xs">
              <p>{{ deviceSession.message }}</p>
              <div class="flex flex-wrap items-center gap-2">
                <code class="rounded border bg-background px-2.5 py-1 font-mono text-sm font-semibold tracking-wider">{{ deviceSession.userCode }}</code>
                <Button type="button" size="sm" variant="outline" @click="copyDeviceCode">
                  <Check v-if="copiedCode" class="mr-1 size-3.5 text-emerald-600" />
                  <Copy v-else class="mr-1 size-3.5" />
                  {{ copiedCode ? "Copied" : "Copy Code" }}
                </Button>
                <Button type="button" size="sm" variant="default" @click="openExternalUrl(deviceSession.verificationUri)">
                  <ExternalLink class="mr-1 size-3.5" />
                  Open {{ deviceSession.verificationUri }}
                </Button>
              </div>
            </div>

            <div class="flex items-center gap-2">
              <Button type="button" size="sm" :disabled="busy" @click="handleStartDeviceCode">
                <Loader2 v-if="busy" class="mr-1.5 size-3.5 animate-spin" />
                {{ deviceSession ? "Generate New Code" : "Start Device Code Sign-in" }}
              </Button>
              <Button v-if="deviceSession" type="button" size="sm" variant="ghost" @click="stopDevicePolling(); deviceSession = null; statusMessage = ''">
                Cancel
              </Button>
            </div>
          </template>

          <template v-else>
            <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div class="space-y-1">
                <Label class="text-xs">Display Name (optional)</Label>
                <Input v-model="spDisplayName" placeholder="e.g. Prod Azure SQL Reader" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs">Tenant ID *</Label>
                <Input v-model="spTenantId" placeholder="00000000-0000-0000-0000-000000000000" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs">Client ID (Application ID) *</Label>
                <Input v-model="spClientId" placeholder="00000000-0000-0000-0000-000000000000" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs">Client Secret *</Label>
                <PasswordInput v-model="spClientSecret" placeholder="Enter client secret" />
              </div>
            </div>
            <Button type="button" size="sm" :disabled="busy || !spTenantId.trim() || !spClientId.trim() || !spClientSecret.trim()" @click="handleAddServicePrincipal">
              <Loader2 v-if="busy" class="mr-1.5 size-3.5 animate-spin" />
              Validate &amp; Save Service Principal
            </Button>
          </template>
        </div>

        <p v-if="statusMessage" role="status" class="text-xs text-muted-foreground">{{ statusMessage }}</p>
        <p v-if="errorMessage" role="alert" class="rounded-md border border-destructive/40 bg-destructive/10 p-2.5 text-xs text-destructive">{{ errorMessage }}</p>
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" @click="open = false">Close</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
