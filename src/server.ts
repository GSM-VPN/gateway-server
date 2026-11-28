import websocket from "@fastify/websocket";
import Fastify from "fastify";
import type { FastifyReply, FastifyRequest } from "fastify";
import type { IncomingHttpHeaders } from "node:http";
import { isIP } from "node:net";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import WebSocket, { type RawData } from "ws";
import { config } from "./config.js";
import {
  allocateAddress,
  createKeyedQueue,
  isTunnelAddress,
  Reconciler,
  stableServerId,
  type ClientLease,
} from "./leases.js";
import {
  createGatewayRequestSignature,
  createSessionToken,
  verifyGatewayRequestSignature,
  verifySessionToken,
} from "./auth.js";
import type {
  ConnectRequestBody,
  ConnectResponse,
  CreateInviteRequestBody,
  GatewayAuthContext,
  InviteRecord,
  InviteStatus,
  LoginRequestBody,
  LoginResponse,
  PublicInvite,
  PublicUserAccount,
  SelectServerResult,
  ServerStatus,
  SiteBlacklistEntry,
  UserAccount,
  VpnServerInfoUpdate,
  VpnServerRegisterRequest,
  VpnServerRegisterResponse,
} from "./types.js";

type VpnServerRecord = ServerStatus & {
  nodeSettingsKey: string;
  wsKey: string;
  socket: WebSocket | null;
};

type VpnServerInfoPayload = VpnServerInfoUpdate & {
  id?: string;
};

type NodeSetting = {
  enabled: boolean;
  updatedAt?: string;
  updatedBy?: string;
};

type GatewayState = {
  leases?: Record<string, ClientLease>;
  invites?: Record<string, InviteRecord> | InviteRecord[];
  users?: Record<string, UserAccount> | UserAccount[];
  settings?: {
    blacklist?: SiteBlacklistEntry[];
    enabled?: boolean;
    nodes?: Record<string, NodeSetting>;
  };
};

type GatewaySettings = {
  blacklist: SiteBlacklistEntry[];
  enabled: boolean;
  nodes: Record<string, NodeSetting>;
};

type AdminNodeSummary = {
  servers: ServerStatus[];
  disabledCount: number;
  onlineCount: number;
  usableCount: number;
  totalCount: number;
  selectedServerId: string | null;
};

type AdminAuthContext = {
  discordUserId: string;
  email: string;
  name: string;
};

type AuthResult =
  | { ok: true; auth: GatewayAuthContext }
  | { ok: false; message: string };

type RegisterPeerResult =
  | { ok: true }
  | { ok: false; message: string; responseBody?: string; statusCode?: number };

type AdminUserPreview = PublicUserAccount & {
  invite: PublicInvite | null;
  lease: (ClientLease & { serverName?: string }) | null;
  server: ServerStatus | null;
};

type DiscordTokenResponse = {
  access_token?: string;
  error?: string;
  error_description?: string;
  token_type?: string;
};

type DiscordUserResponse = {
  id?: string;
  username?: string;
  global_name?: string | null;
  email?: string | null;
  verified?: boolean | null;
};

type AppLoginTicket = {
  code: string;
  createdAt: string;
  expiresAt: number;
  userDeviceId: string;
};

const app = Fastify({ logger: true });

const clientLeases = new Map<string, ClientLease>();
const invitesByCode = new Map<string, InviteRecord>();
const usersByDeviceId = new Map<string, UserAccount>();
const appLoginTicketsByCode = new Map<string, AppLoginTicket>();
const vpnServersById = new Map<string, VpnServerRecord>();
const vpnServerIdsByWsKey = new Map<string, string>();
const gatewaySettings: GatewaySettings = {
  blacklist: [],
  enabled: true,
  nodes: {},
};
const stateFilePath = path.resolve(config.stateFilePath);
/** Serializes every change to one device's connection. */
const withDevice = createKeyedQueue();
/** Serializes writes of the state file. */
const withStateFile = createKeyedQueue();
const reconciler = new Reconciler();
const TUNNEL_PROTOCOL = "gsm-tunnel";
const TUNNEL_MTU = 1360;
const PEER_REQUEST_TIMEOUT_MS = 8_000;
const adminSessionCookieName = "gateway_admin_session";
const adminOAuthStateCookieName = "gateway_admin_oauth_state";
const userOAuthStateCookieName = "gateway_user_oauth_state";
const userInviteCookieName = "gateway_user_invite_code";
const securityHeaders = {
  "content-security-policy":
    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://discord.com; img-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
};

function normalizeName(baseName: string, existingNames: ReadonlySet<string>): string {
  const trimmed = baseName.trim() || "VPN Server";
  if (!existingNames.has(trimmed)) {
    return trimmed;
  }

  for (let suffix = 1; suffix < 1000; suffix += 1) {
    const candidate = `${trimmed}-${String(suffix).padStart(2, "0")}`;
    if (!existingNames.has(candidate)) {
      return candidate;
    }
  }

  throw new Error("No available server names");
}

function buildManagementUrl(ip: string, tcpPort: number): string {
  return `http://${ip}:${tcpPort}`;
}

function buildEndpoint(ip: string, udpPort: number): string {
  return `${ip}:${udpPort}`;
}

function buildNodeSettingsKey(server: {
  externalHttpPort: number;
  externalUdpPort: number;
  httpPort: number;
  internalUdpPort: number;
  ip: string;
}): string {
  return [
    server.ip,
    String(server.internalUdpPort),
    String(server.externalUdpPort),
    String(server.httpPort),
    String(server.externalHttpPort),
  ].join("|");
}

function readNodeEnabled(nodeSettingsKey: string, fallback: boolean): boolean {
  const setting = gatewaySettings.nodes[nodeSettingsKey];
  return typeof setting?.enabled === "boolean" ? setting.enabled : fallback;
}

function isUsableServer(server: ServerStatus): boolean {
  return server.enabled && server.online && Boolean(server.publicKey) && server.protocol === TUNNEL_PROTOCOL;
}

function toPublicServerStatus(server: VpnServerRecord): ServerStatus {
  return {
    id: server.id,
    name: server.name,
    ip: server.ip,
    internalUdpPort: server.internalUdpPort,
    externalUdpPort: server.externalUdpPort,
    httpPort: server.httpPort,
    externalHttpPort: server.externalHttpPort,
    managementUrl: server.managementUrl,
    endpoint: server.endpoint,
    enabled: server.enabled,
    loadPercent: server.loadPercent,
    online: server.online,
    publicKey: server.publicKey,
    protocol: server.protocol,
    lastSeenAt: server.lastSeenAt,
  };
}

function listServers(): ServerStatus[] {
  return [...vpnServersById.values()]
    .map(toPublicServerStatus)
    .sort((a, b) => a.name.localeCompare(b.name));
}

function selectBestServer(serverList: ReadonlyArray<ServerStatus>): ServerStatus | undefined {
  return [...serverList]
    .filter(isUsableServer)
    .sort((a, b) => a.loadPercent - b.loadPercent || a.name.localeCompare(b.name))[0];
}

function getGatewaySettings(): GatewaySettings {
  return {
    blacklist: gatewaySettings.blacklist.map((entry) => ({ ...entry })),
    enabled: gatewaySettings.enabled,
    nodes: Object.fromEntries(Object.entries(gatewaySettings.nodes).map(([key, value]) => [key, { ...value }])),
  };
}

function listBlacklist(): SiteBlacklistEntry[] {
  return [...gatewaySettings.blacklist].sort((a, b) => a.kind.localeCompare(b.kind) || a.value.localeCompare(b.value));
}

/** The block list in the form VPN servers enforce. */
function getBlockPolicy(): { domains: string[]; ips: string[] } {
  const entries = listBlacklist();
  return {
    domains: entries.filter((entry) => entry.kind === "domain").map((entry) => entry.value),
    ips: entries.filter((entry) => entry.kind === "ip").map((entry) => entry.value),
  };
}

/** Sends a changed block list without waiting for the next server report. */
function publishBlockPolicy(): void {
  for (const server of vpnServersById.values()) {
    if (server.socket) {
      publishServerState(server.socket, server);
    }
  }
}

function getAdminNodeSummary(): AdminNodeSummary {
  const servers = listServers();
  return {
    servers,
    disabledCount: servers.filter((server) => !server.enabled).length,
    onlineCount: servers.filter((server) => server.online).length,
    usableCount: servers.filter(isUsableServer).length,
    totalCount: servers.length,
    selectedServerId: selectBestServer(servers)?.id ?? null,
  };
}

function createInviteCode(): string {
  return randomBytes(18).toString("base64url");
}

function buildInviteLink(code: string): string {
  const encodedCode = encodeURIComponent(code);
  if (config.inviteLinkBaseUrl.includes("{code}")) {
    return config.inviteLinkBaseUrl.replace("{code}", encodedCode);
  }

  return `${config.inviteLinkBaseUrl}/${encodedCode}`;
}

function getInviteStatus(invite: InviteRecord): InviteStatus {
  if (invite.revokedAt) {
    return "revoked";
  }

  if (Date.parse(invite.expiresAt) <= Date.now()) {
    return "expired";
  }

  if (invite.uses >= invite.maxUses) {
    return "used";
  }

  return "active";
}

function toPublicInvite(invite: InviteRecord): PublicInvite {
  return {
    ...invite,
    inviteLink: buildInviteLink(invite.code),
    remainingUses: Math.max(invite.maxUses - invite.uses, 0),
    status: getInviteStatus(invite),
  };
}

function listInvites(): PublicInvite[] {
  return [...invitesByCode.values()]
    .map(toPublicInvite)
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
}

function normalizeInviteRecord(code: string, invite: InviteRecord): InviteRecord | null {
  const inviteCode = invite.code?.trim() || code.trim();
  if (!inviteCode || !invite.createdAt || !invite.expiresAt) {
    return null;
  }

  return {
    ...invite,
    code: inviteCode,
    maxUses: Math.max(1, Number(invite.maxUses ?? 1)),
    uses: Math.max(0, Number(invite.uses ?? 0)),
    createdBy: {
      discordUserId: invite.createdBy?.discordUserId ?? "",
      name: invite.createdBy?.name ?? "Unknown admin",
      email: invite.createdBy?.email ?? "",
    },
  };
}

function normalizeUserRecord(deviceId: string, user: UserAccount): UserAccount | null {
  const normalizedDeviceId = user.deviceId?.trim() || deviceId.trim();
  const email = user.email?.trim().toLowerCase();
  if (!normalizedDeviceId || !email || !user.createdAt || !user.lastLoginAt) {
    return null;
  }

  return {
    deviceId: normalizedDeviceId,
    discordUserId: sanitizeOptionalText(user.discordUserId, 80),
    email,
    name: sanitizeOptionalText(user.name, 120) ?? email,
    inviteCode: sanitizeOptionalText(user.inviteCode, 256),
    createdAt: user.createdAt,
    lastLoginAt: user.lastLoginAt,
    disabledAt: sanitizeOptionalText(user.disabledAt, 64),
    disabledBy: sanitizeOptionalText(user.disabledBy, 80),
  };
}

function toPublicUserAccount(user: UserAccount): PublicUserAccount {
  const lease = clientLeases.get(user.deviceId);
  return {
    ...user,
    connected: Boolean(lease),
    clientAddress: lease?.clientAddress,
    serverId: lease?.serverId,
  };
}

function getUserPreview(user: UserAccount): AdminUserPreview {
  const publicUser = toPublicUserAccount(user);
  const lease = clientLeases.get(user.deviceId) ?? null;
  const server = lease ? vpnServersById.get(lease.serverId) : undefined;
  const invite = user.inviteCode ? invitesByCode.get(user.inviteCode) : undefined;

  return {
    ...publicUser,
    invite: invite ? toPublicInvite(invite) : null,
    lease: lease
      ? {
          ...lease,
          serverName: server?.name,
        }
      : null,
    server: server ? toPublicServerStatus(server) : null,
  };
}

function listUsers(): PublicUserAccount[] {
  return [...usersByDeviceId.values()]
    .map(toPublicUserAccount)
    .sort((a, b) => Date.parse(b.lastLoginAt) - Date.parse(a.lastLoginAt));
}

function sanitizeOptionalText(value: string | undefined, maxLength: number): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed) {
    return undefined;
  }

  return trimmed.slice(0, maxLength);
}

function normalizeDomain(value: string | undefined): string | null {
  const withoutScheme = value
    ?.trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "");
  const host = withoutScheme?.split(/[/?#]/)[0]?.split(":")[0]?.replace(/^\*\./, "");
  if (!host || host.length > 253) {
    return null;
  }

  const labels = host.split(".");
  if (labels.length < 2) {
    return null;
  }

  const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  return labels.every((label) => labelPattern.test(label)) ? host : null;
}

function normalizeIpTarget(value: string | undefined): string | null {
  const trimmed = value?.trim().toLowerCase();
  if (!trimmed) {
    return null;
  }

  const withoutScheme = trimmed.replace(/^https?:\/\//, "");
  const firstSegment = withoutScheme.split(/[?#]/)[0]?.split("/").slice(0, 2).join("/");
  const cidrParts = firstSegment?.split("/");
  if (cidrParts?.length === 2) {
    const address = cidrParts[0].replace(/^\[/, "").replace(/\]$/, "");
    const ipVersion = isIP(address);
    const prefix = Number(cidrParts[1]);
    if (ipVersion === 4 && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      return `${address}/${prefix}`;
    }
    if (ipVersion === 6 && Number.isInteger(prefix) && prefix >= 0 && prefix <= 128) {
      return `${address}/${prefix}`;
    }
  }

  const rawHost = withoutScheme.split(/[/?#]/)[0] ?? "";
  const bracketedIpv6 = rawHost.match(/^\[([^\]]+)\](?::\d+)?$/);
  const unbracketedHost = bracketedIpv6?.[1] ?? rawHost;
  const host = isIP(unbracketedHost) ? unbracketedHost : unbracketedHost.split(":")[0];
  return host && isIP(host) ? host : null;
}

function normalizeBlacklistTarget(value: string | undefined): Pick<SiteBlacklistEntry, "kind" | "value"> | null {
  const ip = normalizeIpTarget(value);
  if (ip) {
    return { kind: "ip", value: ip };
  }

  const domain = normalizeDomain(value);
  return domain ? { kind: "domain", value: domain } : null;
}

function normalizeBlacklistEntry(entry: Partial<SiteBlacklistEntry> & { domain?: string }): SiteBlacklistEntry | null {
  const target = normalizeBlacklistTarget(entry.value ?? entry.domain);
  if (!target || !entry.addedAt) {
    return null;
  }

  return {
    ...target,
    addedAt: entry.addedAt,
    note: sanitizeOptionalText(entry.note, 160),
    addedBy: sanitizeOptionalText(entry.addedBy, 80),
  };
}

function readPositiveInteger(value: number | undefined, fallback: number, max: number): number {
  const normalizedFallback = Number.isFinite(fallback) ? Math.max(1, Math.min(Math.floor(fallback), max)) : 1;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return normalizedFallback;
  }

  return Math.max(1, Math.min(Math.floor(value), max));
}

function readInviteExpiresAt(
  expiresAt: string | undefined,
  expiresInHours: number | undefined
): { ok: true; expiresAt: Date } | { ok: false; message: string } {
  const now = Date.now();
  const maxExpiresAt = now + 1000 * 60 * 60 * 24 * 365;
  const trimmedExpiresAt = expiresAt?.trim();

  if (trimmedExpiresAt) {
    const parsedExpiresAt = Date.parse(trimmedExpiresAt);
    if (!Number.isFinite(parsedExpiresAt)) {
      return { ok: false, message: "expiresAt must be a valid date and time" };
    }

    if (parsedExpiresAt <= now) {
      return { ok: false, message: "expiresAt must be in the future" };
    }

    if (parsedExpiresAt > maxExpiresAt) {
      return { ok: false, message: "expiresAt must be within 1 year" };
    }

    return { ok: true, expiresAt: new Date(parsedExpiresAt) };
  }

  const hours = readPositiveInteger(expiresInHours, config.defaultInviteExpiresHours, 24 * 365);
  return { ok: true, expiresAt: new Date(now + hours * 60 * 60 * 1000) };
}

function validateInviteForLogin(
  inviteCode: string | undefined,
  email: string,
  options: { emailVerified?: boolean } = {}
): { ok: true; invite?: InviteRecord } | { ok: false; message: string } {
  const trimmedInviteCode = inviteCode?.trim();
  if (!trimmedInviteCode) {
    return { ok: false, message: "초대코드가 필요합니다" };
  }

  const legacyInviteCode = config.inviteCode.trim();
  if (legacyInviteCode && trimmedInviteCode === legacyInviteCode) {
    return { ok: true };
  }

  const invite = invitesByCode.get(trimmedInviteCode);
  if (!invite) {
    return { ok: false, message: "초대코드가 올바르지 않습니다" };
  }

  const status = getInviteStatus(invite);
  if (status !== "active") {
    return { ok: false, message: `초대코드 상태가 ${status} 입니다` };
  }

  if (invite.email && !options.emailVerified) {
    return { ok: false, message: "이메일 제한 초대는 Discord에서 이메일 인증이 완료된 계정만 사용할 수 있습니다" };
  }

  if (invite.email && invite.email !== email) {
    return { ok: false, message: "이 이메일에서는 사용할 수 없는 초대코드입니다" };
  }

  return { ok: true, invite };
}

function validateStoredInviteForAccount(
  inviteCode: string | undefined,
  email: string
): { ok: true } | { ok: false; message: string } {
  const trimmedInviteCode = inviteCode?.trim();
  if (!trimmedInviteCode) {
    return { ok: true };
  }

  const legacyInviteCode = config.inviteCode.trim();
  if (legacyInviteCode && trimmedInviteCode === legacyInviteCode) {
    return { ok: true };
  }

  const invite = invitesByCode.get(trimmedInviteCode);
  if (!invite) {
    return { ok: false, message: "등록된 초대코드가 삭제되었습니다" };
  }

  if (invite.revokedAt) {
    return { ok: false, message: "등록된 초대코드가 취소되었습니다" };
  }

  if (invite.email && invite.email !== email) {
    return { ok: false, message: "이 이메일에서는 사용할 수 없는 초대코드입니다" };
  }

  return { ok: true };
}

const validateInviteForSession = validateStoredInviteForAccount;

function markInviteUsed(invite: InviteRecord, email: string): void {
  invitesByCode.set(invite.code, {
    ...invite,
    uses: invite.uses + 1,
    lastUsedAt: new Date().toISOString(),
    lastUsedBy: email,
  });
}

function findUserByDiscordId(discordUserId: string | undefined): UserAccount | undefined {
  const normalizedDiscordUserId = discordUserId?.trim();
  if (!normalizedDiscordUserId) {
    return undefined;
  }

  return [...usersByDeviceId.values()].find((user) => user.discordUserId === normalizedDiscordUserId);
}

function findUnlinkedUserByEmail(email: string): UserAccount | undefined {
  return [...usersByDeviceId.values()].find((user) => !user.discordUserId && user.email === email);
}

function createVpnSessionForUser(user: UserAccount, now = Date.now()): {
  accessToken: string;
  expiresAt: string;
} {
  const ttlMs = readPositiveInteger(config.userSessionTtlHours, 24 * 30, 24 * 365) * 60 * 60 * 1000;
  const expiresAt = new Date(now + ttlMs).toISOString();
  const accessToken = createSessionToken(
    {
      deviceId: user.deviceId,
      email: user.email,
      name: user.name,
      iat: now,
      exp: now + ttlMs,
      ...(user.inviteCode ? { inviteCode: user.inviteCode } : {}),
      scope: "vpn",
    },
    config.authSecret
  );

  return { accessToken, expiresAt };
}

function createAppLoginTicket(userDeviceId: string): AppLoginTicket {
  const code = randomBytes(32).toString("base64url");
  const ticket: AppLoginTicket = {
    code,
    createdAt: new Date().toISOString(),
    expiresAt: Date.now() + 5 * 60 * 1000,
    userDeviceId,
  };
  appLoginTicketsByCode.set(code, ticket);
  return ticket;
}

function consumeAppLoginTicket(code: string): AppLoginTicket | null {
  const ticket = appLoginTicketsByCode.get(code);
  if (!ticket) {
    return null;
  }

  appLoginTicketsByCode.delete(code);
  if (ticket.expiresAt <= Date.now()) {
    return null;
  }

  return ticket;
}

function cleanupExpiredAppLoginTickets(): void {
  const now = Date.now();
  for (const [code, ticket] of appLoginTicketsByCode) {
    if (ticket.expiresAt <= now) {
      appLoginTicketsByCode.delete(code);
    }
  }
}

async function loadPersistedState(): Promise<void> {
  try {
    const raw = await readFile(stateFilePath, "utf8");
    const parsed = JSON.parse(raw) as GatewayState;
    gatewaySettings.enabled = typeof parsed.settings?.enabled === "boolean" ? parsed.settings.enabled : true;
    gatewaySettings.nodes = {};
    gatewaySettings.blacklist = [];
    for (const [key, setting] of Object.entries(parsed.settings?.nodes ?? {})) {
      if (typeof setting?.enabled !== "boolean") {
        continue;
      }

      gatewaySettings.nodes[key] = {
        enabled: setting.enabled,
        updatedAt: typeof setting.updatedAt === "string" ? setting.updatedAt : undefined,
        updatedBy: typeof setting.updatedBy === "string" ? setting.updatedBy : undefined,
      };
    }

    for (const entry of parsed.settings?.blacklist ?? []) {
      const normalized = normalizeBlacklistEntry(entry);
      if (normalized && !gatewaySettings.blacklist.some((item) => item.value === normalized.value)) {
        gatewaySettings.blacklist.push(normalized);
      }
    }

    for (const [deviceId, lease] of Object.entries(parsed.leases ?? {})) {
      // Leases of the former WireGuard network cannot be restored.
      if (lease?.clientAddress && isTunnelAddress(lease.clientAddress) && lease.peerPublicKey && lease.serverId) {
        clientLeases.set(deviceId, { ...lease, pending: false, expiresAt: Number(lease.expiresAt) || 0 });
      }
    }

    const rawInvites = parsed.invites ?? {};
    const inviteEntries = Array.isArray(rawInvites)
      ? rawInvites.map((invite) => [invite.code, invite] as const)
      : Object.entries(rawInvites);
    for (const [code, invite] of inviteEntries) {
      const normalized = normalizeInviteRecord(code, invite);
      if (normalized) {
        invitesByCode.set(normalized.code, normalized);
      }
    }

    const rawUsers = parsed.users ?? {};
    const userEntries = Array.isArray(rawUsers)
      ? rawUsers.map((user) => [user.deviceId, user] as const)
      : Object.entries(rawUsers);
    for (const [deviceId, user] of userEntries) {
      const normalized = normalizeUserRecord(deviceId, user);
      if (normalized) {
        usersByDeviceId.set(normalized.deviceId, normalized);
      }
    }
  } catch (error) {
    // Starting empty over an unreadable file would overwrite users and invites.
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      throw error;
    }
  }
}

async function savePersistedState(): Promise<void> {
  await withStateFile("state", async () => {
    await mkdir(path.dirname(stateFilePath), { recursive: true });
    const temporaryPath = `${stateFilePath}.tmp`;
    await writeFile(
      temporaryPath,
      JSON.stringify(
        {
          leases: Object.fromEntries(clientLeases),
          invites: Object.fromEntries(invitesByCode),
          users: Object.fromEntries(usersByDeviceId),
          settings: getGatewaySettings(),
        },
        null,
        2
      ),
      "utf8"
    );
    await rename(temporaryPath, stateFilePath);
  });
}

function readHeader(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

function readCookies(headers: IncomingHttpHeaders): Record<string, string> {
  const cookieHeader = readHeader(headers, "cookie");
  if (!cookieHeader) {
    return {};
  }

  return Object.fromEntries(
    cookieHeader
      .split(";")
      .map((cookie) => cookie.trim())
      .filter(Boolean)
      .map((cookie) => {
        const separatorIndex = cookie.indexOf("=");
        if (separatorIndex === -1) {
          return [cookie, ""];
        }

        const rawValue = cookie.slice(separatorIndex + 1);
        try {
          return [cookie.slice(0, separatorIndex), decodeURIComponent(rawValue)];
        } catch {
          return [cookie.slice(0, separatorIndex), rawValue];
        }
      })
  );
}

function buildCookie(
  name: string,
  value: string,
  options: { httpOnly?: boolean; maxAgeSeconds?: number; path?: string } = {}
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${options.path ?? "/"}`, "SameSite=Lax"];
  if (options.httpOnly ?? true) {
    parts.push("HttpOnly");
  }
  if (typeof options.maxAgeSeconds === "number") {
    parts.push(`Max-Age=${options.maxAgeSeconds}`);
  }
  if (config.publicBaseUrl.startsWith("https://")) {
    parts.push("Secure");
  }

  return parts.join("; ");
}

function clearCookie(name: string, path = "/"): string {
  return buildCookie(name, "", { maxAgeSeconds: 0, path });
}

function getRequestOrigin(headers: IncomingHttpHeaders): string | null {
  const origin = readHeader(headers, "origin")?.trim();
  if (origin) {
    return origin;
  }

  const referer = readHeader(headers, "referer")?.trim();
  if (!referer) {
    return null;
  }

  try {
    return new URL(referer).origin;
  } catch {
    return null;
  }
}

function isSameOriginAdminRequest(request: { headers: IncomingHttpHeaders }): boolean {
  const requestOrigin = getRequestOrigin(request.headers);
  if (!requestOrigin) {
    return true;
  }

  try {
    return requestOrigin === new URL(config.publicBaseUrl).origin;
  } catch {
    return true;
  }
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function readGatewayAuthHeaders(request: { headers: IncomingHttpHeaders }): {
  signature: string;
  timestamp: string;
} | null {
  const signature = readHeader(request.headers, "x-gateway-signature");
  const timestamp = readHeader(request.headers, "x-gateway-timestamp");
  if (!signature || !timestamp) {
    return null;
  }

  const parsed = Number(timestamp);
  if (!Number.isFinite(parsed)) {
    return null;
  }

  if (Math.abs(Date.now() - parsed) > 5 * 60 * 1000) {
    return null;
  }

  return { signature, timestamp };
}

function readPeerAuthHeaders(request: { headers: IncomingHttpHeaders }): {
  deviceId: string;
  signature: string;
  serverId: string;
  timestamp: string;
} | null {
  const deviceId = readHeader(request.headers, "x-gateway-device-id");
  const signature = readHeader(request.headers, "x-gateway-signature");
  const serverId = readHeader(request.headers, "x-gateway-server-id");
  const timestamp = readHeader(request.headers, "x-gateway-timestamp");
  if (!deviceId || !signature || !serverId || !timestamp) {
    return null;
  }

  const parsed = Number(timestamp);
  if (!Number.isFinite(parsed)) {
    return null;
  }

  if (Math.abs(Date.now() - parsed) > 5 * 60 * 1000) {
    return null;
  }

  return { deviceId, signature, serverId, timestamp };
}

function pickExistingServer(request: VpnServerRegisterRequest): VpnServerRecord | undefined {
  const ip = request.ip?.trim();
  const internalUdpPort = request.internalUdpPort;
  const httpPort = request.httpPort;
  if (!ip || typeof internalUdpPort !== "number" || typeof httpPort !== "number") {
    return undefined;
  }

  return [...vpnServersById.values()].find(
    (server) => server.ip === ip && server.internalUdpPort === internalUdpPort && server.httpPort === httpPort
  );
}

function upsertVpnServer(request: VpnServerRegisterRequest, wsKey: string): VpnServerRecord {
  const ip = request.ip?.trim() || "127.0.0.1";
  const internalUdpPort = Number(request.internalUdpPort ?? 0);
  const externalUdpPort = Number(request.externalUdpPort ?? request.internalUdpPort ?? 0);
  const httpPort = Number(request.httpPort ?? 0);
  const externalHttpPort = Number(request.externalHttpPort ?? request.httpPort ?? 0);
  const existing = pickExistingServer(request);
  const existingNames = new Set(
    [...vpnServersById.values()]
      .filter((server) => server.id !== existing?.id)
      .map((server) => server.name)
  );
  const name = normalizeName(request.name?.trim() || existing?.name || "VPN Server", existingNames);
  const nodeSettingsKey = buildNodeSettingsKey({ ip, internalUdpPort, externalUdpPort, httpPort, externalHttpPort });
  const id = existing?.id ?? stableServerId(nodeSettingsKey);
  const baseRecord: VpnServerRecord = {
    id,
    nodeSettingsKey,
    wsKey,
    socket: existing?.socket ?? null,
    name,
    ip,
    internalUdpPort,
    externalUdpPort,
    httpPort,
    externalHttpPort,
    managementUrl: buildManagementUrl(ip, externalHttpPort),
    endpoint: buildEndpoint(ip, externalUdpPort),
    enabled: readNodeEnabled(nodeSettingsKey, existing?.enabled ?? true),
    loadPercent: existing?.loadPercent ?? 0,
    online: existing?.online ?? false,
    publicKey: existing?.publicKey ?? "",
    protocol: existing?.protocol ?? "",
    lastSeenAt: existing?.lastSeenAt ?? null,
  };

  vpnServersById.set(id, baseRecord);
  vpnServerIdsByWsKey.set(wsKey, id);

  if (existing && existing.wsKey !== wsKey) {
    vpnServerIdsByWsKey.delete(existing.wsKey);
  }

  return baseRecord;
}

function mergeServerInfo(server: VpnServerRecord, update: VpnServerInfoPayload): VpnServerRecord {
  const nextIp = update.ip?.trim() || server.ip;
  const nextInternalUdpPort =
    typeof update.internalUdpPort === "number" ? update.internalUdpPort : server.internalUdpPort;
  const nextPublicUdpPort =
    typeof (update as VpnServerRegisterRequest).externalUdpPort === "number"
      ? (update as VpnServerRegisterRequest).externalUdpPort!
      : server.externalUdpPort;
  const nextHttpPort = typeof update.httpPort === "number" ? update.httpPort : server.httpPort;
  const nextPublicTcpPort =
    typeof (update as VpnServerRegisterRequest).externalHttpPort === "number"
      ? (update as VpnServerRegisterRequest).externalHttpPort!
      : server.externalHttpPort;
  const nextName = update.name?.trim() || server.name;
  const nextNodeSettingsKey = buildNodeSettingsKey({
    ip: nextIp,
    internalUdpPort: nextInternalUdpPort,
    externalUdpPort: nextPublicUdpPort,
    httpPort: nextHttpPort,
    externalHttpPort: nextPublicTcpPort,
  });
  const existingNames = new Set(
    [...vpnServersById.values()]
      .filter((candidate) => candidate.id !== server.id)
      .map((candidate) => candidate.name)
  );
  const normalizedName = normalizeName(nextName, existingNames);
  const merged: VpnServerRecord = {
    ...server,
    nodeSettingsKey: nextNodeSettingsKey,
    name: normalizedName,
    ip: nextIp,
    internalUdpPort: nextInternalUdpPort,
    externalUdpPort: nextPublicUdpPort,
    httpPort: nextHttpPort,
    externalHttpPort: nextPublicTcpPort,
    managementUrl: buildManagementUrl(nextIp, nextPublicTcpPort),
    endpoint: buildEndpoint(nextIp, nextPublicUdpPort),
    enabled: readNodeEnabled(nextNodeSettingsKey, server.enabled),
    loadPercent: typeof update.loadPercent === "number" ? update.loadPercent : server.loadPercent,
    online: typeof update.online === "boolean" ? update.online : true,
    publicKey: typeof update.publicKey === "string" ? update.publicKey : server.publicKey,
    protocol: typeof update.protocol === "string" ? update.protocol : server.protocol,
    lastSeenAt: new Date().toISOString(),
  };

  vpnServersById.set(server.id, merged);
  return merged;
}

function readInfoPayload(raw: string): VpnServerInfoPayload | null {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object") {
      return null;
    }

    if ("server" in parsed && parsed.server && typeof parsed.server === "object") {
      return parsed.server as VpnServerInfoPayload;
    }

    return parsed as VpnServerInfoPayload;
  } catch {
    return null;
  }
}

function rawDataToString(message: RawData): string {
  if (typeof message === "string") {
    return message;
  }

  if (Array.isArray(message)) {
    return Buffer.concat(message).toString("utf8");
  }

  return Buffer.isBuffer(message) ? message.toString("utf8") : Buffer.from(message).toString("utf8");
}

async function registerPeerOnServer(
  server: ServerStatus,
  deviceId: string,
  lease: ClientLease
): Promise<RegisterPeerResult> {
  const timestamp = Date.now().toString();
  const allowedIps = [lease.clientAddress];
  const userId = lease.email || deviceId;
  const gatewaySignature = createGatewayRequestSignature(config.gatewaySharedSecret, [
    timestamp,
    server.id,
    lease.peerPublicKey,
    deviceId,
    allowedIps.join(","),
    userId,
    String(lease.expiresAt),
  ]);

  const response = await fetch(`${server.managementUrl}/peers/register`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-gateway-timestamp": timestamp,
      "x-gateway-signature": gatewaySignature,
      "x-gateway-device-id": deviceId,
      "x-gateway-server-id": server.id,
    },
    body: JSON.stringify({
      publicKey: lease.peerPublicKey,
      allowedIps,
      serverId: server.id,
      deviceId,
      userId,
      expiresAt: lease.expiresAt,
    }),
    signal: AbortSignal.timeout(PEER_REQUEST_TIMEOUT_MS),
  });

  if (response.ok) {
    return { ok: true };
  }

  const responseBody = await response.text().catch(() => "");
  let message = `VPN server rejected peer registration with status ${response.status}`;
  try {
    const payload = JSON.parse(responseBody) as { message?: string };
    if (payload.message) {
      message = payload.message;
    }
  } catch {
    if (responseBody.trim()) {
      message = responseBody.trim().slice(0, 240);
    }
  }

  return {
    ok: false,
    message,
    responseBody: responseBody.slice(0, 1000),
    statusCode: response.status,
  };
}

/**
 * Asks the node to drop a peer. A failure is only logged: the peer no longer
 * has a lease, so reconciliation removes it when the node reports it again.
 */
async function removePeerFromServer(server: ServerStatus, deviceId: string, peerPublicKey: string): Promise<void> {
  const timestamp = Date.now().toString();
  const gatewaySignature = createGatewayRequestSignature(config.gatewaySharedSecret, [
    timestamp,
    server.id,
    peerPublicKey,
    deviceId,
  ]);

  try {
    const response = await fetch(`${server.managementUrl}/peers/${encodeURIComponent(peerPublicKey)}`, {
      method: "DELETE",
      headers: {
        "x-gateway-timestamp": timestamp,
        "x-gateway-signature": gatewaySignature,
        "x-gateway-device-id": deviceId,
        "x-gateway-server-id": server.id,
      },
      signal: AbortSignal.timeout(PEER_REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) {
      app.log.warn({ deviceId, serverId: server.id, statusCode: response.status }, "vpn server refused peer removal");
    }
  } catch (error) {
    app.log.warn({ deviceId, serverId: server.id, error }, "failed to contact vpn server for peer removal");
  }
}

/** Ends a device's lease. The caller must hold the device queue. */
async function releaseLease(deviceId: string): Promise<boolean> {
  const lease = clientLeases.get(deviceId);
  if (!lease) {
    return false;
  }

  clientLeases.delete(deviceId);
  await savePersistedState();
  const server = vpnServersById.get(lease.serverId);
  if (server) {
    await removePeerFromServer(server, deviceId, lease.peerPublicKey);
  }
  return true;
}

async function cleanupLeaseForDevice(deviceId: string): Promise<boolean> {
  return withDevice(deviceId, () => releaseLease(deviceId));
}

async function cleanupLeasesForInvite(inviteCode: string): Promise<number> {
  const deviceIds = [...clientLeases]
    .filter(([, lease]) => lease.inviteCode === inviteCode)
    .map(([deviceId]) => deviceId);
  const removed = await Promise.all(deviceIds.map(cleanupLeaseForDevice));
  return removed.filter(Boolean).length;
}

async function reconcilePeers(serverId: string, reported: VpnServerInfoUpdate["peers"]): Promise<void> {
  const server = vpnServersById.get(serverId);
  if (!server || !server.online || server.protocol !== TUNNEL_PROTOCOL || !Array.isArray(reported)) {
    return;
  }

  for (const [deviceId, lease] of clientLeases) {
    if (!lease.pending && lease.expiresAt * 1000 <= Date.now()) {
      await cleanupLeaseForDevice(deviceId);
    }
  }

  const plan = reconciler.plan(serverId, reported, clientLeases);
  for (const peer of plan.orphans) {
    await withDevice(peer.deviceId, async () => {
      const lease = clientLeases.get(peer.deviceId);
      if (lease?.serverId !== serverId || lease.peerPublicKey !== peer.publicKey) {
        app.log.info({ deviceId: peer.deviceId, serverId }, "removing peer without a lease");
        await removePeerFromServer(server, peer.deviceId, peer.publicKey);
      }
    });
  }
  for (const deviceId of plan.missing) {
    await withDevice(deviceId, async () => {
      const lease = clientLeases.get(deviceId);
      if (lease?.serverId !== serverId) {
        return;
      }
      app.log.info({ deviceId, serverId }, "restoring peer on vpn server");
      try {
        const result = await registerPeerOnServer(server, deviceId, lease);
        if (!result.ok) {
          app.log.warn({ deviceId, serverId, message: result.message }, "failed to restore peer");
        }
      } catch (error) {
        app.log.warn({ deviceId, serverId, error }, "failed to restore peer");
      }
    });
  }
}

function authenticateRequest(
  request: { headers: IncomingHttpHeaders },
  options: { validateInvite?: boolean } = {}
): AuthResult {
  const authHeader = readHeader(request.headers, "authorization");
  if (!authHeader?.startsWith("Bearer ")) {
    return { ok: false, message: "unauthorized" };
  }

  const token = authHeader.slice("Bearer ".length);
  const payload = verifySessionToken(token, config.authSecret);
  if (!payload) {
    return { ok: false, message: "unauthorized" };
  }

  const user = usersByDeviceId.get(payload.deviceId);
  if (!user) {
    return { ok: false, message: "user account is not registered" };
  }

  if (user.email !== payload.email) {
    return { ok: false, message: "user account does not match this session" };
  }

  if (!user.inviteCode) {
    return { ok: false, message: "invite code is not registered for this account" };
  }

  if (user.disabledAt) {
    return { ok: false, message: "user is disabled" };
  }

  if (options.validateInvite !== false) {
    const inviteValidation = validateInviteForSession(user.inviteCode, user.email);
    if (!inviteValidation.ok) {
      return inviteValidation;
    }
  }

  return {
    ok: true,
    auth: {
      email: user.email,
      deviceId: user.deviceId,
      inviteCode: user.inviteCode,
      expiresAt: Math.floor(payload.exp / 1000),
    },
  };
}

async function requireAuth(
  request: { headers: IncomingHttpHeaders },
  options: { validateInvite?: boolean } = {}
): Promise<GatewayAuthContext | null> {
  const result = authenticateRequest(request, options);
  return result.ok ? result.auth : null;
}

function isAllowedAdmin(discordUserId: string): boolean {
  return config.discordAdminUserIds.includes(discordUserId);
}

async function requireAdminAuth(request: { headers: IncomingHttpHeaders }): Promise<AdminAuthContext | null> {
  const cookies = readCookies(request.headers);
  const token = cookies[adminSessionCookieName];
  if (!token) {
    return null;
  }

  const payload = verifySessionToken(token, config.authSecret, "admin");
  if (!payload || !isAllowedAdmin(payload.deviceId)) {
    return null;
  }

  return {
    discordUserId: payload.deviceId,
    email: payload.email,
    name: payload.name ?? payload.email,
  };
}

async function requireAdminApi(
  request: { headers: IncomingHttpHeaders; method?: string },
  reply: FastifyReply
): Promise<AdminAuthContext | null> {
  const method = request.method?.toUpperCase() ?? "GET";
  if (!["GET", "HEAD", "OPTIONS"].includes(method) && !isSameOriginAdminRequest(request)) {
    reply.code(403);
    return null;
  }

  const admin = await requireAdminAuth(request);
  if (!admin) {
    reply.code(401);
    return null;
  }

  return admin;
}

async function exchangeDiscordCode(code: string, redirectUri = config.discordRedirectUri): Promise<string> {
  const body = new URLSearchParams({
    client_id: config.discordClientId,
    client_secret: config.discordClientSecret,
    code,
    grant_type: "authorization_code",
    redirect_uri: redirectUri,
  });

  const response = await fetch("https://discord.com/api/oauth2/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  const payload = (await response.json()) as DiscordTokenResponse;
  if (!response.ok || !payload.access_token) {
    const message = payload.error_description ?? payload.error ?? "Discord token exchange failed";
    throw new Error(message);
  }

  return payload.access_token;
}

async function fetchDiscordUser(accessToken: string): Promise<DiscordUserResponse> {
  const response = await fetch("https://discord.com/api/users/@me", {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  const payload = (await response.json()) as DiscordUserResponse;
  if (!response.ok || !payload.id) {
    throw new Error("Discord user lookup failed");
  }

  return payload;
}

function getServerById(serverId: string | undefined): VpnServerRecord | undefined {
  if (!serverId) {
    return undefined;
  }

  return vpnServersById.get(serverId);
}

/** Answers a server report. Every answer carries the current block list. */
function publishServerState(socket: WebSocket, server: VpnServerRecord): void {
  if (socket.readyState !== WebSocket.OPEN) {
    return;
  }

  socket.send(JSON.stringify({ ok: true, server: toPublicServerStatus(server), policy: getBlockPolicy() }));
}

function renderMessagePage(title: string, message: string): string {
  const safeTitle = escapeHtml(title);
  const safeMessage = escapeHtml(message);
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${safeTitle}</title>
  <style>
    :root { color-scheme: light; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f5f7fb; color: #172033; }
    main { width: min(460px, calc(100vw - 32px)); border: 1px solid #dbe2ee; border-radius: 8px; background: #fff; padding: 28px; box-shadow: 0 18px 50px rgb(27 43 75 / 10%); }
    h1 { margin: 0 0 12px; font-size: 24px; line-height: 1.2; }
    p { margin: 0 0 22px; color: #5c667a; line-height: 1.6; }
    a { display: inline-flex; min-height: 40px; align-items: center; border-radius: 8px; background: #165dff; color: #fff; text-decoration: none; padding: 0 16px; font-weight: 700; }
  </style>
</head>
<body>
  <main>
    <h1>${safeTitle}</h1>
    <p>${safeMessage}</p>
    <a href="/">홈으로</a>
  </main>
</body>
</html>`;
}

function getInviteStartError(inviteCode: string): string | null {
  const trimmedInviteCode = inviteCode.trim();
  if (!trimmedInviteCode) {
    return null;
  }

  const legacyInviteCode = config.inviteCode.trim();
  if (legacyInviteCode && trimmedInviteCode === legacyInviteCode) {
    return null;
  }

  const invite = invitesByCode.get(trimmedInviteCode);
  if (!invite) {
    return "초대코드를 찾을 수 없습니다.";
  }

  const status = getInviteStatus(invite);
  if (status !== "active") {
    return `초대코드 상태가 ${status} 입니다.`;
  }

  return null;
}

function renderHomePage(): string {
  const safeAppName = escapeHtml(config.appName);
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${safeAppName}</title>
  <style>
    :root {
      color-scheme: light;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --bg: #f3f6fa;
      --panel: #ffffff;
      --ink: #172033;
      --muted: #667287;
      --border: #d8e1ee;
      --blue: #165dff;
      --green: #18794e;
    }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; background: var(--bg); color: var(--ink); }
    header { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 20px 28px; border-bottom: 1px solid var(--border); background: #fff; }
    .brand { font-size: 20px; font-weight: 900; letter-spacing: 0; }
    nav { display: flex; gap: 10px; }
    main { width: min(1120px, 100%); margin: 0 auto; padding: 42px 24px 56px; display: grid; gap: 28px; }
    .hero { display: grid; grid-template-columns: minmax(0, 1.05fr) minmax(340px, 0.95fr); align-items: center; gap: 34px; min-height: calc(100vh - 190px); }
    .eyebrow { margin: 0 0 12px; color: var(--blue); font-size: 13px; font-weight: 900; text-transform: uppercase; letter-spacing: 0.08em; }
    h1 { margin: 0; font-size: clamp(38px, 6vw, 68px); line-height: 1.02; letter-spacing: 0; }
    h2 { margin: 0; font-size: 22px; line-height: 1.25; letter-spacing: 0; }
    p { margin: 0; color: var(--muted); font-size: 17px; line-height: 1.7; }
    .lead { margin-top: 18px; font-size: 18px; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 24px; }
    button, a.button { display: inline-grid; min-height: 46px; place-items: center; border: 0; border-radius: 8px; background: var(--blue); color: #fff; padding: 0 16px; font: inherit; font-weight: 800; text-decoration: none; cursor: pointer; }
    a.secondary { background: #e7edf6; color: #26364d; }
    .diagram { border: 1px solid var(--border); border-radius: 8px; background: var(--panel); padding: 22px; box-shadow: 0 18px 50px rgb(27 43 75 / 10%); }
    .flow { display: grid; gap: 12px; }
    .node { display: grid; grid-template-columns: 38px 1fr; gap: 12px; align-items: center; border: 1px solid #dce5f1; border-radius: 8px; padding: 14px; background: #f8fafc; }
    .node strong { display: block; margin-bottom: 2px; }
    .node span { color: var(--muted); font-size: 14px; line-height: 1.45; }
    .icon { width: 38px; height: 38px; display: grid; place-items: center; border-radius: 8px; background: #e8f0ff; color: var(--blue); font-weight: 900; }
    .connector { height: 20px; margin-left: 19px; border-left: 2px solid #cfd8e6; }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
    .feature { border: 1px solid var(--border); border-radius: 8px; background: var(--panel); padding: 18px; }
    .feature p { margin-top: 8px; font-size: 15px; }
    .start { display: grid; grid-template-columns: minmax(0, 1fr) minmax(320px, 0.9fr); gap: 18px; align-items: center; border: 1px solid var(--border); border-radius: 8px; background: var(--panel); padding: 22px; }
    form { display: grid; grid-template-columns: 1fr auto; gap: 10px; }
    input { min-height: 46px; border: 1px solid #cfd8e6; border-radius: 8px; padding: 0 12px; font: inherit; min-width: 0; }
    footer { padding: 0 24px 28px; color: var(--muted); text-align: center; font-size: 13px; }
    @media (max-width: 860px) {
      header { align-items: flex-start; flex-direction: column; }
      .hero, .start { grid-template-columns: 1fr; min-height: auto; }
      .grid { grid-template-columns: 1fr; }
    }
    @media (max-width: 620px) {
      form { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">${safeAppName}</div>
    <nav>
      <a class="button secondary" href="/login">사용자 로그인</a>
      <a class="button secondary" href="${config.clientProtocolScheme}://login">앱 열기</a>
    </nav>
  </header>
  <main>
    <section class="hero">
      <div>
        <p class="eyebrow">초대 기반 GSM VPN 게이트웨이</p>
        <h1>GSM VPN Gateway</h1>
        <p class="lead">관리자가 발급한 초대코드를 Discord 계정에 저장하고, 이후에는 브라우저 로그인과 앱 열기만으로 Windows 클라이언트에 안전한 VPN 세션을 전달합니다.</p>
        <div class="actions">
          <a class="button" href="/login">Discord로 로그인</a>
          <a class="button secondary" href="${config.clientProtocolScheme}://login">Windows 앱 열기</a>
        </div>
      </div>
      <div class="diagram" aria-label="GSM VPN 연결 흐름">
        <div class="flow">
          <div class="node"><div class="icon">1</div><div><strong>초대코드 발급</strong><span>관리자가 만료시간과 사용 횟수가 있는 초대코드를 발급합니다.</span></div></div>
          <div class="connector"></div>
          <div class="node"><div class="icon">2</div><div><strong>Discord 인증</strong><span>초대코드는 인증된 Discord 계정에 저장됩니다.</span></div></div>
          <div class="connector"></div>
          <div class="node"><div class="icon">3</div><div><strong>Windows 클라이언트</strong><span>브라우저가 앱 열기로 클라이언트에 로그인 세션을 전달합니다.</span></div></div>
          <div class="connector"></div>
          <div class="node"><div class="icon">4</div><div><strong>VPN 노드 연결</strong><span>게이트웨이가 온라인 VPN 서버에 피어를 등록합니다.</span></div></div>
        </div>
      </div>
    </section>

    <section class="grid">
      <div class="feature">
        <h2>Discord 계정 저장</h2>
        <p>초대코드는 처음 한 번만 입력합니다. 이후에는 Discord 로그인만으로 앱 세션을 다시 발급받습니다.</p>
      </div>
      <div class="feature">
        <h2>노드 관리</h2>
        <p>온라인 VPN 노드를 추적하고 전체 또는 노드별로 접속을 제어합니다.</p>
      </div>
      <div class="feature">
        <h2>정책 제어</h2>
        <p>초대 취소, 사용자 차단, 접속 해제, 사이트 블랙리스트 정책을 관리할 수 있습니다.</p>
      </div>
    </section>

    <section class="start">
      <div>
        <h2>처음 사용하는 계정인가요?</h2>
        <p>초대코드를 입력하고 Discord로 로그인하면 코드가 계정에 저장됩니다. 이미 등록된 계정은 코드 없이 로그인해도 되며, 앱에서는 코드를 직접 입력하지 않습니다.</p>
      </div>
      <form action="/auth/discord/start" method="get">
        <input name="inviteCode" autocomplete="off" placeholder="초대코드">
        <button type="submit">Discord로 계속</button>
      </form>
    </section>
  </main>
  <footer>Copyright © 2026 GSM VPN. All rights reserved.</footer>
</body>
</html>`;
}

function renderUserLoginPage(inviteCode = "", errorMessage = ""): string {
  const safeInviteCode = escapeHtml(inviteCode);
  const safeError = escapeHtml(errorMessage);
  const safeAppName = escapeHtml(config.appName);
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${safeAppName} Login</title>
  <style>
    :root { color-scheme: light; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f3f6fa; color: #172033; }
    main { width: min(460px, calc(100vw - 32px)); border: 1px solid #d8e1ee; border-radius: 8px; background: #fff; padding: 30px; box-shadow: 0 18px 50px rgb(27 43 75 / 10%); }
    h1 { margin: 0 0 10px; font-size: 26px; line-height: 1.2; letter-spacing: 0; }
    p { margin: 0 0 20px; color: #667287; line-height: 1.6; }
    label { display: grid; gap: 8px; color: #526075; font-size: 13px; font-weight: 800; }
    input { min-height: 44px; width: 100%; border: 1px solid #cfd8e6; border-radius: 8px; padding: 0 12px; color: #172033; font: inherit; }
    button { width: 100%; min-height: 44px; margin-top: 16px; border: 0; border-radius: 8px; background: #5865f2; color: #fff; font: inherit; font-weight: 800; cursor: pointer; }
    .error { margin: 0 0 14px; color: #c73535; font-weight: 700; }
    .muted { margin-top: 14px; font-size: 13px; }
  </style>
</head>
<body>
  <main>
    <h1>${safeAppName}</h1>
    <p>Discord로 로그인합니다. 초대코드가 계정에 등록되어 있으면 비워 두고 진행할 수 있습니다.</p>
    ${safeError ? `<p class="error">${safeError}</p>` : ""}
    <form action="/auth/discord/start" method="get">
      <label>초대코드
        <input name="inviteCode" value="${safeInviteCode}" autocomplete="off" placeholder="처음 로그인할 때만 입력">
      </label>
      <button type="submit">Discord로 로그인</button>
    </form>
    <p class="muted">로그인에 성공하면 브라우저에서 GSM VPN 앱 열기 창이 표시됩니다.</p>
  </main>
</body>
</html>`;
}

function buildClientLoginUrl(payload: {
  deviceId: string;
  email: string;
  inviteCode: string;
  loginCode: string;
}): string {
  const params = new URLSearchParams({
    deviceId: payload.deviceId,
    email: payload.email,
    gatewayUrl: config.publicBaseUrl,
    inviteCode: payload.inviteCode,
    loginCode: payload.loginCode,
  });
  return `${config.clientProtocolScheme}://login?${params.toString()}`;
}

function renderClientOpenPage(openUrl: string): string {
  const safeOpenUrl = escapeHtml(openUrl);
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>GSM VPN 앱 열기</title>
  <style>
    :root { color-scheme: light; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f3f6fa; color: #172033; }
    main { width: min(460px, calc(100vw - 32px)); border: 1px solid #d8e1ee; border-radius: 8px; background: #fff; padding: 30px; box-shadow: 0 18px 50px rgb(27 43 75 / 10%); }
    h1 { margin: 0 0 10px; font-size: 26px; line-height: 1.2; }
    p { margin: 0 0 20px; color: #667287; line-height: 1.6; }
    a { display: grid; min-height: 44px; place-items: center; border-radius: 8px; background: #165dff; color: #fff; text-decoration: none; font-weight: 800; }
  </style>
</head>
<body>
  <main>
    <h1>GSM VPN 앱 열기</h1>
    <p>Discord 로그인이 완료되었습니다. Windows 클라이언트를 열어 로그인을 마무리하세요.</p>
    <a id="open-client" href="${safeOpenUrl}">GSM VPN 앱 열기</a>
  </main>
  <script>
    setTimeout(() => {
      window.location.href = document.getElementById('open-client').href;
    }, 500);
  </script>
</body>
</html>`;
}

function renderInviteLandingPage(invite: PublicInvite | null, requestedCode: string): string {
  const status = invite?.status ?? "revoked";
  const title = invite && status === "active" ? "초대 링크" : "초대를 사용할 수 없음";
  const message =
    invite && status === "active"
      ? "이 초대코드로 Discord 로그인을 진행하세요."
      : "이 초대 링크는 잘못되었거나, 만료되었거나, 이미 사용되었거나, 취소되었습니다.";
  const code = invite?.code ?? requestedCode;

  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: light; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #eef3f8; color: #172033; }
    main { width: min(560px, calc(100vw - 32px)); border: 1px solid #d7dfeb; border-radius: 8px; background: #fff; padding: 30px; box-shadow: 0 18px 50px rgb(27 43 75 / 10%); }
    h1 { margin: 0 0 10px; font-size: 28px; line-height: 1.15; }
    p { margin: 0 0 18px; color: #5c667a; line-height: 1.6; }
    code { display: block; overflow-wrap: anywhere; border: 1px solid #cfd8e6; border-radius: 8px; background: #f8fafc; color: #0f172a; padding: 14px; font-size: 16px; }
    button { margin-top: 14px; min-height: 40px; border: 0; border-radius: 8px; background: #165dff; color: white; padding: 0 16px; font: inherit; font-weight: 700; cursor: pointer; }
    .muted { color: #6a7488; font-size: 14px; }
  </style>
</head>
<body>
  <main>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
    <code id="invite-code">${escapeHtml(code)}</code>
    ${
      invite && status === "active"
        ? `<form action="/auth/discord/start" method="get"><input type="hidden" name="inviteCode" value="${escapeHtml(code)}"><button type="submit">Discord로 로그인</button></form>
    <p class="muted">남은 사용 횟수: ${invite.remainingUses}. 만료 시간: ${escapeHtml(invite.expiresAt)}.</p>`
        : ""
    }
  </main>
</body>
</html>`;
}

function renderAdminPage(): string {
  const safeAppName = escapeHtml(config.appName);
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${safeAppName} 관리자</title>
  <style>
    :root {
      color-scheme: light;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --bg: #f3f6fa;
      --panel: #ffffff;
      --border: #d8e1ee;
      --ink: #172033;
      --muted: #667287;
      --blue: #165dff;
      --green: #18794e;
      --red: #c73535;
      --amber: #9a6700;
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--ink); }
    button, input, select { font: inherit; }
    fieldset { min-width: 0; margin: 0; padding: 0; border: 0; }
    button { min-height: 38px; border: 0; border-radius: 8px; background: var(--blue); color: #fff; padding: 0 14px; font-weight: 700; cursor: pointer; }
    button.secondary { background: #e7edf6; color: #26364d; }
    button.danger { background: #ffe6e6; color: var(--red); }
    button:disabled { cursor: not-allowed; opacity: 0.55; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 20px 28px; border-bottom: 1px solid var(--border); background: #fff; }
    h1 { margin: 0; font-size: 21px; line-height: 1.2; letter-spacing: 0; }
    main { width: min(1180px, 100%); margin: 0 auto; padding: 24px; display: grid; gap: 18px; }
    .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; color: var(--muted); }
    .panel { border: 1px solid var(--border); border-radius: 8px; background: var(--panel); }
    .panel-header { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 18px; border-bottom: 1px solid var(--border); }
    h2 { margin: 0; font-size: 17px; line-height: 1.3; letter-spacing: 0; }
    .invite-form { display: grid; grid-template-columns: minmax(170px, 1fr) minmax(190px, 1fr) 120px minmax(210px, 1fr) minmax(170px, 1fr) auto; gap: 12px; padding: 18px; align-items: end; }
    .compact-form { display: grid; grid-template-columns: minmax(220px, 1.2fr) minmax(170px, 1fr) auto; gap: 12px; padding: 18px; align-items: end; border-bottom: 1px solid var(--border); }
    label, .field { display: grid; gap: 6px; color: var(--muted); font-size: 13px; font-weight: 700; }
    input { min-height: 40px; width: 100%; border: 1px solid #cfd8e6; border-radius: 8px; padding: 0 11px; color: var(--ink); background: #fff; }
    input:disabled { background: #f3f6fa; color: #8a95a8; }
    .segments { display: grid; grid-template-columns: 1fr 1fr; gap: 4px; min-height: 40px; border: 1px solid #cfd8e6; border-radius: 8px; padding: 4px; background: #f8fafc; }
    .segments label { position: relative; display: grid; min-width: 0; gap: 0; font-size: 13px; }
    .segments input { position: absolute; opacity: 0; pointer-events: none; }
    .segments span { display: grid; min-height: 30px; place-items: center; border-radius: 6px; color: #526075; cursor: pointer; }
    .segments input:checked + span { background: #165dff; color: #fff; font-weight: 800; }
    .hidden-field { visibility: hidden; }
    table { width: 100%; border-collapse: collapse; table-layout: fixed; }
    th, td { padding: 13px 14px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }
    th { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0; background: #f8fafc; }
    td { font-size: 14px; }
    td.link-cell, td.code-cell { overflow-wrap: anywhere; }
    .status { display: inline-flex; align-items: center; min-height: 24px; border-radius: 999px; padding: 0 9px; font-size: 12px; font-weight: 800; }
    .active { background: #e5f6ee; color: var(--green); }
    .online { background: #e5f6ee; color: var(--green); }
    .offline { background: #eef2f7; color: #526075; }
    .expired, .used { background: #fff6d6; color: var(--amber); }
    .revoked { background: #ffe6e6; color: var(--red); }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; }
    .empty { padding: 28px; color: var(--muted); }
    .notice { min-height: 24px; color: var(--muted); font-size: 14px; }
    .summary { display: flex; flex-wrap: wrap; gap: 10px; padding: 18px; color: var(--muted); }
    .metric { min-height: 34px; display: inline-flex; align-items: center; gap: 7px; border: 1px solid var(--border); border-radius: 8px; padding: 0 11px; background: #f8fafc; font-size: 14px; }
    .metric strong { color: var(--ink); }
    .modal-backdrop { position: fixed; inset: 0; display: none; place-items: center; padding: 20px; background: rgb(15 23 42 / 48%); z-index: 20; }
    .modal-backdrop[aria-hidden="false"] { display: grid; }
    .modal { width: min(720px, 100%); max-height: min(760px, calc(100vh - 40px)); overflow: auto; border: 1px solid var(--border); border-radius: 8px; background: #fff; box-shadow: 0 24px 70px rgb(15 23 42 / 28%); }
    .modal-header { position: sticky; top: 0; display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 16px 18px; border-bottom: 1px solid var(--border); background: #fff; }
    .modal-title { display: grid; gap: 3px; min-width: 0; }
    .modal-title strong { font-size: 17px; }
    .modal-title span { overflow: hidden; color: var(--muted); font-size: 13px; text-overflow: ellipsis; white-space: nowrap; }
    .preview-grid { display: grid; gap: 14px; padding: 18px; }
    .preview-section { border: 1px solid var(--border); border-radius: 8px; padding: 14px; background: #f8fafc; }
    .preview-section h3 { margin: 0 0 10px; font-size: 14px; line-height: 1.3; }
    .preview-kv { display: grid; grid-template-columns: 132px minmax(0, 1fr); gap: 8px 12px; font-size: 14px; }
    .preview-kv dt { color: var(--muted); font-weight: 700; }
    .preview-kv dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
    .modal-actions { display: flex; flex-wrap: wrap; gap: 8px; padding: 0 18px 18px; }
    @media (max-width: 920px) {
      header { align-items: flex-start; flex-direction: column; }
      .invite-form, .compact-form { grid-template-columns: 1fr 1fr; }
      .invite-form button, .compact-form button { grid-column: 1 / -1; }
      .table-wrap { overflow-x: auto; }
      table { min-width: 900px; }
    }
    @media (max-width: 560px) {
      main { padding: 16px; }
      .invite-form, .compact-form { grid-template-columns: 1fr; }
      .preview-kv { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>${safeAppName} 관리자</h1>
      <div class="notice" id="admin-user">Discord 세션 불러오는 중...</div>
    </div>
    <div class="toolbar">
      <button type="button" class="secondary" id="refresh-button">새로고침</button>
      <button type="button" class="secondary" id="logout-button">로그아웃</button>
    </div>
  </header>
  <main>
    <section class="panel">
      <div class="panel-header">
        <h2>게이트웨이</h2>
        <div class="toolbar">
          <span class="status offline" id="gateway-status">불러오는 중</span>
          <button type="button" class="secondary" id="gateway-toggle-button">Toggle</button>
        </div>
      </div>
      <div class="summary" id="node-summary"></div>
    </section>
    <section class="panel">
      <div class="panel-header">
        <h2>사용자</h2>
        <div class="notice" id="user-status"></div>
      </div>
      <div class="table-wrap" id="user-list"></div>
    </section>
    <section class="panel">
      <div class="panel-header">
        <h2>초대 발급</h2>
        <div class="notice" id="form-status"></div>
      </div>
      <form id="invite-form" class="invite-form">
        <label>이메일 제한
          <input name="email" type="email" autocomplete="off" placeholder="선택">
        </label>
        <fieldset class="field">
          <legend>사용 방식</legend>
          <div class="segments">
            <label>
              <input type="radio" name="usageMode" value="single" checked>
              <span>1회성</span>
            </label>
            <label>
              <input type="radio" name="usageMode" value="multiple">
              <span>N회성</span>
            </label>
          </div>
        </fieldset>
        <label id="max-uses-field" class="hidden-field">최대 사용 횟수
          <input name="maxUses" type="number" min="2" max="1000" value="2" disabled>
        </label>
        <label>만료 시간
          <input name="expiresAt" type="datetime-local" required>
        </label>
        <label>메모
          <input name="note" type="text" maxlength="160" placeholder="선택">
        </label>
        <button type="submit">발급</button>
      </form>
    </section>
	    <section class="panel">
	      <div class="panel-header">
	        <h2>노드</h2>
	        <div class="notice" id="node-status"></div>
	      </div>
	      <div class="table-wrap" id="node-list"></div>
	    </section>
	    <section class="panel">
	      <div class="panel-header">
	        <h2>사이트 블랙리스트</h2>
	        <div class="notice" id="blacklist-status"></div>
	      </div>
	      <p>VPN 서버가 차단합니다. 도메인은 하위 도메인까지 차단되며, HTTP 접속에는 404를 보내고 HTTPS 접속은 끊습니다.</p>
	      <form id="blacklist-form" class="compact-form">
	        <label>도메인 또는 IP
	          <input name="target" type="text" autocomplete="off" placeholder="example.com or 203.0.113.10" required>
	        </label>
	        <label>메모
	          <input name="note" type="text" maxlength="160" placeholder="선택">
	        </label>
	        <button type="submit">추가</button>
	      </form>
	      <div class="table-wrap" id="blacklist-list"></div>
	    </section>
	    <section class="panel">
	      <div class="panel-header">
	        <h2>초대 목록</h2>
        <div class="notice" id="list-status"></div>
      </div>
      <div class="table-wrap" id="invite-list"></div>
    </section>
  </main>
  <div class="modal-backdrop" id="user-preview-modal" aria-hidden="true">
    <section class="modal" role="dialog" aria-modal="true" aria-labelledby="user-preview-title">
      <div class="modal-header">
        <div class="modal-title">
          <strong id="user-preview-title">사용자 미리보기</strong>
          <span id="user-preview-subtitle"></span>
        </div>
        <button type="button" class="secondary" id="user-preview-close">닫기</button>
      </div>
      <div class="preview-grid" id="user-preview-content"></div>
      <div class="modal-actions" id="user-preview-actions"></div>
    </section>
  </div>
  <script>
    const form = document.getElementById('invite-form');
    const formStatus = document.getElementById('form-status');
    const listStatus = document.getElementById('list-status');
    const inviteList = document.getElementById('invite-list');
    const adminUser = document.getElementById('admin-user');
    const gatewayStatus = document.getElementById('gateway-status');
    const gatewayToggleButton = document.getElementById('gateway-toggle-button');
	    const nodeSummary = document.getElementById('node-summary');
	    const nodeStatus = document.getElementById('node-status');
	    const nodeList = document.getElementById('node-list');
	    const userStatus = document.getElementById('user-status');
	    const userList = document.getElementById('user-list');
	    const userPreviewModal = document.getElementById('user-preview-modal');
	    const userPreviewTitle = document.getElementById('user-preview-title');
	    const userPreviewSubtitle = document.getElementById('user-preview-subtitle');
	    const userPreviewContent = document.getElementById('user-preview-content');
	    const userPreviewActions = document.getElementById('user-preview-actions');
	    const userPreviewClose = document.getElementById('user-preview-close');
	    const blacklistForm = document.getElementById('blacklist-form');
	    const blacklistStatus = document.getElementById('blacklist-status');
	    const blacklistList = document.getElementById('blacklist-list');
	    const defaultInviteExpiresHours = ${config.defaultInviteExpiresHours};
    const maxUsesField = document.getElementById('max-uses-field');
    const maxUsesInput = form.elements.maxUses;
    const expiresAtInput = form.elements.expiresAt;
    const usageModeInputs = Array.from(form.querySelectorAll('input[name="usageMode"]'));
    let gatewayEnabled = true;
    let selectedServerId = null;

    async function requestJson(path, options) {
      const requestOptions = Object.assign({}, options || {});
      const headers = new Headers(requestOptions.headers || {});
      if (requestOptions.body && !headers.has('content-type')) {
        headers.set('content-type', 'application/json');
      }
      requestOptions.headers = headers;
      const response = await fetch(path, requestOptions);
      if (response.status === 401) {
        window.location.assign('/admin/login');
        throw new Error('unauthorized');
      }
      const text = await response.text();
      const payload = text ? JSON.parse(text) : {};
      if (!response.ok) {
        throw new Error(payload.message || 'Request failed');
      }
      return payload;
    }

    function formatDate(value) {
      if (!value) return '';
      return new Intl.DateTimeFormat(undefined, {
        dateStyle: 'medium',
        timeStyle: 'short'
      }).format(new Date(value));
    }

    function cell(text, className) {
      const td = document.createElement('td');
      if (className) td.className = className;
      td.textContent = text || '';
      return td;
    }

    function statusLabel(value) {
      return ({ active: '활성', expired: '만료', used: '사용됨', revoked: '취소됨' })[value] || value || '';
    }

    function previewSection(title, rows) {
      const section = document.createElement('section');
      section.className = 'preview-section';
      const heading = document.createElement('h3');
      heading.textContent = title;
      const list = document.createElement('dl');
      list.className = 'preview-kv';
      rows.forEach(([label, value]) => {
        const dt = document.createElement('dt');
        dt.textContent = label;
        const dd = document.createElement('dd');
        dd.textContent = value || '-';
        list.append(dt, dd);
      });
      section.append(heading, list);
      return section;
    }

    function openUserPreviewShell(title, subtitle) {
      userPreviewTitle.textContent = title;
      userPreviewSubtitle.textContent = subtitle || '';
      userPreviewContent.textContent = '';
      userPreviewActions.textContent = '';
      userPreviewModal.setAttribute('aria-hidden', 'false');
    }

    function closeUserPreview() {
      userPreviewModal.setAttribute('aria-hidden', 'true');
      userPreviewContent.textContent = '';
      userPreviewActions.textContent = '';
    }

    function renderUserPreview(user) {
      openUserPreviewShell(user.name || user.email || '사용자 미리보기', user.email || user.deviceId);
      const invite = user.invite;
      const lease = user.lease;
      const server = user.server;
      userPreviewContent.append(
        previewSection('계정', [
          ['상태', user.disabledAt ? '비활성' : '활성'],
          ['이름', user.name],
          ['이메일', user.email],
          ['Discord ID', user.discordUserId],
          ['Device ID', user.deviceId],
          ['생성일', formatDate(user.createdAt)],
          ['마지막 로그인', formatDate(user.lastLoginAt)],
          ['비활성화 시간', formatDate(user.disabledAt)],
          ['비활성화 관리자', user.disabledBy],
        ]),
        previewSection('초대코드', [
          ['등록 여부', user.inviteCode ? '등록됨' : '없음'],
          ['코드', user.inviteCode],
          ['상태', invite ? statusLabel(invite.status) : user.inviteCode ? '초대 기록 없음' : '없음'],
          ['사용 횟수', invite ? String(invite.uses) + ' / ' + String(invite.maxUses) : ''],
          ['남은 횟수', invite ? String(invite.remainingUses) : ''],
          ['만료 시간', invite ? formatDate(invite.expiresAt) : ''],
          ['마지막 사용', invite ? formatDate(invite.lastUsedAt) : ''],
          ['메모', invite ? invite.note : ''],
        ]),
        previewSection('VPN 연결', [
          ['상태', user.connected ? '연결됨' : '연결 안 됨'],
          ['클라이언트 주소', user.clientAddress],
          ['서버 ID', user.serverId],
          ['서버 이름', server ? server.name : lease ? lease.serverName : ''],
          ['엔드포인트', server ? server.endpoint : ''],
          ['관리 주소', server ? server.managementUrl : ''],
          ['피어 공개키', lease ? lease.peerPublicKey : ''],
        ])
      );

      if (user.connected) {
        const disconnect = document.createElement('button');
        disconnect.type = 'button';
        disconnect.className = 'secondary';
        disconnect.textContent = '연결 해제';
        disconnect.addEventListener('click', async () => {
          disconnect.disabled = true;
          try {
            await requestJson('/admin/api/users/' + encodeURIComponent(user.deviceId) + '/disconnect', { method: 'POST' });
            await Promise.all([loadUsers(), openUserPreview(user.deviceId)]);
          } finally {
            disconnect.disabled = false;
          }
        });
        userPreviewActions.append(disconnect);
      }

      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.className = user.disabledAt ? 'secondary' : 'danger';
      toggle.textContent = user.disabledAt ? '활성화' : '비활성화';
      toggle.addEventListener('click', async () => {
        toggle.disabled = true;
        try {
          await requestJson('/admin/api/users/' + encodeURIComponent(user.deviceId) + '/settings', {
            method: 'POST',
            body: JSON.stringify({ disabled: !user.disabledAt })
          });
          await Promise.all([loadUsers(), openUserPreview(user.deviceId)]);
        } finally {
          toggle.disabled = false;
        }
      });
      userPreviewActions.append(toggle);
    }

    async function openUserPreview(deviceId) {
      openUserPreviewShell('사용자 미리보기', '불러오는 중...');
      const loading = document.createElement('div');
      loading.className = 'empty';
      loading.textContent = '불러오는 중...';
      userPreviewContent.append(loading);
      try {
        const payload = await requestJson('/admin/api/users/' + encodeURIComponent(deviceId));
        renderUserPreview(payload.user);
      } catch (error) {
        userPreviewContent.textContent = '';
        const failed = document.createElement('div');
        failed.className = 'empty';
        failed.textContent = error.message || '사용자 정보를 불러오지 못했습니다.';
        userPreviewContent.append(failed);
      }
    }

    function copyButton(text) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'secondary';
      button.textContent = '복사';
      button.addEventListener('click', async () => {
        await navigator.clipboard.writeText(text);
        button.textContent = '복사됨';
        setTimeout(() => { button.textContent = '복사'; }, 1100);
      });
      return button;
    }

    function toDateTimeLocalValue(date) {
      const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
      return local.toISOString().slice(0, 16);
    }

    function metric(label, value) {
      const item = document.createElement('div');
      item.className = 'metric';
      const labelNode = document.createElement('span');
      labelNode.textContent = label;
      const valueNode = document.createElement('strong');
      valueNode.textContent = value;
      item.append(labelNode, valueNode);
      return item;
    }

    function renderGatewayState() {
      gatewayStatus.className = 'status ' + (gatewayEnabled ? 'active' : 'revoked');
      gatewayStatus.textContent = gatewayEnabled ? '켜짐' : '꺼짐';
      gatewayToggleButton.className = gatewayEnabled ? 'danger' : 'secondary';
      gatewayToggleButton.textContent = gatewayEnabled ? '끄기' : '켜기';
    }

    function renderNodeSummary(payload) {
      selectedServerId = payload.selectedServerId || null;
      const selectedServer = payload.servers.find((server) => server.id === selectedServerId);
      nodeSummary.textContent = '';
      nodeSummary.append(
        metric('전체', String(payload.totalCount)),
        metric('온라인', String(payload.onlineCount)),
        metric('사용 가능', String(payload.usableCount)),
        metric('비활성', String(payload.disabledCount)),
        metric('선택 노드', selectedServer ? selectedServer.name : '없음')
      );
    }

    function renderNodes(servers) {
      nodeList.textContent = '';
      if (!servers.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = '등록된 VPN 노드가 없습니다.';
        nodeList.append(empty);
        return;
      }

      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const headerRow = document.createElement('tr');
      ['전원', '상태', '사용 가능', '이름', '엔드포인트', '관리 주소', '부하', '마지막 확인', '작업'].forEach((label) => {
        const th = document.createElement('th');
        th.textContent = label;
        headerRow.append(th);
      });
      thead.append(headerRow);
      table.append(thead);

      const tbody = document.createElement('tbody');
      servers.forEach((server) => {
        const row = document.createElement('tr');

        const powerCell = document.createElement('td');
        const powerBadge = document.createElement('span');
        powerBadge.className = 'status ' + (server.enabled ? 'active' : 'revoked');
        powerBadge.textContent = server.enabled ? '활성' : '비활성';
        powerCell.append(powerBadge);
        row.append(powerCell);

        const statusCell = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'status ' + (server.online ? 'online' : 'offline');
        badge.textContent = server.online ? '온라인' : '오프라인';
        statusCell.append(badge);
        row.append(statusCell);

        const usableCell = document.createElement('td');
        const usableBadge = document.createElement('span');
        const usable = server.enabled && server.online && Boolean(server.publicKey);
        usableBadge.className = 'status ' + (usable ? 'active' : 'offline');
        usableBadge.textContent = usable ? '가능' : '준비 안 됨';
        usableCell.append(usableBadge);
        row.append(usableCell);

        row.append(cell(server.name + (server.id === selectedServerId ? ' *' : ''), ''));
        row.append(cell(server.endpoint, 'link-cell'));
        row.append(cell(server.managementUrl, 'link-cell'));
        row.append(cell(String(Math.round(Number(server.loadPercent || 0))) + '%', ''));
        row.append(cell(formatDate(server.lastSeenAt), ''));

        const actionsCell = document.createElement('td');
        const actions = document.createElement('div');
        actions.className = 'actions';
        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = server.enabled ? 'danger' : 'secondary';
        toggle.textContent = server.enabled ? '끄기' : '켜기';
        toggle.addEventListener('click', async () => {
          toggle.disabled = true;
          try {
            await requestJson('/admin/api/nodes/' + encodeURIComponent(server.id) + '/settings', {
              method: 'POST',
              body: JSON.stringify({ enabled: !server.enabled })
            });
            await loadNodes();
          } finally {
            toggle.disabled = false;
          }
        });
        actions.append(toggle);
        actionsCell.append(actions);
        row.append(actionsCell);
        tbody.append(row);
      });
      table.append(tbody);
      nodeList.append(table);
    }

    function renderUsers(users) {
      userList.textContent = '';
      if (!users.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = '아직 로그인한 사용자가 없습니다.';
        userList.append(empty);
        return;
      }

      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const headerRow = document.createElement('tr');
      ['상태', '이름', '이메일', 'Discord', '초대코드', 'VPN', '마지막 로그인', '작업'].forEach((label) => {
        const th = document.createElement('th');
        th.textContent = label;
        headerRow.append(th);
      });
      thead.append(headerRow);
      table.append(thead);

      const tbody = document.createElement('tbody');
      users.forEach((user) => {
        const row = document.createElement('tr');

        const statusCell = document.createElement('td');
        const statusBadge = document.createElement('span');
        statusBadge.className = 'status ' + (user.disabledAt ? 'revoked' : 'active');
        statusBadge.textContent = user.disabledAt ? '비활성' : '활성';
        statusCell.append(statusBadge);
        row.append(statusCell);

        row.append(cell(user.name || '', ''));
        row.append(cell(user.email || '', 'link-cell'));
        row.append(cell(user.discordUserId || '', 'link-cell'));
        row.append(cell(user.inviteCode || '', 'code-cell'));
        row.append(cell(user.connected ? (user.clientAddress || '연결됨') : '연결 안 됨', ''));
        row.append(cell(formatDate(user.lastLoginAt), ''));

        const actionsCell = document.createElement('td');
        const actions = document.createElement('div');
        actions.className = 'actions';

        const preview = document.createElement('button');
        preview.type = 'button';
        preview.className = 'secondary';
        preview.textContent = '미리보기';
        preview.addEventListener('click', async () => {
          await openUserPreview(user.deviceId);
        });
        actions.append(preview);

        if (user.connected) {
          const disconnect = document.createElement('button');
          disconnect.type = 'button';
          disconnect.className = 'secondary';
          disconnect.textContent = '연결 해제';
          disconnect.addEventListener('click', async () => {
            disconnect.disabled = true;
            try {
              await requestJson('/admin/api/users/' + encodeURIComponent(user.deviceId) + '/disconnect', { method: 'POST' });
              await loadUsers();
            } finally {
              disconnect.disabled = false;
            }
          });
          actions.append(disconnect);
        }

        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = user.disabledAt ? 'secondary' : 'danger';
        toggle.textContent = user.disabledAt ? '활성화' : '비활성화';
        toggle.addEventListener('click', async () => {
          toggle.disabled = true;
          try {
            await requestJson('/admin/api/users/' + encodeURIComponent(user.deviceId) + '/settings', {
              method: 'POST',
              body: JSON.stringify({ disabled: !user.disabledAt })
            });
            await loadUsers();
          } finally {
            toggle.disabled = false;
          }
        });
        actions.append(toggle);

        actionsCell.append(actions);
        row.append(actionsCell);
        tbody.append(row);
      });
      table.append(tbody);
      userList.append(table);
    }

    function syncUsageMode() {
      const mode = form.elements.usageMode.value;
      const multiple = mode === 'multiple';
      maxUsesInput.disabled = !multiple;
      maxUsesField.classList.toggle('hidden-field', !multiple);
      if (!multiple) {
        maxUsesInput.value = '1';
      } else if (Number(maxUsesInput.value) < 2) {
        maxUsesInput.value = '2';
      }
    }

    function resetFormDefaults() {
      form.reset();
      form.elements.usageMode.value = 'single';
      maxUsesInput.value = '1';
      expiresAtInput.value = toDateTimeLocalValue(new Date(Date.now() + defaultInviteExpiresHours * 60 * 60 * 1000));
      expiresAtInput.min = toDateTimeLocalValue(new Date(Date.now() + 60 * 1000));
      syncUsageMode();
    }

	    function renderInvites(invites) {
      inviteList.textContent = '';
      if (!invites.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = '발급된 초대가 없습니다.';
        inviteList.append(empty);
        return;
      }

      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const headerRow = document.createElement('tr');
      ['상태', '초대 링크', '이메일', '사용 횟수', '만료', '메모', '작업'].forEach((label) => {
        const th = document.createElement('th');
        th.textContent = label;
        headerRow.append(th);
      });
      thead.append(headerRow);
      table.append(thead);

      const tbody = document.createElement('tbody');
      invites.forEach((invite) => {
        const row = document.createElement('tr');

        const statusCell = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'status ' + invite.status;
        badge.textContent = ({ active: '활성', expired: '만료', used: '사용됨', revoked: '취소됨' })[invite.status] || invite.status;
        statusCell.append(badge);
        row.append(statusCell);

        row.append(cell(invite.inviteLink, 'link-cell'));
        row.append(cell(invite.email || '', ''));
        row.append(cell(String(invite.uses) + ' / ' + String(invite.maxUses), ''));
        row.append(cell(formatDate(invite.expiresAt), ''));
        row.append(cell(invite.note || '', ''));

        const actionsCell = document.createElement('td');
        const actions = document.createElement('div');
        actions.className = 'actions';
        actions.append(copyButton(invite.inviteLink));
        if (invite.status !== 'revoked') {
          const revoke = document.createElement('button');
          revoke.type = 'button';
          revoke.className = 'danger';
          revoke.textContent = '취소';
          revoke.addEventListener('click', async () => {
            revoke.disabled = true;
            try {
              await requestJson('/admin/api/invites/' + encodeURIComponent(invite.code) + '/revoke', { method: 'POST' });
              await loadInvites();
            } finally {
              revoke.disabled = false;
            }
          });
          actions.append(revoke);
        }
        actionsCell.append(actions);
        row.append(actionsCell);
        tbody.append(row);
      });
      table.append(tbody);
	      inviteList.append(table);
	    }

	    function renderBlacklist(entries) {
	      blacklistList.textContent = '';
	      if (!entries.length) {
	        const empty = document.createElement('div');
	        empty.className = 'empty';
	        empty.textContent = '차단된 대상이 없습니다.';
	        blacklistList.append(empty);
	        return;
	      }

	      const table = document.createElement('table');
	      const thead = document.createElement('thead');
	      const headerRow = document.createElement('tr');
	      ['종류', '대상', '메모', '추가일', '작업'].forEach((label) => {
	        const th = document.createElement('th');
	        th.textContent = label;
	        headerRow.append(th);
	      });
	      thead.append(headerRow);
	      table.append(thead);

	      const tbody = document.createElement('tbody');
	      entries.forEach((entry) => {
	        const row = document.createElement('tr');
	        row.append(cell(entry.kind, ''));
	        row.append(cell(entry.value, 'link-cell'));
	        row.append(cell(entry.note || '', ''));
	        row.append(cell(formatDate(entry.addedAt), ''));

	        const actionsCell = document.createElement('td');
	        const actions = document.createElement('div');
	        actions.className = 'actions';
	        const remove = document.createElement('button');
	        remove.type = 'button';
	        remove.className = 'danger';
	        remove.textContent = '삭제';
	        remove.addEventListener('click', async () => {
	          remove.disabled = true;
	          try {
	            await requestJson('/admin/api/blacklist', {
	              method: 'DELETE',
	              body: JSON.stringify({ target: entry.value })
	            });
	            await loadBlacklist();
	          } finally {
	            remove.disabled = false;
	          }
	        });
	        actions.append(remove);
	        actionsCell.append(actions);
	        row.append(actionsCell);
	        tbody.append(row);
	      });
	      table.append(tbody);
	      blacklistList.append(table);
	    }

    async function loadInvites() {
      listStatus.textContent = '불러오는 중...';
      const payload = await requestJson('/admin/api/invites');
      renderInvites(payload.invites);
      listStatus.textContent = '총 ' + String(payload.invites.length) + '개';
    }

    async function loadSettings() {
      const payload = await requestJson('/admin/api/settings');
      gatewayEnabled = Boolean(payload.settings.enabled);
      renderGatewayState();
    }

	    async function loadNodes() {
	      nodeStatus.textContent = '불러오는 중...';
	      const payload = await requestJson('/admin/api/nodes');
	      renderNodeSummary(payload);
	      renderNodes(payload.servers);
	      nodeStatus.textContent = '사용 가능 ' + String(payload.usableCount) + '개 / 온라인 ' + String(payload.onlineCount) + '개';
	    }

	    async function loadUsers() {
	      userStatus.textContent = '불러오는 중...';
	      const payload = await requestJson('/admin/api/users');
	      renderUsers(payload.users);
	      userStatus.textContent = '총 ' + String(payload.users.length) + '명';
	    }

	    async function loadBlacklist() {
	      blacklistStatus.textContent = '불러오는 중...';
	      const payload = await requestJson('/admin/api/blacklist');
	      renderBlacklist(payload.blacklist);
	      blacklistStatus.textContent = '차단 ' + String(payload.blacklist.length) + '개';
	    }

    async function loadMe() {
      const payload = await requestJson('/admin/api/me');
      adminUser.textContent = payload.user.name + ' (' + payload.user.discordUserId + ')';
    }

	    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      formStatus.textContent = '발급 중...';
      const data = new FormData(form);
      const usageMode = String(data.get('usageMode') || 'single');
      const payload = {
        email: String(data.get('email') || ''),
        maxUses: usageMode === 'multiple' ? Number(data.get('maxUses') || 2) : 1,
        expiresAt: String(data.get('expiresAt') || ''),
        note: String(data.get('note') || '')
      };
      const result = await requestJson('/admin/api/invites', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      await navigator.clipboard.writeText(result.invite.inviteLink);
      formStatus.textContent = '발급하고 복사했습니다';
      resetFormDefaults();
	      await loadInvites();
	    });

	    blacklistForm.addEventListener('submit', async (event) => {
	      event.preventDefault();
	      blacklistStatus.textContent = '추가 중...';
	      const data = new FormData(blacklistForm);
	      await requestJson('/admin/api/blacklist', {
	        method: 'POST',
	        body: JSON.stringify({
	          target: String(data.get('target') || ''),
	          note: String(data.get('note') || '')
	        })
	      });
	      blacklistForm.reset();
	      await loadBlacklist();
	    });

    usageModeInputs.forEach((input) => input.addEventListener('change', syncUsageMode));
    gatewayToggleButton.addEventListener('click', async () => {
      gatewayToggleButton.disabled = true;
      try {
        const payload = await requestJson('/admin/api/settings', {
          method: 'POST',
          body: JSON.stringify({ enabled: !gatewayEnabled })
        });
        gatewayEnabled = Boolean(payload.settings.enabled);
        renderGatewayState();
      } finally {
        gatewayToggleButton.disabled = false;
      }
    });
	    document.getElementById('refresh-button').addEventListener('click', async () => {
	      await Promise.all([loadSettings(), loadNodes(), loadUsers(), loadBlacklist(), loadInvites()]);
	    });
    document.getElementById('logout-button').addEventListener('click', async () => {
      await fetch('/admin/logout', { method: 'POST' });
      window.location.assign('/admin/login');
    });
    userPreviewClose.addEventListener('click', closeUserPreview);
    userPreviewModal.addEventListener('click', (event) => {
      if (event.target === userPreviewModal) {
        closeUserPreview();
      }
    });
    window.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && userPreviewModal.getAttribute('aria-hidden') === 'false') {
        closeUserPreview();
      }
    });

	    resetFormDefaults();
	    renderGatewayState();
	    Promise.all([loadMe(), loadSettings(), loadNodes(), loadUsers(), loadBlacklist(), loadInvites()]).catch((error) => {
	      formStatus.textContent = error.message;
	      listStatus.textContent = error.message;
	      nodeStatus.textContent = error.message;
	      userStatus.textContent = error.message;
	      blacklistStatus.textContent = error.message;
	    });
  </script>
</body>
</html>`;
}

app.register(websocket);

app.addHook("onRequest", async (_request, reply) => {
  for (const [name, value] of Object.entries(securityHeaders)) {
    reply.header(name, value);
  }

  if (config.publicBaseUrl.startsWith("https://")) {
    reply.header("strict-transport-security", "max-age=31536000; includeSubDomains");
  }
});

app.get("/health", async (): Promise<{ ok: true; app: string }> => {
  return {
    ok: true,
    app: config.appName,
  };
});

app.get("/", async (_request, reply) => {
  return reply.type("text/html").send(renderHomePage());
});

app.get<{ Querystring: { invite?: string; inviteCode?: string; code?: string } }>("/login", async (request, reply) => {
  const inviteCode = (request.query.inviteCode ?? request.query.invite ?? request.query.code ?? "").trim();
  return reply.type("text/html").send(renderUserLoginPage(inviteCode));
});

app.get<{ Querystring: { code?: string; invite?: string; inviteCode?: string } }>("/auth/discord/start", async (request, reply) => {
  if (!gatewaySettings.enabled) {
    reply.code(503);
    return reply.type("text/html").send(renderMessagePage("게이트웨이가 꺼져 있습니다", "잠시 후 다시 시도해 주세요."));
  }

  if (!config.discordClientId || !config.discordClientSecret) {
    reply.code(500);
    return reply
      .type("text/html")
      .send(renderMessagePage("Discord 로그인이 설정되지 않았습니다", "DISCORD_CLIENT_ID와 DISCORD_CLIENT_SECRET을 설정해 주세요."));
  }

  const inviteCode = (request.query.inviteCode ?? request.query.invite ?? request.query.code ?? "").trim();
  const inviteError = getInviteStartError(inviteCode);
  if (inviteError) {
    reply.code(400);
    return reply.type("text/html").send(renderUserLoginPage(inviteCode, inviteError));
  }

  const state = randomBytes(24).toString("base64url");
  const params = new URLSearchParams({
    client_id: config.discordClientId,
    redirect_uri: config.discordUserRedirectUri,
    response_type: "code",
    scope: "identify email",
    state,
  });

  reply.header("set-cookie", [
    buildCookie(userOAuthStateCookieName, state, {
      maxAgeSeconds: 10 * 60,
      path: "/auth",
    }),
    buildCookie(userInviteCookieName, inviteCode, {
      maxAgeSeconds: 10 * 60,
      path: "/auth",
    }),
  ]);
  return reply.redirect(`https://discord.com/oauth2/authorize?${params.toString()}`);
});

app.get<{
  Querystring: { code?: string; error?: string; error_description?: string; state?: string };
}>("/auth/discord/callback", async (request, reply) => {
  const cookies = readCookies(request.headers);
  const expectedState = cookies[userOAuthStateCookieName];
  const inviteCode = cookies[userInviteCookieName]?.trim() ?? "";
  const receivedState = request.query.state?.trim();

  if (request.query.error) {
    reply.code(401);
    return reply
      .type("text/html")
      .send(renderMessagePage("Discord 로그인 실패", request.query.error_description ?? request.query.error));
  }

  if (!request.query.code || !expectedState || !receivedState || expectedState !== receivedState) {
    reply.code(400);
    return reply.type("text/html").send(renderMessagePage("로그인 상태가 올바르지 않습니다", "Discord 로그인을 다시 시도해 주세요."));
  }

  try {
    const accessToken = await exchangeDiscordCode(request.query.code, config.discordUserRedirectUri);
    const discordUser = await fetchDiscordUser(accessToken);
    const verifiedDiscordEmail = discordUser.verified === true ? discordUser.email?.trim().toLowerCase() : undefined;
    const email = verifiedDiscordEmail || `${discordUser.id}@discord.local`;
    const now = Date.now();
    const name = discordUser.global_name?.trim() || discordUser.username?.trim() || email;
    const existingUser = findUserByDiscordId(discordUser.id) ?? findUnlinkedUserByEmail(email);
    let user: UserAccount;

    if (existingUser) {
      if (existingUser.disabledAt) {
        reply.code(403);
        return reply.type("text/html").send(renderMessagePage("계정이 비활성화되었습니다", "관리자에게 문의해 주세요."));
      }

      if (inviteCode && existingUser.inviteCode && existingUser.inviteCode !== inviteCode) {
        reply.code(409);
        return reply
          .type("text/html")
          .send(renderUserLoginPage("", "이미 다른 초대코드가 이 Discord 계정에 등록되어 있습니다."));
      }

      if (inviteCode && !existingUser.inviteCode) {
        const inviteValidation = validateInviteForLogin(inviteCode, email, { emailVerified: Boolean(verifiedDiscordEmail) });
        if (!inviteValidation.ok) {
          reply.code(401);
          return reply.type("text/html").send(renderUserLoginPage(inviteCode, inviteValidation.message));
        }
        if (inviteValidation.invite) {
          markInviteUsed(inviteValidation.invite, email);
        }
      }

      const nextInviteCode = existingUser.inviteCode ?? inviteCode;
      if (!nextInviteCode) {
        reply.code(401);
        return reply
          .type("text/html")
          .send(renderUserLoginPage("", "이 Discord 계정에는 등록된 초대코드가 없습니다. 처음 로그인할 때 초대코드를 입력해 주세요."));
      }

      const storedInviteValidation = validateStoredInviteForAccount(nextInviteCode, email);
      if (!storedInviteValidation.ok) {
        reply.code(401);
        return reply.type("text/html").send(renderUserLoginPage(nextInviteCode, storedInviteValidation.message));
      }

      user = {
        ...existingUser,
        discordUserId: discordUser.id,
        email,
        name,
        inviteCode: nextInviteCode,
        lastLoginAt: new Date(now).toISOString(),
      };
    } else {
      if (!inviteCode) {
        reply.code(401);
        return reply
          .type("text/html")
          .send(renderUserLoginPage("", "처음 로그인하는 계정은 초대코드가 필요합니다."));
      }

      const inviteValidation = validateInviteForLogin(inviteCode, email, { emailVerified: Boolean(verifiedDiscordEmail) });
      if (!inviteValidation.ok) {
        reply.code(401);
        return reply.type("text/html").send(renderUserLoginPage(inviteCode, inviteValidation.message));
      }

      if (inviteValidation.invite) {
        markInviteUsed(inviteValidation.invite, email);
      }

      user = {
        deviceId: randomUUID(),
        discordUserId: discordUser.id,
        email,
        name,
        inviteCode,
        createdAt: new Date(now).toISOString(),
        lastLoginAt: new Date(now).toISOString(),
      };
    }

    usersByDeviceId.set(user.deviceId, user);
    await savePersistedState();
    cleanupExpiredAppLoginTickets();
    const loginTicket = createAppLoginTicket(user.deviceId);

    reply.header("set-cookie", [
      clearCookie(userOAuthStateCookieName, "/auth"),
      clearCookie(userInviteCookieName, "/auth"),
    ]);

    return reply.type("text/html").send(renderClientOpenPage(buildClientLoginUrl({
      deviceId: user.deviceId,
      email: user.email,
      inviteCode: user.inviteCode ?? "",
      loginCode: loginTicket.code,
    })));
  } catch (error) {
    request.log.error(error);
    reply.code(502);
    return reply.type("text/html").send(renderMessagePage("Discord 로그인 실패", "Discord 로그인을 완료할 수 없습니다."));
  }
});

app.post<{ Body: { loginCode?: string } }>(
  "/auth/app/exchange",
  async (request, reply): Promise<LoginResponse | { ok: false; message: string }> => {
    if (!gatewaySettings.enabled) {
      reply.code(503);
      return { ok: false, message: "gateway is disabled by administrator" };
    }

    const loginCode = request.body?.loginCode?.trim();
    if (!loginCode) {
      reply.code(400);
      return { ok: false, message: "loginCode is required" };
    }

    const ticket = consumeAppLoginTicket(loginCode);
    if (!ticket) {
      reply.code(401);
      return { ok: false, message: "login code is invalid or expired" };
    }

    const user = usersByDeviceId.get(ticket.userDeviceId);
    if (!user || !user.inviteCode) {
      reply.code(401);
      return { ok: false, message: "invite code is not registered for this account" };
    }

    if (user.disabledAt) {
      reply.code(403);
      return { ok: false, message: "user is disabled" };
    }

    const inviteValidation = validateStoredInviteForAccount(user.inviteCode, user.email);
    if (!inviteValidation.ok) {
      reply.code(401);
      return { ok: false, message: inviteValidation.message };
    }

    const now = Date.now();
    const { accessToken, expiresAt } = createVpnSessionForUser(user, now);
    usersByDeviceId.set(user.deviceId, {
      ...user,
      lastLoginAt: new Date(now).toISOString(),
    });
    await savePersistedState();

    return {
      ok: true,
      message: "Login successful",
      accessToken,
      expiresAt,
      user: {
        email: user.email,
        deviceId: user.deviceId,
      },
    };
  }
);

app.get("/admin", async (request, reply) => {
  const admin = await requireAdminAuth(request);
  if (!admin) {
    return reply.redirect("/admin/login");
  }

  return reply.type("text/html").send(renderAdminPage());
});

app.get("/admin/login", async (_request, reply) => {
  if (!config.discordClientId || !config.discordClientSecret) {
    reply.code(500);
    return reply
      .type("text/html")
      .send(renderMessagePage("Discord 로그인이 설정되지 않았습니다", "DISCORD_CLIENT_ID와 DISCORD_CLIENT_SECRET을 설정해 주세요."));
  }

  if (config.discordAdminUserIds.length === 0) {
    reply.code(500);
    return reply
      .type("text/html")
      .send(renderMessagePage("관리자 허용 목록이 설정되지 않았습니다", "DISCORD_ADMIN_USER_IDS에 Discord 사용자 ID를 하나 이상 설정해 주세요."));
  }

  const state = randomBytes(24).toString("base64url");
  const params = new URLSearchParams({
    client_id: config.discordClientId,
    redirect_uri: config.discordRedirectUri,
    response_type: "code",
    scope: "identify email",
    state,
  });

  reply.header(
    "set-cookie",
    buildCookie(adminOAuthStateCookieName, state, {
      maxAgeSeconds: 10 * 60,
      path: "/admin/auth",
    })
  );
  return reply.redirect(`https://discord.com/oauth2/authorize?${params.toString()}`);
});

app.get<{
  Querystring: { code?: string; error?: string; error_description?: string; state?: string };
}>("/admin/auth/discord/callback", async (request, reply) => {
  const cookies = readCookies(request.headers);
  const expectedState = cookies[adminOAuthStateCookieName];
  const receivedState = request.query.state?.trim();

  if (request.query.error) {
    reply.code(401);
    return reply
      .type("text/html")
      .send(renderMessagePage("Discord 로그인 실패", request.query.error_description ?? request.query.error));
  }

  if (!request.query.code || !expectedState || !receivedState || expectedState !== receivedState) {
    reply.code(400);
    return reply.type("text/html").send(renderMessagePage("로그인 상태가 올바르지 않습니다", "Discord 로그인을 다시 시도해 주세요."));
  }

  try {
    const accessToken = await exchangeDiscordCode(request.query.code);
    const discordUser = await fetchDiscordUser(accessToken);
    if (!discordUser.id || !isAllowedAdmin(discordUser.id)) {
      reply.code(403);
      return reply
        .type("text/html")
        .send(renderMessagePage("관리자 접근 거부", "이 Discord 계정은 관리 권한이 없습니다."));
    }

    const ttlMs = readPositiveInteger(config.adminSessionTtlHours, 24, 24 * 30) * 60 * 60 * 1000;
    const now = Date.now();
    const name = discordUser.global_name?.trim() || discordUser.username?.trim() || discordUser.id;
    const email = discordUser.email?.trim().toLowerCase() || `${discordUser.id}@discord.local`;
    const sessionToken = createSessionToken(
      {
        deviceId: discordUser.id,
        email,
        name,
        iat: now,
        exp: now + ttlMs,
        scope: "admin",
      },
      config.authSecret
    );

    reply.header("set-cookie", [
      clearCookie(adminOAuthStateCookieName, "/admin/auth"),
      buildCookie(adminSessionCookieName, sessionToken, {
        maxAgeSeconds: Math.floor(ttlMs / 1000),
        path: "/admin",
      }),
    ]);
    return reply.redirect("/admin");
  } catch (error) {
    request.log.error(error);
    reply.code(502);
    return reply.type("text/html").send(renderMessagePage("Discord 로그인 실패", "Discord 로그인을 완료할 수 없습니다."));
  }
});

app.post("/admin/logout", async (request, reply) => {
  if (!isSameOriginAdminRequest(request)) {
    reply.code(403);
    return { ok: false, message: "forbidden" };
  }

  reply.header("set-cookie", clearCookie(adminSessionCookieName, "/admin"));
  return { ok: true };
});

app.get("/admin/logout", async (_request, reply) => {
  reply.header("set-cookie", clearCookie(adminSessionCookieName, "/admin"));
  return reply.redirect("/admin/login");
});

app.get("/admin/api/me", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  return { ok: true, user: admin };
});

app.get("/admin/api/settings", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  return { ok: true, settings: getGatewaySettings() };
});

app.get("/admin/api/users", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  return { ok: true, users: listUsers() };
});

app.get<{ Params: { deviceId: string } }>("/admin/api/users/:deviceId", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  const deviceId = request.params.deviceId.trim();
  const user = usersByDeviceId.get(deviceId);
  if (!user) {
    reply.code(404);
    return { ok: false, message: "user not found" };
  }

  return { ok: true, user: getUserPreview(user) };
});

app.post<{ Params: { deviceId: string } }>("/admin/api/users/:deviceId/disconnect", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  const deviceId = decodeURIComponent(request.params.deviceId).trim();
  const user = usersByDeviceId.get(deviceId);
  if (!user) {
    reply.code(404);
    return { ok: false, message: "user not found" };
  }

  let disconnected = false;
  try {
    disconnected = await cleanupLeaseForDevice(deviceId);
  } catch (error) {
    request.log.warn({ deviceId, error }, "failed to disconnect user peer");
    reply.code(502);
    return { ok: false, message: "failed to disconnect user from VPN server" };
  }

  await savePersistedState();
  return { ok: true, disconnected, user: toPublicUserAccount(user) };
});

app.post<{ Body: { disabled?: boolean }; Params: { deviceId: string } }>("/admin/api/users/:deviceId/settings", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  if (typeof request.body?.disabled !== "boolean") {
    reply.code(400);
    return { ok: false, message: "disabled must be a boolean" };
  }

  const deviceId = decodeURIComponent(request.params.deviceId).trim();
  const user = usersByDeviceId.get(deviceId);
  if (!user) {
    reply.code(404);
    return { ok: false, message: "user not found" };
  }

  const nextUser: UserAccount = request.body.disabled
    ? {
        ...user,
        disabledAt: user.disabledAt ?? new Date().toISOString(),
        disabledBy: admin.discordUserId,
      }
    : {
        ...user,
        disabledAt: undefined,
        disabledBy: undefined,
      };

  usersByDeviceId.set(deviceId, nextUser);
  let disconnected = false;
  if (request.body.disabled) {
    try {
      disconnected = await cleanupLeaseForDevice(deviceId);
    } catch (error) {
      request.log.warn({ deviceId, error }, "failed to disconnect disabled user peer");
    }
  }

  await savePersistedState();
  return { ok: true, disconnected, user: toPublicUserAccount(nextUser) };
});

app.post<{ Body: { enabled?: boolean } }>("/admin/api/settings", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  if (typeof request.body?.enabled !== "boolean") {
    reply.code(400);
    return { ok: false, message: "enabled must be a boolean" };
  }

  gatewaySettings.enabled = request.body.enabled;
  await savePersistedState();

  return { ok: true, settings: getGatewaySettings() };
});

app.get("/admin/api/nodes", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  return { ok: true, ...getAdminNodeSummary() };
});

app.post<{ Body: { enabled?: boolean }; Params: { serverId: string } }>(
  "/admin/api/nodes/:serverId/settings",
  async (request, reply) => {
    const admin = await requireAdminApi(request, reply);
    if (!admin) {
      return { ok: false, message: "unauthorized" };
    }

    if (typeof request.body?.enabled !== "boolean") {
      reply.code(400);
      return { ok: false, message: "enabled must be a boolean" };
    }

    const server = vpnServersById.get(request.params.serverId);
    if (!server) {
      reply.code(404);
      return { ok: false, message: "node not found" };
    }

    gatewaySettings.nodes[server.nodeSettingsKey] = {
      enabled: request.body.enabled,
      updatedAt: new Date().toISOString(),
      updatedBy: admin.discordUserId,
    };

    const updatedServer: VpnServerRecord = {
      ...server,
      enabled: request.body.enabled,
    };
    vpnServersById.set(server.id, updatedServer);
    await savePersistedState();

    return { ok: true, server: toPublicServerStatus(updatedServer), ...getAdminNodeSummary() };
  }
);

app.get("/admin/api/blacklist", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  return { ok: true, blacklist: listBlacklist() };
});

app.post<{ Body: { domain?: string; target?: string; note?: string } }>("/admin/api/blacklist", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  const target = normalizeBlacklistTarget(request.body?.target ?? request.body?.domain);
  if (!target) {
    reply.code(400);
    return { ok: false, message: "target must be a valid domain, IP, or CIDR range" };
  }

  if (gatewaySettings.blacklist.some((entry) => entry.value === target.value)) {
    reply.code(409);
    return { ok: false, message: "target is already blocked" };
  }

  const entry: SiteBlacklistEntry = {
    ...target,
    note: sanitizeOptionalText(request.body?.note, 160),
    addedAt: new Date().toISOString(),
    addedBy: admin.discordUserId,
  };

  gatewaySettings.blacklist.push(entry);
  await savePersistedState();
  publishBlockPolicy();

  return { ok: true, entry, blacklist: listBlacklist() };
});

app.delete<{ Body: { domain?: string; target?: string } }>("/admin/api/blacklist", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  const target = normalizeBlacklistTarget(request.body?.target ?? request.body?.domain);
  if (!target) {
    reply.code(400);
    return { ok: false, message: "target must be a valid domain, IP, or CIDR range" };
  }

  const beforeCount = gatewaySettings.blacklist.length;
  gatewaySettings.blacklist = gatewaySettings.blacklist.filter((entry) => entry.value !== target.value);
  if (gatewaySettings.blacklist.length === beforeCount) {
    reply.code(404);
    return { ok: false, message: "target was not blocked" };
  }

  await savePersistedState();
  publishBlockPolicy();
  return { ok: true, blacklist: listBlacklist() };
});

app.delete<{ Params: { target: string } }>("/admin/api/blacklist/:target", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  const target = normalizeBlacklistTarget(request.params.target);
  if (!target) {
    reply.code(400);
    return { ok: false, message: "target must be a valid domain, IP, or CIDR range" };
  }

  const beforeCount = gatewaySettings.blacklist.length;
  gatewaySettings.blacklist = gatewaySettings.blacklist.filter((entry) => entry.value !== target.value);
  if (gatewaySettings.blacklist.length === beforeCount) {
    reply.code(404);
    return { ok: false, message: "target was not blocked" };
  }

  await savePersistedState();
  publishBlockPolicy();
  return { ok: true, blacklist: listBlacklist() };
});

app.get("/admin/api/invites", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  return { ok: true, invites: listInvites() };
});

app.post<{ Body: CreateInviteRequestBody }>("/admin/api/invites", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  const body = request.body ?? {};
  const email = sanitizeOptionalText(body.email, 254)?.toLowerCase();
  if (email && !email.includes("@")) {
    reply.code(400);
    return { ok: false, message: "email restriction must be an email address" };
  }

  const maxUses = readPositiveInteger(body.maxUses, 1, 1000);
  const inviteExpiration = readInviteExpiresAt(body.expiresAt, body.expiresInHours);
  if (!inviteExpiration.ok) {
    reply.code(400);
    return { ok: false, message: inviteExpiration.message };
  }

  const now = new Date();
  let code = createInviteCode();
  while (invitesByCode.has(code)) {
    code = createInviteCode();
  }

  const invite: InviteRecord = {
    code,
    createdAt: now.toISOString(),
    expiresAt: inviteExpiration.expiresAt.toISOString(),
    maxUses,
    uses: 0,
    email,
    note: sanitizeOptionalText(body.note, 160),
    createdBy: {
      discordUserId: admin.discordUserId,
      email: admin.email,
      name: admin.name,
    },
  };

  invitesByCode.set(code, invite);
  await savePersistedState();

  return {
    ok: true,
    invite: toPublicInvite(invite),
  };
});

app.post<{ Params: { code: string } }>("/admin/api/invites/:code/revoke", async (request, reply) => {
  const admin = await requireAdminApi(request, reply);
  if (!admin) {
    return { ok: false, message: "unauthorized" };
  }

  const code = request.params.code.trim();
  const invite = invitesByCode.get(code);
  if (!invite) {
    reply.code(404);
    return { ok: false, message: "invite not found" };
  }

  const revokedInvite: InviteRecord = {
    ...invite,
    revokedAt: invite.revokedAt ?? new Date().toISOString(),
  };
  invitesByCode.set(code, revokedInvite);
  const removedLeaseCount = await cleanupLeasesForInvite(code);
  await savePersistedState();

  return {
    ok: true,
    invite: toPublicInvite(revokedInvite),
    removedLeaseCount,
  };
});

app.get<{ Params: { code: string } }>("/invite/:code", async (request, reply) => {
  const code = request.params.code.trim();
  const invite = invitesByCode.get(code);
  return reply.type("text/html").send(renderInviteLandingPage(invite ? toPublicInvite(invite) : null, code));
});

app.post<{ Body: LoginRequestBody }>("/login", async (_request, reply): Promise<{ ok: false; message: string }> => {
  reply.code(410);
  return {
    ok: false,
    message: "Discord 웹 로그인만 지원됩니다. /login 페이지에서 로그인해 주세요.",
  };
});

app.get("/session", async (request, reply) => {
  const authResult = authenticateRequest(request);
  if (!authResult.ok) {
    reply.code(401);
    return { ok: false, message: authResult.message };
  }

  const auth = authResult.auth;
  const lease = clientLeases.get(auth.deviceId);

  return {
    ok: true,
    gatewayEnabled: gatewaySettings.enabled,
    connected: Boolean(lease),
    user: {
      email: auth.email,
      deviceId: auth.deviceId,
    },
  };
});

app.get("/servers", async (request, reply): Promise<{ servers: ServerStatus[] } | { ok: false; message: string }> => {
  const authResult = authenticateRequest(request);
  if (!authResult.ok) {
    reply.code(401);
    return { ok: false, message: authResult.message };
  }

  if (!gatewaySettings.enabled) {
    reply.code(503);
    return { ok: false, message: "gateway is disabled by administrator" };
  }

  return { servers: listServers() };
});

app.post<{ Body: VpnServerRegisterRequest }>("/vpn/register", async (request, reply): Promise<VpnServerRegisterResponse> => {
  const auth = readGatewayAuthHeaders(request);
  if (!auth) {
    reply.code(401);
    return { ok: false, message: "unauthorized" };
  }

  const body = request.body ?? {};
  const ip = body.ip?.trim();
  const internalUdpPort = body.internalUdpPort;
  const httpPort = body.httpPort;
  const name = body.name?.trim();

  if (!ip) {
    reply.code(400);
    return { ok: false, message: "ip is required" };
  }

  if (typeof internalUdpPort !== "number" || typeof httpPort !== "number") {
    reply.code(400);
    return { ok: false, message: "internalUdpPort and httpPort are required" };
  }

  if (!name) {
    reply.code(400);
    return { ok: false, message: "name is required" };
  }

  const externalUdpPort =
    typeof body.externalUdpPort === "number" ? body.externalUdpPort : internalUdpPort;
  const externalHttpPort = typeof body.externalHttpPort === "number" ? body.externalHttpPort : httpPort;

  const signedParts = [
    auth.timestamp,
    ip,
    String(internalUdpPort),
    String(externalUdpPort),
    String(httpPort),
    String(externalHttpPort),
    name,
  ];

  const headerSignature = readHeader(request.headers, "x-gateway-signature") ?? "";
  if (!verifyGatewayRequestSignature(config.gatewaySharedSecret, signedParts, headerSignature)) {
    reply.code(401);
    return { ok: false, message: "invalid gateway signature" };
  }

  const wsKey = randomUUID();
  const server = upsertVpnServer(
    { ip, internalUdpPort, externalUdpPort, httpPort, externalHttpPort, name },
    wsKey
  );

  return {
    ok: true,
    message: "VPN server registered",
    wsKey,
    server: toPublicServerStatus(server),
  };
});

app.register(async (websocketApp) => {
  websocketApp.get<{ Querystring: { wsKey?: string } }>(
    "/vpn/info",
    { websocket: true },
    (socket: WebSocket, request: FastifyRequest<{ Querystring: { wsKey?: string } }>) => {
    const wsKey = request.query?.wsKey?.trim();
    const serverId = wsKey ? vpnServerIdsByWsKey.get(wsKey) : undefined;
    const server = getServerById(serverId);

    if (!server || server.wsKey !== wsKey) {
      app.log.warn({ wsKeyPresent: Boolean(wsKey), serverIdPresent: Boolean(serverId) }, "invalid vpn info websocket key");
      socket.close(1008, "invalid wsKey");
      return;
    }

    if (server.socket && server.socket !== socket && server.socket.readyState === WebSocket.OPEN) {
      server.socket.close(1000, "replaced");
    }

    const nextServer: VpnServerRecord = {
      ...server,
      socket,
      online: true,
      lastSeenAt: new Date().toISOString(),
    };
    vpnServersById.set(server.id, nextServer);
    app.log.info({ serverId: server.id, serverName: server.name }, "vpn info websocket connected");

    publishServerState(socket, nextServer);

    socket.on("message", (message: RawData) => {
      const payload = readInfoPayload(rawDataToString(message));
      if (!payload) {
        return;
      }

      const current = vpnServersById.get(server.id);
      if (!current) {
        return;
      }

      const updated = mergeServerInfo(current, payload);
      publishServerState(socket, updated);
      void reconcilePeers(server.id, payload.peers).catch((error) => {
        app.log.warn({ serverId: server.id, error }, "peer reconciliation failed");
      });
    });

    socket.on("close", () => {
      const current = vpnServersById.get(server.id);
      if (!current || current.socket !== socket) {
        return;
      }

      app.log.warn({ serverId: server.id, serverName: server.name }, "vpn info websocket closed");
      vpnServersById.set(server.id, {
        ...current,
        socket: null,
        online: false,
        lastSeenAt: new Date().toISOString(),
      });
    });
    }
  );
});

app.post<{ Body: ConnectRequestBody }>("/connect", async (request, reply) => {
  const authResult = authenticateRequest(request);
  if (!authResult.ok) {
    reply.code(401);
    return { ok: false, message: authResult.message };
  }
  const auth = authResult.auth;

  if (!gatewaySettings.enabled) {
    reply.code(503);
    return { ok: false, message: "gateway is disabled by administrator" };
  }

  const body = request.body ?? {};
  const clientPublicKey = body.clientPublicKey?.trim() ?? "";
  if (Buffer.from(clientPublicKey, "base64").length !== 32) {
    reply.code(400);
    return {
      ok: false,
      message: "clientPublicKey must be a 32-byte base64 key",
    };
  }

  return withDevice(auth.deviceId, async () => {
    const servers = listServers();
    const selected: ServerStatus | undefined = body.serverId
      ? servers.find((server) => server.id === body.serverId && isUsableServer(server))
      : selectBestServer(servers);

    request.log.info(
      {
        deviceId: auth.deviceId,
        requestedServerId: body.serverId ?? null,
        selectedServerId: selected?.id ?? null,
      },
      "connect server selection"
    );

    if (!selected) {
      reply.code(503);
      return {
        ok: false,
        code: "NO_USABLE_SERVER",
        message: "No usable VPN servers were available",
      };
    }

    const previousAddress = clientLeases.get(auth.deviceId)?.clientAddress;
    await releaseLease(auth.deviceId);

    // The pending lease reserves the address while the node is contacted.
    const lease: ClientLease = {
      clientAddress: previousAddress ?? allocateAddress(clientLeases.values()),
      email: auth.email,
      inviteCode: auth.inviteCode,
      peerPublicKey: clientPublicKey,
      serverId: selected.id,
      expiresAt: auth.expiresAt,
      pending: true,
    };
    clientLeases.set(auth.deviceId, lease);

    const failure = { id: selected.id, name: selected.name };
    let registration: RegisterPeerResult;
    try {
      registration = await registerPeerOnServer(selected, auth.deviceId, lease);
    } catch (error) {
      clientLeases.delete(auth.deviceId);
      request.log.warn(
        { deviceId: auth.deviceId, serverId: selected.id, error },
        "failed to contact vpn server during peer registration"
      );
      reply.code(502);
      return {
        ok: false,
        code: "VPN_SERVER_CONTACT_FAILED",
        message: `failed to contact VPN server ${selected.name}`,
        server: failure,
      };
    }

    if (!registration.ok) {
      clientLeases.delete(auth.deviceId);
      request.log.warn(
        {
          deviceId: auth.deviceId,
          serverId: selected.id,
          statusCode: registration.statusCode,
          vpnResponse: registration.responseBody,
        },
        "vpn server rejected peer registration"
      );
      reply.code(502);
      return {
        ok: false,
        code: "VPN_PEER_REGISTRATION_REJECTED",
        message: `failed to register peer on VPN server: ${registration.message}`,
        server: failure,
      };
    }

    clientLeases.set(auth.deviceId, { ...lease, pending: false });
    await savePersistedState();

    const allowedIps = config.clientAllowedIps.filter((route) => !route.includes(":"));
    const response: ConnectResponse = {
      protocol: TUNNEL_PROTOCOL,
      serverId: selected.id,
      endpoint: selected.endpoint,
      publicKey: selected.publicKey,
      allowedIps,
      clientPublicKey,
      clientAddress: lease.clientAddress,
      dns: config.clientDns,
      mtu: TUNNEL_MTU,
    };

    const result: SelectServerResult = {
      selectedServer: selected,
      connection: response,
    };

    return {
      ok: true,
      userId: body.userId ?? auth.email,
      ...result,
    };
  });
});

app.post<{ Body: { detail?: string; reason?: string; serverId?: string } }>(
  "/disconnect",
  async (request, reply): Promise<{ ok: true; message: string } | { ok: false; message: string }> => {
    const auth = await requireAuth(request, { validateInvite: false });
    if (!auth) {
      reply.code(401);
      return { ok: false, message: "unauthorized" };
    }

    const body = request.body ?? {};
    request.log.info(
      {
        deviceId: auth.deviceId,
        requestedServerId: body.serverId ?? null,
        reason: body.reason ?? "unspecified",
        detail: body.detail ? String(body.detail).slice(0, 500) : undefined,
      },
      "disconnect requested"
    );
    await cleanupLeaseForDevice(auth.deviceId);

    return {
      ok: true,
      message: "Disconnected",
    };
  }
);

const start = async (): Promise<void> => {
  try {
    await loadPersistedState();
    await app.listen({ port: config.httpPort, host: "0.0.0.0" });
  } catch (error) {
    app.log.error(error);
    process.exit(1);
  }
};

void start();
