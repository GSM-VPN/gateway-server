import { readFileSync } from "node:fs";
import path from "node:path";

type GatewayConfig = {
  httpPort: number;
  appName: string;
  authSecret: string;
  inviteCode: string;
  publicBaseUrl: string;
  inviteLinkBaseUrl: string;
  gatewaySharedSecret: string;
  stateFilePath: string;
  discordClientId: string;
  discordClientSecret: string;
  discordRedirectUri: string;
  discordUserRedirectUri: string;
  discordAdminUserIds: string[];
  adminSessionTtlHours: number;
  userSessionTtlHours: number;
  defaultInviteExpiresHours: number;
  clientAllowedIps: string[];
  clientDns: string[];
  clientProtocolScheme: string;
};

function unquoteEnvValue(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }

  return trimmed;
}

function loadEnvFile(): void {
  const envPath = path.resolve(process.env.ENV_FILE ?? ".env");
  let raw = "";
  try {
    raw = readFileSync(envPath, "utf8");
  } catch {
    return;
  }

  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }

    const separatorIndex = trimmed.indexOf("=");
    if (separatorIndex === -1) {
      continue;
    }

    const key = trimmed
      .slice(0, separatorIndex)
      .trim()
      .replace(/^export\s+/, "");
    const value = unquoteEnvValue(trimmed.slice(separatorIndex + 1));
    if (!key || Object.prototype.hasOwnProperty.call(process.env, key)) {
      continue;
    }

    process.env[key] = value;
  }
}

loadEnvFile();

function readCsv(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

const httpPort = Number(process.env.HTTP_PORT ?? 8080);
const publicBaseUrl = (process.env.PUBLIC_BASE_URL ?? `http://localhost:${httpPort}`).replace(/\/+$/g, "");
const configuredClientAllowedIps = readCsv(process.env.CLIENT_ALLOWED_IPS);
const clientAllowedIps = configuredClientAllowedIps.length > 0 ? configuredClientAllowedIps : ["10.80.0.0/16"];
// A tunnel that carries all traffic needs a resolver that is reachable through it.
const isFullTunnel = clientAllowedIps.some((route) => route === "0.0.0.0/0" || route === "0.0.0.0/1");

export const config: GatewayConfig = {
  httpPort,
  appName: process.env.APP_NAME ?? "GSM-VPN Gateway",
  authSecret: process.env.AUTH_SECRET ?? "dev-only-auth-secret-change-me",
  inviteCode: process.env.INVITE_CODE ?? "",
  publicBaseUrl,
  inviteLinkBaseUrl: (process.env.INVITE_LINK_BASE_URL ?? `${publicBaseUrl}/invite`).replace(/\/+$/g, ""),
  gatewaySharedSecret: process.env.GATEWAY_SHARED_SECRET ?? "dev-only-gateway-secret-change-me",
  stateFilePath: process.env.GATEWAY_STATE_FILE ?? ".data/gateway-leases.json",
  discordClientId: process.env.DISCORD_CLIENT_ID ?? "",
  discordClientSecret: process.env.DISCORD_CLIENT_SECRET ?? "",
  discordRedirectUri:
    process.env.DISCORD_REDIRECT_URI ?? `${publicBaseUrl}/admin/auth/discord/callback`,
  discordUserRedirectUri:
    process.env.DISCORD_USER_REDIRECT_URI ?? `${publicBaseUrl}/auth/discord/callback`,
  discordAdminUserIds: readCsv(process.env.DISCORD_ADMIN_USER_IDS),
  adminSessionTtlHours: Number(process.env.ADMIN_SESSION_TTL_HOURS ?? 24),
  userSessionTtlHours: Number(process.env.USER_SESSION_TTL_HOURS ?? 24 * 30),
  defaultInviteExpiresHours: Number(process.env.INVITE_DEFAULT_EXPIRES_HOURS ?? 168),
  clientAllowedIps,
  clientDns: process.env.CLIENT_DNS === undefined
    ? (isFullTunnel ? ["1.1.1.1"] : [])
    : readCsv(process.env.CLIENT_DNS),
  clientProtocolScheme: process.env.CLIENT_PROTOCOL_SCHEME ?? "gsm-vpn",
};
