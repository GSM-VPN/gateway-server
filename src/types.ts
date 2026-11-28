export type ServerStatus = {
  id: string;
  name: string;
  ip: string;
  internalUdpPort: number;
  externalUdpPort: number;
  httpPort: number;
  externalHttpPort: number;
  managementUrl: string;
  endpoint: string;
  enabled: boolean;
  loadPercent: number;
  online: boolean;
  publicKey: string;
  /** Tunnel protocol the node reports. Empty until its first report. */
  protocol: string;
  lastSeenAt: string | null;
};

export type VpnServerRegisterRequest = {
  ip?: string;
  internalUdpPort?: number;
  externalUdpPort?: number;
  httpPort?: number;
  externalHttpPort?: number;
  name?: string;
};

export type VpnServerInfoUpdate = {
  ip?: string;
  internalUdpPort?: number;
  httpPort?: number;
  externalHttpPort?: number;
  name?: string;
  loadPercent?: number;
  online?: boolean;
  publicKey?: string;
  protocol?: string;
  peers?: Array<{
    publicKey: string;
    deviceId: string;
    allowedIps: string[];
  }>;
};

export type VpnServerRegisterResponse =
  | { ok: true; message: string; wsKey: string; server: ServerStatus }
  | { ok: false; message: string };

export type ConnectResponse = {
  protocol: string;
  dns: string[];
  mtu: number;
  serverId: string;
  endpoint: string;
  publicKey: string;
  allowedIps: string[];
  clientPublicKey: string;
  clientAddress: string;
};

export type ConnectRequestBody = {
  userId?: string;
  clientPublicKey?: string;
  allowedIps?: string[];
  serverId?: string;
  deviceId?: string;
};

export type LoginRequestBody = {
  email?: string;
  inviteCode?: string;
  deviceId?: string;
};

export type LoginResponse = {
  ok: true;
  message: string;
  accessToken: string;
  expiresAt: string;
  user: {
    email: string;
    deviceId: string;
  };
};

export type SelectServerResult = {
  selectedServer: ServerStatus;
  connection: ConnectResponse;
};

export type GatewayAuthContext = {
  email: string;
  deviceId: string;
  inviteCode?: string;
  /** Unix seconds at which the session ends. */
  expiresAt: number;
};

export type InviteRecord = {
  code: string;
  createdAt: string;
  expiresAt: string;
  maxUses: number;
  uses: number;
  email?: string;
  note?: string;
  revokedAt?: string;
  lastUsedAt?: string;
  lastUsedBy?: string;
  createdBy: {
    discordUserId: string;
    name: string;
    email: string;
  };
};

export type InviteStatus = "active" | "expired" | "used" | "revoked";

export type PublicInvite = InviteRecord & {
  inviteLink: string;
  remainingUses: number;
  status: InviteStatus;
};

export type SiteBlacklistEntry = {
  kind: "domain" | "ip";
  value: string;
  note?: string;
  addedAt: string;
  addedBy?: string;
};

export type UserAccount = {
  deviceId: string;
  discordUserId?: string;
  email: string;
  name: string;
  inviteCode?: string;
  createdAt: string;
  lastLoginAt: string;
  disabledAt?: string;
  disabledBy?: string;
};

export type PublicUserAccount = UserAccount & {
  connected: boolean;
  clientAddress?: string;
  serverId?: string;
};

export type CreateInviteRequestBody = {
  email?: string;
  expiresAt?: string;
  expiresInHours?: number;
  maxUses?: number;
  note?: string;
};
