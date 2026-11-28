import { createHash } from "node:crypto";

export type ClientLease = {
  clientAddress: string;
  email?: string;
  inviteCode?: string;
  peerPublicKey: string;
  serverId: string;
  /** Unix seconds. The VPN server drops the peer after this time. */
  expiresAt: number;
  /** Set while the registration request is still in flight. */
  pending?: boolean;
};

export type ReportedPeer = {
  deviceId: string;
  publicKey: string;
};

/** The tunnel network. The first address belongs to the VPN server. */
const NETWORK_PREFIX = "10.80";
const FIRST_HOST = 2;
const LAST_HOST = 0xfffe;

export function isTunnelAddress(address: string): boolean {
  return address.startsWith(`${NETWORK_PREFIX}.`);
}

export function allocateAddress(leases: Iterable<ClientLease>): string {
  const used = new Set(Array.from(leases, (lease) => lease.clientAddress));
  for (let host = FIRST_HOST; host <= LAST_HOST; host += 1) {
    const address = `${NETWORK_PREFIX}.${host >> 8}.${host & 0xff}/32`;
    if (!used.has(address)) {
      return address;
    }
  }

  throw new Error("No available client addresses");
}

/** The same node keeps its ID across gateway restarts, so leases stay valid. */
export function stableServerId(nodeSettingsKey: string): string {
  const hex = createHash("sha256").update(nodeSettingsKey).digest("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export type ReconcilePlan = {
  /** Peers the VPN server holds without a matching lease. */
  orphans: ReportedPeer[];
  /** Leases the VPN server should hold but does not, as device IDs. */
  missing: string[];
};

/**
 * Compares what a VPN server reports with the gateway's leases. A difference
 * is acted on only after it lasted `graceMs`, because a report can cross a
 * registration or removal that is still in progress.
 */
export class Reconciler {
  private readonly firstSeen = new Map<string, Map<string, number>>();

  constructor(private readonly graceMs = 5_000) {}

  plan(
    serverId: string,
    reported: ReadonlyArray<ReportedPeer>,
    leases: ReadonlyMap<string, ClientLease>,
    now = Date.now(),
  ): ReconcilePlan {
    const previous = this.firstSeen.get(serverId) ?? new Map<string, number>();
    const current = new Map<string, number>();
    const due = (key: string): boolean => {
      const since = previous.get(key) ?? now;
      current.set(key, since);
      return now - since >= this.graceMs;
    };

    const orphans = reported.filter((peer) => {
      const lease = leases.get(peer.deviceId);
      const matches = lease?.serverId === serverId && lease.peerPublicKey === peer.publicKey;
      return !matches && due(`orphan|${peer.deviceId}|${peer.publicKey}`);
    });

    const held = new Set(reported.map((peer) => `${peer.deviceId}|${peer.publicKey}`));
    const missing: string[] = [];
    for (const [deviceId, lease] of leases) {
      if (lease.serverId !== serverId || lease.pending || lease.expiresAt * 1000 <= now) {
        continue;
      }
      if (!held.has(`${deviceId}|${lease.peerPublicKey}`) && due(`missing|${deviceId}|${lease.peerPublicKey}`)) {
        missing.push(deviceId);
      }
    }

    this.firstSeen.set(serverId, current);
    return { orphans, missing };
  }
}

/** Runs tasks for one key one after another. */
export function createKeyedQueue(): <T>(key: string, task: () => Promise<T>) => Promise<T> {
  const tails = new Map<string, Promise<unknown>>();
  return <T>(key: string, task: () => Promise<T>): Promise<T> => {
    const result = (tails.get(key) ?? Promise.resolve()).then(task);
    const tail = result.catch(() => undefined);
    tails.set(key, tail);
    void tail.then(() => {
      if (tails.get(key) === tail) {
        tails.delete(key);
      }
    });
    return result;
  };
}
