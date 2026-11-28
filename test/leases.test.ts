import assert from "node:assert/strict";
import { test } from "node:test";
import {
  allocateAddress,
  createKeyedQueue,
  Reconciler,
  stableServerId,
  type ClientLease,
} from "../src/leases.js";

const lease = (overrides: Partial<ClientLease> = {}): ClientLease => ({
  clientAddress: "10.80.0.2/32",
  peerPublicKey: "key-a",
  serverId: "server",
  expiresAt: 10_000,
  ...overrides,
});

test("allocation skips used addresses and crosses octets", () => {
  assert.equal(allocateAddress([]), "10.80.0.2/32");
  assert.equal(allocateAddress([lease()]), "10.80.0.3/32");
  const used = Array.from({ length: 254 }, (_, index) =>
    lease({ clientAddress: `10.80.0.${index + 2}/32` }),
  );
  assert.equal(allocateAddress(used), "10.80.1.0/32");
});

test("a node keeps the same ID", () => {
  assert.equal(stableServerId("a|1|2"), stableServerId("a|1|2"));
  assert.notEqual(stableServerId("a|1|2"), stableServerId("a|1|3"));
});

test("a peer without a lease is removed only after the grace period", () => {
  const reconciler = new Reconciler(5_000);
  const reported = [{ deviceId: "device", publicKey: "old-key" }];
  assert.deepEqual(reconciler.plan("server", reported, new Map(), 1_000).orphans, []);
  assert.deepEqual(reconciler.plan("server", reported, new Map(), 6_000).orphans, reported);
});

test("a difference that disappeared starts over", () => {
  const reconciler = new Reconciler(5_000);
  const reported = [{ deviceId: "device", publicKey: "key-a" }];
  reconciler.plan("server", reported, new Map(), 0);
  reconciler.plan("server", reported, new Map([["device", lease()]]), 3_000);
  assert.deepEqual(reconciler.plan("server", reported, new Map(), 6_000).orphans, []);
});

test("a lease the node lost is restored unless pending or expired", () => {
  const reconciler = new Reconciler(0);
  const leases = new Map([
    ["active", lease()],
    ["pending", lease({ pending: true })],
    ["expired", lease({ expiresAt: 1 })],
    ["elsewhere", lease({ serverId: "other" })],
  ]);
  assert.deepEqual(reconciler.plan("server", [], leases, 5_000).missing, ["active"]);
});

test("a pending lease protects its peer from removal", () => {
  const reconciler = new Reconciler(0);
  const plan = reconciler.plan(
    "server",
    [{ deviceId: "device", publicKey: "key-a" }],
    new Map([["device", lease({ pending: true })]]),
    5_000,
  );
  assert.deepEqual(plan, { orphans: [], missing: [] });
});

test("tasks for one key do not overlap, even after a failure", async () => {
  const queue = createKeyedQueue();
  const events: string[] = [];
  const task = (name: string) => async () => {
    events.push(`${name}-start`);
    await new Promise((resolve) => setTimeout(resolve, 5));
    events.push(`${name}-end`);
    if (name === "first") throw new Error("failed");
  };
  await Promise.allSettled([queue("device", task("first")), queue("device", task("second"))]);
  assert.deepEqual(events, ["first-start", "first-end", "second-start", "second-end"]);
});
