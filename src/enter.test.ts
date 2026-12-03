import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { xdr } from "@stellar/stellar-sdk";
import { circuitInputs, enterOperation, PUBLIC_INPUT_NAMES } from "./enter.js";
import { buildWitness } from "./witness.js";
import { makeFixture } from "./fixture.js";
import { PI_INDEX, PI_LEN } from "./types.js";
import type { CorridorPolicy } from "./types.js";
import { toBytes32 } from "./hex.js";

const CID =
  "0x0000000000000000000000000000000000000000000000000000000000000004" as const;
const ATTEST = "CCB4AQDGWYM27UPOGHL4RMBG7RWSP23ZZCRYU7LYWWLI4N4IMEEIRMPA";

function witness() {
  const fx = makeFixture();
  const policy: CorridorPolicy = {
    operator: "G".padEnd(56, "A"),
    acceptedIssuers: [fx.issuerId],
    minTier: 3,
    requiredDisclosures: 0,
    minCredEpoch: 1n,
    verifier: "C".padEnd(56, "A"),
    vkHash: toBytes32(9n),
    auditorPubkey: toBytes32(0n),
    nowToleranceSecs: 300n,
    paused: false,
  };
  return buildWitness(
    fx.credential,
    policy,
    { disclosedTag: 2, auditorPubkey: toBytes32(0n), auditorNonce: toBytes32(77n) },
    { corridorId: CID, now: 1_000_000 },
  );
}

test("public input names follow PI_INDEX", () => {
  assert.equal(PUBLIC_INPUT_NAMES.length, PI_LEN);
  for (const [key, i] of Object.entries(PI_INDEX)) {
    const snake = key.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
    assert.equal(PUBLIC_INPUT_NAMES[i], snake, key);
  }
});

test("public input names match the circuit's main parameters, in order", () => {
  // The circuit isn't vendored here, so check against the parameter list the
  // SDK's own circuit fixture generator writes (scripts/gen-circuit-fixture.ts).
  const gen = readFileSync(
    new URL("../scripts/gen-testnet-fixture.ts", import.meta.url),
    "utf8",
  );
  const order = [...gen.matchAll(/^([a-z_]+) = "/gm)].map((m) => m[1]);
  assert.deepEqual(order.slice(0, PI_LEN), [...PUBLIC_INPUT_NAMES]);
});

test("circuitInputs carries every public input by name plus the private witness", () => {
  const w = witness();
  const inputs = circuitInputs(w);
  PUBLIC_INPUT_NAMES.forEach((n, i) => assert.equal(inputs[n], w.publicInputs[i]));
  for (const [k, v] of Object.entries(w.privateInputs)) assert.equal(inputs[k], v);
  assert.equal(
    Object.keys(inputs).length,
    PI_LEN + Object.keys(w.privateInputs).length,
  );
});

test("enterOperation encodes corridor id, proof bytes and the nine words", () => {
  const w = witness();
  const proof = new Uint8Array([1, 2, 3, 4]);
  const op = enterOperation(ATTEST, CID, proof, w.publicInputs);
  // Decode the encoded operation and read it as plain JSON (byte strings
  // serialise as hex), so the check doesn't depend on the XDR class API.
  type Arg = { bytes?: string; vec?: Arg[] };
  const call = JSON.parse(JSON.stringify(xdr.Operation.fromXDR(op.toXDR()))).body
    .invoke_host_function.host_function.invoke_contract as {
    contract_address: string;
    function_name: string;
    args: Arg[];
  };
  assert.equal(call.contract_address, ATTEST);
  assert.equal(call.function_name, "enter");
  const [cid, p, pis] = call.args;
  assert.equal(cid!.bytes, CID.slice(2));
  assert.equal(p!.bytes, "01020304");
  assert.equal(pis!.vec!.length, PI_LEN);
  pis!.vec!.forEach((v, i) => assert.equal(`0x${v.bytes}`, w.publicInputs[i]));
});
