"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createProtocol } = require("../qpvm/protocol.cjs");
const { createEnrollmentAdapter } = require("../qpvm/enrollment.cjs");
const { createClockKit } = require("./audit-clock.cjs");
const { createWireKit } = require("./compact-wire.cjs");
const { createPinKit } = require("./plan-pin.cjs");
const { guard, initializeArchive, openArchive } = require("./lms-observer.cjs");
const { initializeSyncArchive, openSyncArchive } = require("./lms-sync-store.cjs");
const { fixture } = require("./lms-retirement-test.cjs");
const { createSyncKit } = require("./lms-sync.cjs");

async function runSecurityTests() {
  let checks = 0;
  const ok = (cond, msg) => {
    if (!cond) throw Error("security-test failed: " + msg);
    checks++;
  };
  const hash = (b) => Uint8Array.from(crypto.createHash("sha256").update(b).digest());
  const p = createProtocol(hash, () => false);
  const wire = createWireKit(p);
  const pins = createPinKit(p, wire, () => false, "PLAN");

  // 1. qpvm/enrollment.cjs fail-open boundary regressions
  {
    const txid = "11".repeat(32);
    const pk = "A".repeat(67);
    const keyId = "key_" + "ab".repeat(48);
    const digest = "22".repeat(64);
    const baseManifest = {
      network: "signet",
      enrollment: {
        outpoint: { txid, vout: 0 },
        receipt_digest: digest,
        public_key: pk,
        key_id: keyId,
        cutoff_height: 110,
        anchor_cutoff_height: 110,
        min_depth: 6,
      },
    };
    const baseReceipt = {
      claim: { format: "qproof-output-v5", qproof_key: pk },
    };
    const makeUpstream = (overrides = {}) => ({
      keyAlgorithm: () => "SLH-DSA-SHA2-128f",
      verifyReceiptSignatures: () => ({
        ok: true,
        digest,
        outpoint: txid + ":0",
        key_id: keyId,
      }),
      confirmations: async () => 10,
      verifyAnchor: async () => ({ ok: true, height: 100, unchecked: null }),
      defaultPolicy: () => ({}),
      rootStanding: async () => ({ status: "standing", key_id: keyId }),
      ...overrides,
    });

    const ad = createEnrollmentAdapter(makeUpstream());
    const valid = await ad.evaluate(
      baseManifest,
      baseReceipt,
      "00",
      { height: 90, pos: 0, branch: [] },
      { receipts: [], complete: false },
      {},
      {}
    );
    ok(valid.status === "standing", "valid enrollment baseline");

    for (const badEnrollment of [
      { min_depth: 0 },
      { min_depth: -1 },
      { min_depth: undefined },
      { min_depth: Number.NaN },
      { min_depth: 10001 },
      { cutoff_height: undefined },
      { cutoff_height: Number.NaN },
      { cutoff_height: -1 },
      { anchor_cutoff_height: undefined },
      { anchor_cutoff_height: Number.NaN },
      { anchor_cutoff_height: -1 },
    ]) {
      const m = {
        ...baseManifest,
        enrollment: { ...baseManifest.enrollment, ...badEnrollment },
      };
      const r = await ad.evaluate(m, baseReceipt, "00", { height: 90 }, {}, {}, {});
      ok(r.status === "rejected", "rejected bad enrollment " + JSON.stringify(badEnrollment));
    }

    ok(
      (await ad.evaluate({ ...baseManifest, network: "mainnet" }, baseReceipt, "00", { height: 90 }, {}, {}, {})).status === "rejected",
      "rejected unsupported network"
    );

    for (const badInc of [null, {}, { height: undefined }, { height: Number.NaN }, { height: -1 }, { height: null }]) {
      const r = await ad.evaluate(baseManifest, baseReceipt, "00", badInc, {}, {}, {});
      ok(r.status === "rejected", "rejected bad fundingInclusion " + JSON.stringify(badInc));
    }

    for (const badConf of [Number.NaN, undefined, -1, 5.5]) {
      const badAd = createEnrollmentAdapter(makeUpstream({ confirmations: async () => badConf }));
      const r = await badAd.evaluate(baseManifest, baseReceipt, "00", { height: 90 }, {}, {}, {});
      ok(r.status === "rejected", "rejected non-integer/NaN confirmations " + String(badConf));
    }

    for (const badAnchor of [
      { ok: true, height: undefined, unchecked: null },
      { ok: true, height: Number.NaN, unchecked: null },
      { ok: true, height: null, unchecked: null },
      { ok: true, height: -1, unchecked: null },
    ]) {
      const badAd = createEnrollmentAdapter(makeUpstream({ verifyAnchor: async () => badAnchor }));
      const r = await badAd.evaluate(baseManifest, baseReceipt, "00", { height: 90 }, {}, {}, {});
      ok(r.status === "rejected", "rejected bad anchor height " + JSON.stringify(badAnchor));
    }

    const skeleton = {
      version: 2,
      inputs: [{ txid, vout: 0, script: "", sequence: 0xfffffffe }],
      outputs: [
        { value: 1000, script: "0020" + "33".repeat(32) },
        { value: 0, script: p.TAG + p.ZERO },
      ],
      locktime: 0,
    };
    const raw = p.encodeTx(skeleton);
    const parsed = p.parse(raw);
    const evidence = {
      status: "VALID_EVIDENCE",
      successor: { epoch: 1, seal: { txid: parsed.txid, vout: 0 }, state_root: "44".repeat(32) },
    };

    const confirmed = await ad.confirm(p, evidence, raw, { height: 120 }, {}, 6);
    ok(confirmed.status === "CONFIRMED_EVIDENCE", "valid confirm baseline");
    ok((await ad.confirm(p, null, raw, { height: 120 }, {}, 6)).status === "UNKNOWN_CHAIN", "null evidence rejected");
    for (const badConf of [Number.NaN, undefined, -1, 6.5]) {
      const badAd = createEnrollmentAdapter(makeUpstream({ confirmations: async () => badConf }));
      const r = await badAd.confirm(p, evidence, raw, { height: 120 }, {}, 6);
      ok(r.status === "UNKNOWN_CHAIN", "confirm rejects NaN/non-integer depth " + String(badConf));
    }
  }

  // 2. settlement/audit-clock.cjs policy validation regressions
  {
    const clock = createClockKit(p);
    const session = "22".repeat(32);
    const anchor_txid = "33".repeat(32);
    const view = {
      anchor_height: 10,
      anchor_txid,
      tip_height: 15,
      complete_from: 10,
      complete_through: 15,
      events: [],
    };
    for (const badPolicy of [
      null,
      { request_window: 3, response_window: 3, min_depth: 0 },
      { request_window: 3, response_window: 3, min_depth: -1 },
      { request_window: 3, response_window: 3, min_depth: Number.NaN },
      { request_window: 3, response_window: 3 },
      { request_window: 0, response_window: 3, min_depth: 2 },
      { request_window: 3, response_window: 0, min_depth: 2 },
      { request_window: 3, response_window: 3, min_depth: 145 },
      { request_window: 3, response_window: 3, min_depth: 2, extra: 1 },
    ]) {
      const r = clock.replay(
        () => ({
          session,
          anchor_txid,
          policy: badPolicy,
          state: () => ({ status: "REQUEST", request: { kind: "opening", index: 0 } }),
          accept: () => ({ status: "REJECTED_RESPONSE" }),
        }),
        view
      );
      ok(r.status === "UNKNOWN_VIEW", "clock rejects invalid policy " + JSON.stringify(badPolicy));
    }
  }

  // 3. settlement/lms-observer.cjs guard() QPR0 DoS scoping and event/proof checks
  {
    const f = fixture(p, wire, pins);
    const { reg, ret, key, a, one, evidence, local, view, event } = f;
    const headObj = {
      pin: reg.id(a.descriptor),
      head: a,
    };
    const mockHistory = {
      public_key: f.trust.public_key,
      load: () => ({ head: headObj }),
    };
    let retiredState = { status: "NO_OBSERVED_REUSE" };
    const observedIds = new Set();
    const mockArchive = {
      key: key(1),
      status: () => retiredState,
      observe: (r) => {
        const v = ret.observe(key(1), r);
        if (!v) return { status: "INVALID_OBSERVATION" };
        observedIds.add(v.id);
        return retiredState;
      },
      importProof: (e) => {
        if (!ret.validate(e, key(1))) return { status: "INVALID_PROOF" };
        retiredState = { status: "LMS_KEY_RETIRED", evidence: e };
        return retiredState;
      },
    };
    const g = guard(mockHistory, mockArchive, reg, ret);

    // Build 150 unrelated QPR0 carriers targeting OTHER LMS keys
    const otherKey = key(2);
    const unrelatedProofs = Array.from({ length: 150 }, (_, i) => ({
      height: 11,
      tx_index: i,
      vout: 0,
      txid: f.h(500 + i),
      script:
        "6a4dd40a51505230" +
        otherKey +
        i.toString(16).padStart(8, "0") +
        "00".repeat(2708),
    }));
    ok(unrelatedProofs[0].script.length === 5552, "unrelated QPR0 carrier length");

    // Selection must NOT be DoSed by 150 unrelated-key QPR0 scripts
    const sel = g.select(local(a), view(15, [...unrelatedProofs, event(one, 12, 200)]));
    ok(sel.status === "LMS_SELECTED", "unrelated QPR0 proofs do not exhaust budget: " + sel.status);

    // Valid QPR0 proof for archive.key after 150 unrelated QPR0 scripts MUST retire key
    const realProofEvent = {
      height: 13,
      tx_index: 201,
      vout: 0,
      txid: f.h(900),
      script: ret.script(evidence),
    };
    const retRes = g.select(local(a), view(15, [...unrelatedProofs, realProofEvent, event(one, 12, 200)]));
    ok(retRes.status === "LMS_KEY_RETIRED", "real QPR0 proof retires key after unrelated noise");

    // Reset state: 129 forged QPR0 scripts targeting archive.key itself MUST fail closed with budget exceeded
    retiredState = { status: "NO_OBSERVED_REUSE" };
    const targetedSpam = Array.from({ length: 129 }, (_, i) => ({
      height: 11,
      tx_index: i,
      vout: 0,
      txid: f.h(700 + i),
      script:
        "6a4dd40a51505230" +
        key(1) +
        i.toString(16).padStart(8, "0") +
        "00".repeat(2708),
    }));
    const budgetRes = g.select(local(a), view(15, targetedSpam));
    ok(budgetRes.status === "OBSERVATION_BUDGET_EXCEEDED", "targeted QPR0 flood hits budget cap");

    // Malformed event.script and non-array view.events fail closed
    ok(
      g.select(local(a), { ...view(15, []), events: [{ height: 11, script: 123 }] }).status === "UNKNOWN_LIFECYCLE",
      "non-string script fails closed"
    );
    ok(
      g.select(local(a), { ...view(15, []), events: null }).status === "UNKNOWN_LIFECYCLE",
      "null events fails closed"
    );

    // Unchecked importProof status cannot abort with INVALID_PROOF
    const failingArchive = {
      ...mockArchive,
      status: () => ({ status: "NO_OBSERVED_REUSE" }),
      importProof: () => ({ status: "INVALID_PROOF" }),
    };
    const g2 = guard(mockHistory, failingArchive, reg, ret);
    const res2 = g2.select(local(a), view(15, [realProofEvent, event(one, 12, 200)]));
    ok(res2.status !== "INVALID_PROOF", "failed importProof does not leak INVALID_PROOF as selection status");
  }

  // 4. qpvm/protocol.cjs verifyOpening dense branch & parse pre-addition money guard
  {
    const trace = [1, 2, 3, 4];
    const t = p.tree(trace);
    const opening = t.opening(0);
    ok(p.verifyOpening(t.root, trace.length, opening), "valid opening baseline");
    const decorated = { ...opening, branch: opening.branch.slice() };
    decorated.branch.extra = 1;
    ok(!p.verifyOpening(t.root, trace.length, decorated), "decorated branch array rejected");
    const sparse = { ...opening, branch: new Array(opening.branch.length) };
    ok(!p.verifyOpening(t.root, trace.length, sparse), "sparse branch array rejected");
  }

  // 5. POSIX storage symlink rejection check (when dir fsync is supported, e.g. Linux/WSL)
  let posixChecked = false;
  if (process.platform !== "win32") {
    const f = fixture(p, wire, pins);
    const sync = createSyncKit(p, wire, f.reg, f.ret);
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "qpvm-sec-"));
    try {
      const aDir = path.join(root, "archive");
      initializeArchive(aDir, f.key(1), f.ret);
      const target = path.join(root, "outside.json");
      fs.writeFileSync(target, fs.readFileSync(path.join(aDir, "key.json")));
      fs.unlinkSync(path.join(aDir, "key.json"));
      fs.symlinkSync(target, path.join(aDir, "key.json"));
      let rejected = false;
      try {
        openArchive(aDir, f.key(1), f.ret);
      } catch {
        rejected = true;
      }
      ok(rejected, "lms-observer rejects symlinked archive file");

      const sDir = path.join(root, "sync");
      initializeSyncArchive(sDir, f.key(1), sync, f.ret);
      const sTarget = path.join(root, "snap-outside.json");
      fs.writeFileSync(sTarget, fs.readFileSync(path.join(sDir, "snapshot.json")));
      fs.unlinkSync(path.join(sDir, "snapshot.json"));
      fs.symlinkSync(sTarget, path.join(sDir, "snapshot.json"));
      let sRejected = false;
      try {
        openSyncArchive(sDir, f.key(1), sync, f.ret);
      } catch {
        sRejected = true;
      }
      ok(sRejected, "lms-sync-store rejects symlinked snapshot file");
      posixChecked = true;
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  }

  return { status: "PASS", checks, posix_symlink_checks: posixChecked };
}

runSecurityTests()
  .then((r) => console.log(JSON.stringify(r, null, 2)))
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  });
