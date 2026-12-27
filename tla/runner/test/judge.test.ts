import assert from "node:assert/strict";
import test from "node:test";
import { EC, RERUN_STATES, type Rule, ruleKey } from "../ir.ts";
import { judge } from "../judge.ts";

const inv: Rule = { kind: "invariant", name: "Safe" };
const p: Rule = { kind: "property", name: "P" };
const q: Rule = { kind: "property", name: "Q" };
const msg = (code: number, text = "") => ({ code, level: 1, body: [text] });
const violation = (name: string) =>
  msg(EC.TLC_INVARIANT_VIOLATED_BEHAVIOR, `Invariant ${name} is violated.`);
const temporal = msg(EC.TLC_TEMPORAL_PROPERTY_VIOLATED);
const limit = msg(EC.TLC_STATS, `${RERUN_STATES} distinct states found`);

function round(status: number | null, ...messages: ReturnType<typeof msg>[]) {
  return { status, messages, stop: () => ({ status, message: "stopped" }), tail: () => "tail" };
}

async function replay(rules: Rule[], ...runs: ReturnType<typeof round>[]) {
  const calls: [Rule[], boolean][] = [];
  const result = await judge("Demo.tla", rules, async (group, bounded) => {
    calls.push([group, bounded]);
    const next = runs.shift();
    assert.ok(next, "unexpected rerun");
    return next;
  });
  assert.equal(runs.length, 0);
  const outcomes = rules.map((rule) => result.verdicts.get(ruleKey(rule))?.outcome);
  return { ...result, calls, outcomes };
}

test("temporal split keeps the initial exit and each failing round's evidence", async () => {
  const first = round(13, temporal);
  const later = round(12, temporal);
  const r = await replay([inv, p, q], first, later, round(0));
  assert.deepEqual(r.calls, [[[inv, p, q], false], [[p], false], [[q], false]]);
  assert.deepEqual(r.outcomes, ["holds", "broken", "holds"]);
  assert.equal(r.exit, 1);
  assert.equal(r.messages, first.messages);
  assert.equal(r.verdicts.get(ruleKey(p))?.messages, later.messages);
  assert.equal(r.states.complete, true);
});

test("named failures precede the bound; capped success and temporal failures prove nothing", async () => {
  for (const last of [round(0, limit), round(13, temporal, limit)]) {
    const r = await replay(
      [inv, p, q],
      round(11, violation("Safe"), msg(EC.TLC_INIT_GENERATED1, "3 distinct states generated")),
      round(11, violation("P"), limit),
      last,
    );
    assert.deepEqual(r.calls, [[[inv, p, q], false], [[p, q], true], [[q], true]]);
    assert.deepEqual(r.outcomes, ["broken", "broken", "not checked"]);
    assert.deepEqual(r.states, { distinct: RERUN_STATES, initial: 3, complete: false, cut: true });
    assert.equal(r.exit, 1);
  }
});

test("a rerun error stops pending groups without replacing the first exit", async () => {
  const r = await replay([inv, p, q], round(13, temporal), round(null, violation("P")));
  assert.equal(r.exit, 1);
  assert.deepEqual(r.stop, { status: null, message: "stopped" });
  assert.deepEqual(r.outcomes, ["holds", "not checked", "not checked"]);
});

test("a bounded rerun needs final statistics, not merely an initial state count", async () => {
  const other: Rule = { kind: "invariant", name: "Other" };
  const init = msg(EC.TLC_INIT_GENERATED1, "3 distinct states generated");
  const first = round(11, violation("Safe"));
  for (const last of [round(0, init), round(13, temporal, init), round(13, temporal, limit)]) {
    const r = await replay([inv, other, p, q], first, last);
    assert.deepEqual(r.outcomes, ["broken", "not checked", "not checked", "not checked"]);
    assert.equal(r.states.complete, false);
  }
  const below = msg(EC.TLC_STATS, `${RERUN_STATES - 1} distinct states found`);
  const r = await replay([inv, other, p, q], first, round(13, temporal, below), round(0), round(13, temporal));
  assert.deepEqual(r.calls, [[[inv, other, p, q], false], [[other, p, q], true], [[p], false], [[q], false]]);
  assert.deepEqual(r.outcomes, ["broken", "holds", "holds", "broken"]);
  assert.equal(r.states.complete, true);
  assert.equal(r.states.cut, false);
});

test("empty checks still run; first errors and unidentified violations stay distinct", async () => {
  assert.equal((await replay([], round(0))).exit, 0);
  const r = await replay([inv], round(1));
  assert.equal(r.exit, 2);
  assert.deepEqual(r.outcomes, ["not checked"]);
  await assert.rejects(replay([inv], round(11)), /names no rule that broke:\ntail/);
});

test("an unmatched named violation cannot condemn the only remaining property", async () => {
  await assert.rejects(
    replay([inv, p], round(11, violation("Safe")), round(11, violation("Safe"))),
    /outside the checked group on Demo.tla: Safe\ntail/,
  );
});
