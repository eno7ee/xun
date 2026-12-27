import { type Break, readVerdict } from "./frontends/verdict.ts";
import { type Outcome, type Part, RERUN_STATES, type Rule, ruleKey, type Stop, type Verdict } from "./ir.ts";

type Round = {
  status: number | null;
  messages: Iterable<Part>;
  stop: () => Stop;
  tail: () => string;
};

const exitClass = (status: number | null): 0 | 1 | 2 =>
  status === 0 ? 0 : status === 11 || status === 12 || status === 13 ? 1 : 2;

const brokenRule = (rules: Rule[], broke: Break) => {
  if (broke.kind === "temporal") return undefined;
  for (const rule of rules)
    if (rule.kind === broke.kind && (broke.kind === "deadlock" || rule.name === broke.name))
      return rule;
  if (broke.kind === "invariant")
    return rules.find((rule) => rule.kind === "property" && rule.name === broke.name);
};

export async function judge(
  specFile: string,
  all: Rule[],
  run: (group: Rule[], bounded: boolean) => Promise<Round>,
) {
  const verdicts = new Map<string, Verdict>();
  const pending = (rule: Rule) => !verdicts.has(ruleKey(rule));
  const decide = (rule: Rule, outcome: Outcome, messages?: Iterable<Part>) =>
    verdicts.set(ruleKey(rule), { rule, outcome, messages });
  const groups = [all];
  const states = { distinct: 0, initial: 0, complete: false, cut: false };
  let first: Round | undefined;
  let stop: Stop | undefined;
  while (groups.length) {
    const group = groups[0].filter(pending);
    if (first && !group.length) {
      groups.shift();
      continue;
    }
    const bounded = first !== undefined && !states.complete;
    const round = await run(group, bounded);
    first ??= round;
    const { broke, distinct, initial, hasStats } = readVerdict(round.messages);
    states.distinct = Math.max(states.distinct, distinct);
    states.initial = Math.max(states.initial, initial);
    if (exitClass(round.status) === 2) {
      stop = round.stop();
      break;
    }
    const rule = broke && brokenRule(group, broke);
    const cut = bounded && distinct >= RERUN_STATES;
    if (rule) decide(rule, "broken", round.messages);
    else if (bounded && (cut || !hasStats) && (round.status === 0 || broke?.kind === "temporal")) {
      states.cut ||= cut;
      for (const rule of group) decide(rule, "not checked");
    } else if (round.status === 0) {
      states.complete = true;
      for (const rule of group) decide(rule, "holds");
    } else {
      const properties = group.filter((rule) => rule.kind === "property");
      if (broke && broke.kind !== "temporal")
        throw new Error(
          `TLC reported a violation outside the checked group on ${specFile}: ${"name" in broke ? broke.name : broke.kind}\n${round.tail()}`,
        );
      if (!broke || !properties.length)
        throw new Error(
          `TLC exited ${round.status} on ${specFile}, but its output names no rule that broke:\n${round.tail()}`,
        );
      const rest = group.filter((rule) => rule.kind !== "property");
      states.complete = true;
      for (const rule of rest) decide(rule, "holds");
      if (properties.length === 1) decide(properties[0], "broken", round.messages);
      else groups.splice(0, 1, ...properties.map((rule) => [rule]));
    }
  }
  for (const rule of all) if (pending(rule)) decide(rule, "not checked");
  if (!first) throw new Error("missing initial TLC run");
  return { exit: exitClass(first.status), messages: first.messages, stop, states, verdicts };
}
