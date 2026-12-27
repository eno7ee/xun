// View for the XUDP registry model. Labels use the registry's own
// vocabulary (entry lifecycle, session lifecycle), not TLA+ names.
//
// The two session slots are symmetric, so a state is named by the entry
// plus the multiset of session phases. A session that is idle and one
// that has ended hold nothing in the entry, so they share one label; the
// chart does not need to show how many slots a run has consumed.
// Punctuation stays ASCII: the Mermaid backend encodes non-ASCII
// punctuation as numeric entities.

const entryText = (e) => {
  if (e.status === "absent") return "无上游";
  if (e.status === "init") return e.up ? "占位中(旧上游仍握着)" : "占位中(未拨通)";
  if (e.status === "active") return "上游在册";
  return "上游待回收";
};

const phaseText = {
  idle: "无会话",
  mounting: "拨号中",
  active: "转发中",
  winding: "收尾中",
  ended: "无会话",
};

export const title = "XUDP 上游注册表: 两个会话共用一个 Global ID 条目";

export const state = (v) => {
  const counts = new Map();
  for (const p of Object.values(v.phase)) {
    const t = phaseText[p];
    counts.set(t, (counts.get(t) ?? 0) + 1);
  }
  const parts = [...counts]
    .sort(([a], [b]) => a.localeCompare(b, "zh"))
    .map(([t, n]) => (n > 1 ? `${t}x${n}` : t));
  return `${entryText(v.entry)} | ${parts.join(", ")}`;
};

const labels = {
  BeginMountNew: "会话发起挂载, 占位新上游",
  BeginMountInitializing: "另一会话仍在拨号, 本次会话结束",
  BeginMountHit: "会话复用在册上游, 旧转发者让出",
  BeginMountRevive: "会话复用待回收上游",
  ActivateOwn: "拨号成功, 上游与路由入册",
  ActivateRejected: "占位已失效, 挂载被拒",
  MountFailedRemove: "拨号失败, 删除自己的占位",
  Sweep: "到期上游被清理",
};

export const step = (action, from, to) => {
  const name = String(action).replace(/\s*\(.*$/, "").trim();
  if (name === "Detach") {
    if (to.entry.status === "expiring") return "转发者收尾, 交还上游";
    if (from.entry.status === "active") return "旧转发者离场, 上游已易主";
    return "旧转发者离场";
  }
  return labels[name] ?? null;
};
