// View for the Vision inner-TLS detector model. Labels use the filter's own
// vocabulary: the record being inspected, what has been seen in it, and
// what the filter decided. The reader is whoever tunes the sniffer.

export const title = "Vision 内层判定器: 分片 ServerHello 的跨块累计";

export const state = (v) => {
  const record = `${v.rl}B 记录, ${v.aead ? "AEAD 套件" : "非 AEAD 套件"}`;
  const seen = [
    v.cipherSeen ? "已见 cipher" : "未见 cipher",
    v.markerSeen ? "已见 supported_versions" : "未见 supported_versions",
  ].join(", ");
  const end = v.frozen
    ? `判定: ${v.xtls ? "启用直通" : "不启用直通"}`
    : v.budget === 0
      ? "预算耗尽, 放弃检查"
      : `已收 ${v.pos}/${v.rl}B, 剩余 ${v.budget} 块`;
  return `${record} | ${seen} | ${end}`;
};

export const step = (action, from, to) => {
  const text = String(action);
  if (text.includes("Feed") || text === "Next") {
    // TLC names an existential action Next; a read moves the stream offset.
    if (to.pos > from.pos) return "又读来一块";
  }
  return null;
};
