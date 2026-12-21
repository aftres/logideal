// 规范 JSON（canonical JSON）：对象键按 Unicode 码点升序递归排列、紧凑无空格、undefined 键省略。
// 用途：跨机卡片的签名载荷。本地 sign() 直接 JSON.stringify，依赖键的插入顺序；两台机器
// 各自解析再序列化可能变序 → 签名失效。跨机一律先 canonicalize 再签。
// 唯一实现放在这里；schema/index.js 与 src/peer.js 都引用它，避免两份实现漂移。
const byCodePoint = (a, b) => {
  const aa = [...a];
  const bb = [...b];
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = aa[i].codePointAt(0) - bb[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return aa.length - bb.length;
};

const sortValue = (v) => {
  if (Array.isArray(v)) return v.map(sortValue);
  if (v !== null && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort(byCodePoint)) {
      if (v[k] === undefined) continue;
      out[k] = sortValue(v[k]);
    }
    return out;
  }
  return v;
};

export function canonicalize(value) {
  return JSON.stringify(sortValue(value));
}
