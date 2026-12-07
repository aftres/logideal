// D-44 结构化面值 —— 纯函数测试（零依赖，node:assert）
// 这里只测「金额会不会算错」：整数字符串、不可拆禁中间比例、向下取整绝不超付。
import { strict as assert } from 'node:assert';
import { normalizeValue, releaseAmount, sameValue, describeValue } from '../src/index.js';

// 1) 缺省 = 一份文件（现有单子托管的就是一份文件，这是事实不是猜测）
assert.deepEqual(normalizeValue(null), { kind: 'file', amount: '1', unit: null, minConf: null });

// 2) 合法形状
assert.deepEqual(
  normalizeValue({ kind: 'coin', amount: '100000', unit: 'sat' }),
  { kind: 'coin', amount: '100000', unit: 'sat', minConf: 1 }, // 币默认 1 确认（0 确认可被 RBF）
);
assert.deepEqual(
  normalizeValue({ kind: 'coin', amount: 5, unit: 'USDT', minConf: 0 }),
  { kind: 'coin', amount: '5', unit: 'USDT', minConf: 0 },
);
assert.deepEqual(normalizeValue({ kind: 'token', amount: '1' }), { kind: 'token', amount: '1', unit: null, minConf: null });

// 3) 挂单就拒的非法形状（错误必须是一句话，能直接给人看）
const bad = [
  [{ kind: 'coin', amount: '1.5', unit: 'sat' }, /digits only/],
  [{ kind: 'coin', amount: '1e3', unit: 'sat' }, /digits only/],
  [{ kind: 'coin', amount: '-5', unit: 'sat' }, /digits only/],
  [{ kind: 'coin', amount: '0', unit: 'sat' }, /greater than 0/],
  [{ kind: 'coin', amount: '1000' }, /requires a unit/],
  [{ kind: 'file', amount: '2' }, /indivisible/],
  [{ kind: 'token', amount: '3' }, /indivisible/],
  [{ kind: 'file', amount: '1', unit: 'sat' }, /must not carry a unit/],
  [{ kind: 'file', amount: '1', minConf: 2 }, /only applies to kind=coin/],
  [{ kind: 'coin', amount: '10', unit: 'sat', minConf: 1.5 }, /integer >= 0/],
  [{ kind: 'cash', amount: '1' }, /value\.kind must be one of/],
  ['100 coins', /must be an object/],
];
for (const [input, re] of bad) assert.throws(() => normalizeValue(input), re, JSON.stringify(input));

// 4) 部分放行：比例 × 数量，向下取整，绝不超付
assert.equal(releaseAmount({ kind: 'coin', amount: '100000', unit: 'sat' }, 1), '100000');
assert.equal(releaseAmount({ kind: 'coin', amount: '100000', unit: 'sat' }, 0), '0');
assert.equal(releaseAmount({ kind: 'coin', amount: '100000', unit: 'sat' }, 0.4), '40000');
assert.equal(releaseAmount({ kind: 'coin', amount: '100', unit: 'sat' }, 0.15), '15');
assert.equal(releaseAmount({ kind: 'coin', amount: '100', unit: 'sat' }, 0.333), '33', '向下取整');
assert.equal(releaseAmount({ kind: 'coin', amount: '7', unit: 'sat' }, 0.5), '3', '绝不四舍五入多付');
assert.equal(releaseAmount(null, 1), '1', '老单默认一份文件');

// 5) 不可拆资产：只认 0 / 1，中间比例当场拒
assert.equal(releaseAmount({ kind: 'file', amount: '1' }, 1), '1');
assert.equal(releaseAmount({ kind: 'file', amount: '1' }, 0), '0');
assert.throws(() => releaseAmount({ kind: 'file', amount: '1' }, 0.5), /indivisible/);
assert.throws(() => releaseAmount({ kind: 'token', amount: '1' }, 0.01), /indivisible/);

// 6) 比例本身非法 / 小到算不出来
assert.throws(() => releaseAmount({ kind: 'coin', amount: '10', unit: 'sat' }, 1.5), /between 0 and 1/);
assert.throws(() => releaseAmount({ kind: 'coin', amount: '10', unit: 'sat' }, -0.1), /between 0 and 1/);
assert.throws(() => releaseAmount({ kind: 'coin', amount: '1', unit: 'sat' }, 0.001), /rounds down to 0/);

// 7) 同一性比较（导入卡片时用来判断是不是同一张单）
assert.ok(sameValue({ kind: 'coin', amount: '10', unit: 'sat' }, { kind: 'coin', amount: '10', unit: 'sat', minConf: 1 }));
assert.ok(!sameValue({ kind: 'coin', amount: '10', unit: 'sat' }, { kind: 'coin', amount: '11', unit: 'sat' }));
assert.ok(!sameValue({ kind: 'coin', amount: '10', unit: 'sat' }, { kind: 'coin', amount: '10', unit: 'USDT' }));

// 8) 人看的一行
assert.equal(describeValue({ kind: 'coin', amount: '2500', unit: 'sat' }), '2500 sat');
assert.equal(describeValue(null), '1 份（file）');

console.log('✅ value (structured face value) passed (default/valid/reject-12/partial-floor/indivisible/ratio-bounds/same/describe)');
