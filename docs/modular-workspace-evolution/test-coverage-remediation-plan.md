# 测试覆盖补齐计划（P0–P2）

| 属性 | 值 |
|---|---|
| 触发 | 本机/CI 对 UI·CLI·应用·官网·Mock·业务/财务 覆盖审计 |
| 范围 | **只补测试与诚实断言**；不扩生产签名/真实支付/公网 NAT |
| 入口脚本 | `scripts/verify-core-product-gaps-e2e.py` |
| CI | Fast：gaps + skills quality + portal download/honesty；Nightly 已含 beginner/containers |

## 缺口 → 优先级

| Pri | ID | 缺口 | 落地 |
|---|---|---|---|
| P0 | FIT | Fit Recommended/Saved/Effective + deny CTA | CLI `hw profile` / `fit-policy-*` / `fit-evaluate` in gaps script |
| P0 | DEMO | 黄金路径 demo run→preview→stop/purge | `cargo test` fake-env + wordpress；gaps 调 filter |
| P0 | SKILL | official skills quality + catalog/import | `verify-official-skills-quality.py` + CLI smoke → CI Fast |
| P0 | RECOV | `failure_stage` / `recovery_action` | recovery_cta 单测扩面；blocked demo 断言 |
| P1 | PORTAL | honesty triad + `available:false` | portal unit + CDP R03 |
| P1 | FIN | 财务表面证据显式化 | portal e2e finance surface check ids |
| P1 | FLOW | `run-product-qa-flow` 进 CI | suite `ci-smoke`（P3+P4，免 portal 预检） |
| P2 | PIPE | GAP-FLOW-03 pipefail | flow 报告 exit + wrapper `set -o pipefail` |
| P2 | MATRIX | 矩阵诚实声明 | panorama 11 + generate 脚本备注「历史 vs 活计数」 |
| P2 | SSH | first-trust pin UI | desktop testids + t11 扩展 |

## 验收

1. 本地：`python3 scripts/verify-core-product-gaps-e2e.py --bin-dir target/debug`
2. CI Fast 新增步骤全绿
3. `run-product-qa-flow.py --suite ci-smoke` exit 与 JSON `ok` 一致（pipefail）
4. 不把「签名安装包 available:false」误报成产品不可用

## 明确不做

- 真实 Stripe/支付宝/微信商户、六平台公证、公网对称 NAT、R4 人工签发
