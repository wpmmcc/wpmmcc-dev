import { FileCheck2, Lock, Receipt, Scale, ShieldCheck, X } from "lucide-react";
import { TEMPLATE_PACKAGE_MAX_MIB } from "../api";

export type LegalTabId =
  | "terms"
  | "privacy"
  | "refund"
  | "template_safety"
  | "oss_compliance";

interface Props {
  open: boolean;
  activeTab: LegalTabId;
  onSelectTab: (tab: LegalTabId) => void;
  onClose: () => void;
}

export const LEGAL_TABS: Array<{
  id: LegalTabId;
  title: string;
  icon: typeof Scale;
}> = [
  { id: "terms", title: "《服务条款》", icon: Scale },
  { id: "privacy", title: "《隐私政策》", icon: Lock },
  { id: "refund", title: "《退款与计费政策》", icon: Receipt },
  { id: "template_safety", title: "《创作者模板安全规范》", icon: ShieldCheck },
  {
    id: "oss_compliance",
    title: "《开源许可合规声明 (零 OpenSSL)》",
    icon: FileCheck2,
  },
];

export default function LegalComplianceModal({
  open,
  activeTab,
  onSelectTab,
  onClose,
}: Props) {
  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="法律合规与开源许可声明"
    >
      <div className="flex max-h-[88vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
        {/* Modal Header */}
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div>
            <h2 className="text-base font-bold text-slate-900">
              wpmmcc-dev 法律条约、商业政策与开源合规公示
            </h2>
            <p className="text-xs text-slate-500">
              Public Beta 合规门禁文档 · 适用于桌面端、CLI/MCP 与官网商业控制面
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            aria-label="关闭合规弹窗"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Tabs */}
        <div className="flex flex-wrap gap-1.5 border-b border-slate-200 bg-slate-50 px-6 py-3 text-xs">
          {LEGAL_TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-medium transition ${
                  active
                    ? "bg-slate-900 text-white shadow-sm"
                    : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {tab.title}
              </button>
            );
          })}
        </div>

        {/* Content Body */}
        <div className="flex-1 space-y-4 overflow-y-auto px-6 py-5 text-xs leading-relaxed text-slate-700">
          {activeTab === "terms" && (
            <div className="space-y-3">
              <h3 className="text-sm font-bold text-slate-900">《服务条款》</h3>
              <p>
                欢迎使用 <strong>wpmmcc-dev</strong> 本地多环境开发工作台及轻云端商业服务。使用本产品即表示您同意遵守以下核心条款：
              </p>
              <ul className="list-disc space-y-1.5 pl-5">
                <li>
                  <strong>免费端永久免登录原则：</strong>
                  本地硬件体检（hw-advisor）、多语言私有运行时（runtime-mgr）、本地容器编排、CLI/MCP 工具调用、标准交付导出与公开免费模板（free_public）获取均永久免登录、支持离线使用。
                </li>
                <li>
                  <strong>Pro 商业会员权益边界：</strong>
                  订阅 $15/年 Pro 会员后，单个账号享有：发布最多 100 个云端模板、单模板万级以上指定付费授权（ACL）、创建或加入最多 100 个共享项目（每项目最多 5 名有效付费成员）、每年包含 1 TB 官方计量中转流量（10 Mbps 限速保护），以及最多 5 台设备同时在线的活跃会话配额。
                </li>
                <li>
                  <strong>账号安全与禁止滥用：</strong>
                  禁止共享、转租或倒卖单人账号会话，禁止通过平台上传恶意脚本、侵权内容或对中转集群实施流量攻击；违规账号一经查实将被管理员置为 banned 状态并终止分发权限。
                </li>
              </ul>
            </div>
          )}

          {activeTab === "privacy" && (
            <div className="space-y-3">
              <h3 className="text-sm font-bold text-slate-900">《隐私政策》</h3>
              <p>
                <strong>wpmmcc-dev</strong> 秉持“本地文件即真源、云端零业务代码留存”的最小化数据收集架构：
              </p>
              <ul className="list-disc space-y-1.5 pl-5">
                <li>
                  <strong>本地代码与密钥绝不上云：</strong>
                  您的项目源码、workspace.toml、本地数据库卷及 .env 明文凭据仅存放在您本机工作区与 ~/.wpmmcc-dev/ 目录中；交付打包前系统内置秘密扫描防火墙拦截潜在密钥泄漏。
                </li>
                <li>
                  <strong>端到端加密 P2P 协同（E2EE）：</strong>
                  共享协同采用用户态 iroh QUIC 协议与端侧 Ed25519 / TLS 1.3 加密；即便数据包因对称 NAT 回落至官方计量中转服务器，中转节点亦无法解密项目代码或消息正文。
                </li>
                <li>
                  <strong>云端存储的数据范围：</strong>
                  云端控制面仅保存注册邮箱、PBKDF2-SHA256 强哈希口令摘要、设备会话列表（支持您在官网随时一键下线任意设备）、订单流水、您主动发布的模板包及 P2P 瞬时信令地址向量（NodeId）。
                </li>
              </ul>
            </div>
          )}

          {activeTab === "refund" && (
            <div className="space-y-3">
              <h3 className="text-sm font-bold text-slate-900">《退款与计费政策》</h3>
              <ul className="list-disc space-y-1.5 pl-5">
                <li>
                  <strong>透明定价体系：</strong>
                  专业会员（Pro）按年计费 <strong>$15.00 / 年</strong>（membership_annual_15usd）；中转增值流量包 <strong>$3.00 / 1 TB</strong>（relay_topup_1tb_3usd，仅有效 Pro 会员可购，跨期不过期）。
                </li>
                <li>
                  <strong>多通道收银与电子收据：</strong>
                  支持 Stripe、支付宝与微信支付，所有异步通知均强制执行防重放与 HMAC/签名校验，核销后即时签发可查询、可打印的电子收据。
                </li>
                <li>
                  <strong>原路退款与权益原子回收：</strong>
                  对于符合退款条件且经核验的退款请求（通过支付渠道 charge.refunded / TRADE_CLOSED / REFUND.SUCCESS 回调或管理员后台原子退款），订单将立即转为 refunded，同时系统自动收回对应年度会员期限与未消耗的 1 TB 中转额度（MAX(0, topup - 1TB)）。中转额度耗尽或回收后，P2P 直连协同与本地功能依然免费畅通。
                </li>
              </ul>
            </div>
          )}

          {activeTab === "template_safety" && (
            <div className="space-y-3">
              <h3 className="text-sm font-bold text-slate-900">《创作者模板安全规范》</h3>
              <ul className="list-disc space-y-1.5 pl-5">
                <li>
                  <strong>.tplpkg 规范结构与体积上限：</strong>
                  模板须打包为标准 .tplpkg（.tar.zst 归档），单包体积严格限制在 <strong>1 B ~ {TEMPLATE_PACKAGE_MAX_MIB} MiB</strong> 之间；禁止打入语言运行时二进制、node_modules/、.venv/、target/ 及大模型权重（*.gguf、*.safetensors）。
                </li>
                <li>
                  <strong>严禁恶意路径与硬编码密钥：</strong>
                  所有上传包均经过服务端安全审计扫描（security_scan_json），自动拦截 ../ 路径穿越（Zip-Slip）、符号链接逃逸、疑似私钥/API Key 泄漏及高危诱导执行脚本。
                </li>
                <li>
                  <strong>审核状态与下架机制：</strong>
                  模板分发受 review_status（pending_review / approved / rejected / suspended）管控；对于违规模板平台有权立即暂停分发（suspend）并记录完整审计轨迹。指定付费模板（designated_paid）的 CSV/兑换码/Webhook 被授权人须为有效 Pro 会员。
                </li>
              </ul>
            </div>
          )}

          {activeTab === "oss_compliance" && (
            <div className="space-y-3">
              <h3 className="text-sm font-bold text-slate-900">
                《开源许可合规声明 (零 OpenSSL)》
              </h3>
              <p>
                wpmmcc-dev 全仓在工程构建期与 CI 中通过 cargo-deny（deny.toml）强制执行商业开源许可防火墙与零 OpenSSL 门禁：
              </p>
              <ul className="list-disc space-y-1.5 pl-5">
                <li>
                  <strong>零 OpenSSL 强制约束：</strong>
                  deny.toml 显式封禁 openssl 与 openssl-sys 依赖树；全系统 TLS、HTTPS 客户端、PostgreSQL 连接及签名校验全部采用纯 Rust / ring 生态（rustls、sqlx tls-rustls-ring-webpki、reqwest rustls-tls、ring、sha2、blake3），同时开启 #![forbid(unsafe_code)] 内存安全红线。
                </li>
                <li>
                  <strong>核心安全区宽松许可证白名单：</strong>
                  核心桌面端、CLI/MCP、内核与云端服务仅允许 MIT、MIT-0、Apache-2.0、Apache-2.0 WITH LLVM-exception、BSD-2-Clause、BSD-3-Clause、ISC、Zlib、Unicode-3.0、BSL-1.0、CC0-1.0、0BSD、Unlicense、CDLA-Permissive-2.0（MPL-2.0 仅严格隔离用于平台/UI 传递依赖及可选串口边界）。
                </li>
                <li>
                  <strong>零 GPL / AGPL 源码捆绑与纯离线交付边界：</strong>
                  外部开源或独立系统（如 Forgejo、Plane 等任务协同平台，以及 1Panel、Komodo、Coolify 等用户自有部署面板）绝不嵌入源码或随客户端捆绑分发；其中 Forgejo / Plane 仅在用户主动配置时通过标准 HTTP REST API 进行需求与 Issue 同步，而生产部署仅在本地导出标准离线交付包与 DEPLOY.md 指引，绝不连接用户生产服务器或发起远程面板部署触发。
                </li>
              </ul>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-6 py-3 text-xs">
          <span className="text-slate-500">
            如对合规条款有疑问或需提交违规模板举报，请联系安全合规团队：security@wpmmcc.dev
          </span>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg bg-slate-900 px-4 py-1.5 font-semibold text-white hover:bg-slate-800"
          >
            我已知悉
          </button>
        </div>
      </div>
    </div>
  );
}
