import { useState } from "react";
import { KIND_LABEL } from "../../data/seed";
import { useShellStore } from "../../store/ShellStore";
import type { TemplateItem } from "../../types";
import { Badge, Button, EmptyHint, Modal, Panel, PanelHeader } from "../ui/primitives";

export default function TemplatesView() {
  const { templates, openWizard, account, goGlobal } = useShellStore();
  const [filter, setFilter] = useState<"all" | "official" | "cloud" | "local">("all");
  const [preview, setPreview] = useState<TemplateItem | null>(null);

  const list = templates.filter((t) => filter === "all" || t.source === filter);

  return (
    <div className="mx-auto max-w-4xl space-y-4 animate-fade-up">
      <div className="flex flex-wrap gap-2">
        {(
          [
            ["all", "全部"],
            ["official", "官方免费"],
            ["cloud", "云端授权"],
            ["local", "本地包"],
          ] as const
        ).map(([id, label]) => (
          <Button
            key={id}
            size="sm"
            variant={filter === id ? "primary" : "secondary"}
            onClick={() => setFilter(id)}
          >
            {label}
          </Button>
        ))}
      </div>

      <Panel>
        <PanelHeader
          title="模板目录"
          desc="选择模板后进入新建向导；云端模板需登录会员。"
        />
        <div className="divide-y divide-ink-100">
          {list.length === 0 && (
            <div className="p-4">
              <EmptyHint>当前筛选下没有模板</EmptyHint>
            </div>
          )}
          {list.map((t) => (
            <div key={t.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-ink-900">{t.name}</span>
                  <Badge>{KIND_LABEL[t.kind]}</Badge>
                  <Badge tone={t.source === "official" ? "good" : t.source === "cloud" ? "accent" : "neutral"}>
                    {t.source === "official" ? "官方" : t.source === "cloud" ? "云端" : "本地"}
                  </Badge>
                </div>
                <p className="mt-1 text-sm text-ink-500">{t.summary}</p>
              </div>
              <Button variant="secondary" size="sm" onClick={() => setPreview(t)}>
                预览
              </Button>
              <Button
                size="sm"
                onClick={() => {
                  if (t.requiresLogin && !account.loggedIn) {
                    goGlobal("account");
                    return;
                  }
                  openWizard(t.id);
                }}
              >
                使用
              </Button>
            </div>
          ))}
        </div>
      </Panel>

      <Modal
        open={!!preview}
        onClose={() => setPreview(null)}
        title={preview?.name ?? "模板预览"}
        footer={
          <>
            <Button variant="secondary" onClick={() => setPreview(null)}>
              关闭
            </Button>
            <Button
              onClick={() => {
                if (!preview) return;
                if (preview.requiresLogin && !account.loggedIn) {
                  setPreview(null);
                  goGlobal("account");
                  return;
                }
                const id = preview.id;
                setPreview(null);
                openWizard(id);
              }}
            >
              用此模板创建
            </Button>
          </>
        }
      >
        {preview && (
          <div className="space-y-3 text-sm text-ink-700">
            <p>{preview.summary}</p>
            <ul className="space-y-1.5 rounded-lg border border-ink-100 bg-ink-50/70 px-3 py-3">
              <li>类型：{KIND_LABEL[preview.kind]}</li>
              <li>来源：{preview.source}</li>
              <li>会写入：项目骨架、workspace 配方、示例 run.json</li>
              <li>不会：污染系统全局环境、直连生产服务器</li>
            </ul>
            {preview.requiresLogin && !account.loggedIn && (
              <p className="text-amber-800">使用前需要先登录会员账号。</p>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
