import { useEffect, useMemo, useState } from "react";
import { KIND_LABEL } from "../data/seed";
import { useShellStore } from "../store/ShellStore";
import type { ProjectKind } from "../types";
import { Button, Field, Modal, Select, TextInput } from "./ui/primitives";

const KINDS: ProjectKind[] = ["web", "script", "ai-llm", "monorepo"];

export default function CreateProjectWizard() {
  const {
    wizardOpen,
    closeWizard,
    createProject,
    templates,
    selectedTemplateId,
    account,
  } = useShellStore();

  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<ProjectKind>("web");
  const [templateId, setTemplateId] = useState("");
  const [baseDir, setBaseDir] = useState("~/Projects");

  useEffect(() => {
    if (!wizardOpen) return;
    const t = templates.find((x) => x.id === selectedTemplateId) ?? null;
    setStep(1);
    setTemplateId(selectedTemplateId ?? "");
    setKind(t?.kind ?? "web");
    setName(t ? t.name : "");
    setBaseDir("~/Projects");
  }, [wizardOpen, selectedTemplateId, templates]);

  const selected = useMemo(
    () => templates.find((t) => t.id === templateId) ?? null,
    [templateId, templates]
  );

  const blocked = !!(selected?.requiresLogin && !account.loggedIn);

  function resetAndClose() {
    setStep(1);
    closeWizard();
  }

  function next() {
    if (step === 1) {
      if (!name.trim() || blocked) return;
      setKind(selected?.kind ?? kind);
      setStep(2);
      return;
    }
    if (step === 2) {
      if (!baseDir.trim()) return;
      setStep(3);
      return;
    }
    createProject({
      name: name.trim(),
      kind: selected?.kind ?? kind,
      templateId: templateId || undefined,
      baseDir,
    });
    setStep(1);
  }

  return (
    <Modal
      open={wizardOpen}
      onClose={resetAndClose}
      title="新建项目"
      wide
      footer={
        <>
          <Button
            variant="secondary"
            onClick={step === 1 ? resetAndClose : () => setStep((s) => (s === 3 ? 2 : 1))}
          >
            {step === 1 ? "取消" : "上一步"}
          </Button>
          <Button
            onClick={next}
            disabled={
              (step === 1 && (!name.trim() || blocked)) ||
              (step === 2 && !baseDir.trim())
            }
          >
            {step === 3 ? "创建并进入项目" : "下一步"}
          </Button>
        </>
      }
    >
      <div className="mb-4 flex gap-2">
        {[1, 2, 3].map((n) => (
          <div
            key={n}
            className={`h-1.5 flex-1 rounded-full ${n <= step ? "bg-accent" : "bg-ink-100"}`}
          />
        ))}
      </div>

      {step === 1 && (
        <div className="space-y-4">
          <Field label="项目名称">
            <TextInput
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="例如：海岸咖啡官网"
              autoFocus
            />
          </Field>
          <Field label="模板（可选）" hint="也可稍后再从模板市场创建">
            <Select
              value={templateId}
              onChange={(e) => {
                const id = e.target.value;
                setTemplateId(id);
                const t = templates.find((x) => x.id === id);
                if (t) {
                  setKind(t.kind);
                  if (!name.trim()) setName(t.name);
                }
              }}
            >
              <option value="">空白项目</option>
              {templates.map((t) => (
                <option key={t.id} value={t.id}>
                  [{t.source}] {t.name}
                </option>
              ))}
            </Select>
          </Field>
          {!templateId && (
            <Field label="项目类型">
              <Select value={kind} onChange={(e) => setKind(e.target.value as ProjectKind)}>
                {KINDS.map((k) => (
                  <option key={k} value={k}>
                    {KIND_LABEL[k]}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          {blocked && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900">
              该云端模板需要先登录会员账号。
            </div>
          )}
        </div>
      )}

      {step === 2 && (
        <div className="space-y-4">
          <Field label="存放目录" hint="演示环境不会真实写盘">
            <TextInput value={baseDir} onChange={(e) => setBaseDir(e.target.value)} />
          </Field>
          <div className="rounded-lg border border-ink-100 bg-ink-50/70 px-3 py-3 text-sm text-ink-600">
            <div>类型：{KIND_LABEL[selected?.kind ?? kind]}</div>
            <div className="mt-1 font-mono text-xs text-ink-500">
              {baseDir.replace(/\/$/, "")}/
              {name.trim().toLowerCase().replace(/\s+/g, "-") || "…"}
            </div>
          </div>
        </div>
      )}

      {step === 3 && (
        <div className="space-y-3 text-sm text-ink-700">
          <p>确认创建以下项目：</p>
          <ul className="space-y-1.5 rounded-lg border border-ink-100 bg-ink-50/70 px-3 py-3">
            <li>名称：{name.trim()}</li>
            <li>类型：{KIND_LABEL[selected?.kind ?? kind]}</li>
            <li>模板：{selected?.name ?? "空白"}</li>
            <li className="font-mono text-xs">
              路径：{baseDir.replace(/\/$/, "")}/
              {name.trim().toLowerCase().replace(/\s+/g, "-")}
            </li>
          </ul>
          <p className="text-ink-500">创建后将进入该项目工作区（概览与规范）。</p>
        </div>
      )}
    </Modal>
  );
}
