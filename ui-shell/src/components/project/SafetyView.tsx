import { useMemo, useState } from "react";
import { useShellStore } from "../../store/ShellStore";
import type { ProjectItem, SecretItem } from "../../types";
import TipBanner from "../TipBanner";
import {
  Badge,
  Button,
  EmptyHint,
  Field,
  Panel,
  PanelHeader,
  Select,
  TextInput,
} from "../ui/primitives";

export default function SafetyView({ project }: { project: ProjectItem }) {
  const {
    checkpoints,
    secrets,
    createCheckpoint,
    restoreCheckpoint,
    revealSecret,
    addSecret,
    trustProject,
    toast,
    l3Queue,
    approveL3,
    rejectL3,
  } = useShellStore();
  const [label, setLabel] = useState("");
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [secretKey, setSecretKey] = useState("");
  const [secretProfile, setSecretProfile] =
    useState<SecretItem["profile"]>("dev");

  const cps = useMemo(
    () => checkpoints.filter((c) => c.projectId === project.id),
    [checkpoints, project.id]
  );
  const secs = useMemo(
    () => secrets.filter((s) => s.projectId === project.id),
    [secrets, project.id]
  );
  const projectL3 = useMemo(
    () => l3Queue.filter((item) => item.projectId === project.id),
    [l3Queue, project.id]
  );

  return (
    <div className="mx-auto grid max-w-4xl gap-4 animate-fade-up">
      <TipBanner id="safety-tip">
        本页为项目级安全能力：执行信任、时光机、密钥，以及本项目的 L3
        人工审批队列（不再放在「本机环境」）。
      </TipBanner>

      <Panel>
        <PanelHeader
          title="L3 审批队列"
          desc="CLI / Agent 触发的高敏感操作需你确认后签发一次性票据；仅显示当前项目。"
        />
        <div className="divide-y divide-ink-100">
          {projectL3.length === 0 && (
            <div className="px-4 py-6 text-sm text-ink-500">
              当前项目没有待审批请求
            </div>
          )}
          {projectL3.map((item) => (
            <div
              key={item.id}
              className="flex flex-wrap items-center gap-3 px-4 py-3"
            >
              <div className="min-w-0 flex-1">
                <div className="font-semibold text-ink-900">{item.title}</div>
                <div className="mt-0.5 text-xs text-ink-500">{item.at}</div>
                <div className="mt-1 font-mono text-[11px] text-ink-400">
                  {item.command}
                </div>
              </div>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => rejectL3(item.id)}
              >
                拒绝
              </Button>
              <Button size="sm" onClick={() => approveL3(item.id)}>
                批准
              </Button>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="执行信任"
          desc="外部来源项目需人类确认后才允许敏感执行。"
        />
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-4">
          <div className="text-sm text-ink-700">
            当前状态：
            <Badge tone={project.trusted ? "good" : "warn"}>
              {project.trusted ? "已信任" : "未信任"}
            </Badge>
          </div>
          {!project.trusted && (
            <Button size="sm" onClick={() => trustProject(project.id)}>
              信任此项目
            </Button>
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="时光机快照" desc="创建与预览恢复，不在演示中改真实文件。" />
        <div className="space-y-3 border-b border-ink-100 px-4 py-4">
          <Field label="快照名称">
            <TextInput
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="例如：预约表单可提交"
            />
          </Field>
          <Button
            size="sm"
            onClick={() => {
              createCheckpoint(project.id, label);
              setLabel("");
            }}
          >
            创建快照
          </Button>
        </div>
        <div className="divide-y divide-ink-100">
          {cps.length === 0 && (
            <div className="p-4">
              <EmptyHint>还没有快照</EmptyHint>
            </div>
          )}
          {cps.map((c) => (
            <div key={c.id} className="flex items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="font-semibold text-ink-900">{c.label}</div>
                <div className="text-xs text-ink-400">{c.at}</div>
              </div>
              <Button size="sm" variant="secondary" onClick={() => restoreCheckpoint(c.id)}>
                预览恢复
              </Button>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="密钥保险柜"
          desc="按 Profile 隔离；默认脱敏，点击短暂揭示。"
        />
        <div className="grid gap-3 border-b border-ink-100 px-4 py-4 sm:grid-cols-[1fr_140px_auto]">
          <Field label="密钥名">
            <TextInput
              value={secretKey}
              onChange={(e) => setSecretKey(e.target.value)}
              placeholder="DATABASE_URL"
            />
          </Field>
          <Field label="Profile">
            <Select
              value={secretProfile}
              onChange={(e) =>
                setSecretProfile(e.target.value as SecretItem["profile"])
              }
            >
              <option value="dev">dev</option>
              <option value="staging">staging</option>
              <option value="prod">prod</option>
            </Select>
          </Field>
          <div className="flex items-end">
            <Button
              size="sm"
              disabled={!secretKey.trim()}
              onClick={() => {
                addSecret(project.id, secretKey, secretProfile);
                setSecretKey("");
              }}
            >
              写入密钥
            </Button>
          </div>
        </div>
        <div className="divide-y divide-ink-100">
          {secs.length === 0 && (
            <div className="p-4">
              <EmptyHint>本项目暂无密钥条目</EmptyHint>
            </div>
          )}
          {secs.map((s) => (
            <div key={s.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-semibold text-ink-900">{s.key}</span>
                  <Badge>{s.profile}</Badge>
                </div>
                <div className="mt-1 font-mono text-xs text-ink-500">
                  {revealed[s.id] ?? s.masked}
                </div>
              </div>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  if (revealed[s.id]) {
                    setRevealed((prev) => {
                      const next = { ...prev };
                      delete next[s.id];
                      return next;
                    });
                    return;
                  }
                  const value = revealSecret(s.id);
                  setRevealed((prev) => ({ ...prev, [s.id]: value }));
                  toast("已揭示密钥（演示）");
                  window.setTimeout(() => {
                    setRevealed((prev) => {
                      const next = { ...prev };
                      delete next[s.id];
                      return next;
                    });
                  }, 4000);
                }}
              >
                {revealed[s.id] ? "隐藏" : "揭示"}
              </Button>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
