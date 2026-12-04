import { useShellStore } from "../../store/ShellStore";
import TipBanner from "../TipBanner";
import { Badge, Button, Panel, PanelHeader, ProgressBar } from "../ui/primitives";

export default function MachineView() {
  const {
    machine,
    runtimes,
    mirrors,
    runDoctor,
    installRuntime,
    raceMirrors,
    scanSerial,
    services,
    stopAllServices,
    toast,
  } = useShellStore();
  const globalRunning = services.filter((s) => s.state === "running");

  const bestMirror = [...mirrors]
    .filter((m) => m.latencyMs != null)
    .sort((a, b) => (a.latencyMs ?? 9999) - (b.latencyMs ?? 9999))[0];

  return (
    <div className="mx-auto grid max-w-5xl gap-4 lg:grid-cols-2 animate-fade-up">
      <div className="lg:col-span-2">
        <TipBanner id="machine-tip">
          本机环境只放硬件体检、托管运行时、镜像测速、串口与跨项目服务总览。L3
          审批属于项目敏感操作，请进入对应项目的「安全与密钥」。
        </TipBanner>
      </div>

      <Panel className="lg:col-span-2">
        <PanelHeader
          title="跨项目运行中服务"
          desc="对应桌面端顶栏 running services；一键停掉全部演示服务。"
          action={
            <Button
              size="sm"
              variant="secondary"
              disabled={!globalRunning.length}
              onClick={() => {
                const ids = [...new Set(globalRunning.map((s) => s.projectId))];
                ids.forEach((id) => stopAllServices(id));
                toast(`已停止 ${globalRunning.length} 个跨项目服务`);
              }}
            >
              全部停止
            </Button>
          }
        />
        <div className="divide-y divide-ink-100">
          {globalRunning.length === 0 && (
            <div className="px-4 py-4 text-sm text-ink-500">当前没有运行中的服务</div>
          )}
          {globalRunning.map((s) => (
            <div key={s.id} className="flex justify-between px-4 py-2.5 text-sm">
              <span className="font-medium text-ink-900">{s.name}</span>
              <span className="font-mono text-xs text-ink-400">
                :{s.port || "—"} · {s.projectId}
              </span>
            </div>
          ))}
        </div>
      </Panel>

      <Panel className="lg:col-span-2">
        <PanelHeader
          title="硬件体检"
          desc="检测 CPU / 内存 / GPU 与本机开发就绪度。"
          action={
            <Button
              size="sm"
              variant="secondary"
              onClick={runDoctor}
              disabled={machine.doctorStatus === "running"}
            >
              {machine.doctorStatus === "running" ? "体检中…" : "重新体检"}
            </Button>
          }
        />
        <div className="grid gap-4 px-4 py-4 sm:grid-cols-4">
          <Metric label="CPU" value={machine.cpu} />
          <Metric label="内存" value={machine.memory} />
          <Metric label="GPU" value={machine.gpu} />
          <Metric label="结论" value={machine.score} />
        </div>
        {machine.doctorStatus === "running" && (
          <div className="px-4 pb-4">
            <ProgressBar value={65} />
          </div>
        )}
        <ul className="space-y-1 border-t border-ink-100 px-4 py-3 text-sm text-ink-600">
          {machine.notes.map((n) => (
            <li key={n}>· {n}</li>
          ))}
        </ul>
      </Panel>

      <Panel>
        <PanelHeader
          title="托管运行时"
          desc="安装到 ~/.wpmmcc-dev/runtimes，不污染系统。"
        />
        <div className="divide-y divide-ink-100">
          {runtimes.map((rt) => (
            <div key={rt.id} className="flex items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-ink-900">{rt.name}</span>
                  <Badge tone={rt.installed ? "good" : "neutral"}>
                    {rt.installed ? "已安装" : "未安装"}
                  </Badge>
                </div>
                <div className="mt-0.5 text-xs text-ink-500">
                  {rt.version} · {rt.size}
                </div>
              </div>
              <Button
                size="sm"
                variant={rt.installed ? "secondary" : "primary"}
                disabled={rt.installed}
                onClick={() => installRuntime(rt.id)}
              >
                {rt.installed ? "就绪" : "安装"}
              </Button>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="镜像测速"
          desc="择优加速依赖下载；属于本机网络能力。"
          action={
            <Button size="sm" variant="secondary" onClick={raceMirrors}>
              开始测速
            </Button>
          }
        />
        <div className="divide-y divide-ink-100">
          {mirrors.map((m) => (
            <div key={m.id} className="flex items-center justify-between px-4 py-3 text-sm">
              <div>
                <div className="font-medium text-ink-900">{m.name}</div>
                <div className="text-xs text-ink-400">{m.region}</div>
              </div>
              <div className="flex items-center gap-2 font-mono text-xs text-ink-600">
                <span>{m.latencyMs == null ? "—" : `${m.latencyMs} ms`}</span>
                {bestMirror?.id === m.id && m.latencyMs != null && (
                  <Badge tone="good">最快</Badge>
                )}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="串口设备"
          desc="对应 TestingTab 串口扫描；属本机能力。"
          action={
            <Button size="sm" variant="secondary" onClick={scanSerial}>
              重新扫描
            </Button>
          }
        />
        <ul className="space-y-1 px-4 py-3 font-mono text-xs text-ink-600">
          {machine.serialPorts.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      </Panel>

    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="text-[11px] font-semibold uppercase tracking-wide text-ink-400">
        {label}
      </div>
      <div className="mt-1 text-sm font-medium text-ink-900">{value}</div>
    </div>
  );
}
