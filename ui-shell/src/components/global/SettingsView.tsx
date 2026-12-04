import { useShellStore } from "../../store/ShellStore";
import { Button, Field, Panel, PanelHeader, TextInput } from "../ui/primitives";

export default function SettingsView() {
  const { settings, updateSettings, toast } = useShellStore();

  return (
    <div className="mx-auto grid max-w-3xl gap-4 animate-fade-up">
      <Panel>
        <PanelHeader title="界面与更新" desc="全局偏好，不影响单个项目内容。" />
        <div className="space-y-4 px-4 py-4">
          <Field label="界面语言">
            <div className="flex gap-2">
              <Button
                size="sm"
                variant={settings.locale === "zh" ? "primary" : "secondary"}
                onClick={() => {
                  updateSettings({ locale: "zh" });
                  toast("已切换为中文（演示壳文案仍以中文为主）");
                }}
              >
                中文
              </Button>
              <Button
                size="sm"
                variant={settings.locale === "en" ? "primary" : "secondary"}
                onClick={() => {
                  updateSettings({ locale: "en" });
                  toast("Switched to English flag (demo labels remain ZH)");
                }}
              >
                English
              </Button>
            </div>
          </Field>

          <Field label="桌面自动更新">
            <Button
              size="sm"
              variant={settings.autoUpdate ? "primary" : "secondary"}
              onClick={() => {
                updateSettings({ autoUpdate: !settings.autoUpdate });
                toast(settings.autoUpdate ? "已关闭自动更新" : "已开启自动更新");
              }}
            >
              {settings.autoUpdate ? "已开启" : "已关闭"}
            </Button>
          </Field>

          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-ink-100 bg-ink-50/60 px-3 py-3">
            <div className="text-sm text-ink-600">
              上次检查更新：{settings.lastUpdateCheck ?? "尚未检查"}
            </div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                updateSettings({ lastUpdateCheck: "刚刚" });
                toast("已是最新版本（演示）");
              }}
            >
              检查更新
            </Button>
          </div>
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="数据与诊断" desc="Profile 目录与诊断包导出。" />
        <div className="space-y-4 px-4 py-4">
          <Field label="数据目录" hint="演示只读展示">
            <TextInput
              value={settings.dataDir}
              onChange={(e) => updateSettings({ dataDir: e.target.value })}
            />
          </Field>
          <Button
            variant="secondary"
            onClick={() => toast("已导出诊断包到桌面（演示，未真实写文件）")}
          >
            导出诊断包
          </Button>
        </div>
      </Panel>
    </div>
  );
}
