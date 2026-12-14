import CloudCollabTab from "../components/CloudCollabTab";
import OrgSeatPanel from "../components/OrgSeatPanel";
import { useI18n } from "../i18n";
import type { ProfileRuntimeInfo } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Panel, PanelHeader } from "../shell/primitives";

interface Props {
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onProjectsChanged: () => void;
}

export default function AccountView({
  refreshToken,
  profileInfo,
  onProjectsChanged,
}: Props) {
  const { t } = useI18n();

  const rows = [
    {
      feature: t("shellAccountRowLocal"),
      free: t("shellAccountRowLocalFree"),
      member: t("shellAccountRowLocalMember"),
    },
    {
      feature: t("shellAccountRowOfficial"),
      free: t("shellAccountRowOfficialFree"),
      member: t("shellAccountRowOfficialMember"),
    },
    {
      feature: t("shellAccountRowMarket"),
      free: t("shellAccountRowMarketFree"),
      member: t("shellAccountRowMarketMember"),
    },
    {
      feature: t("shellAccountRowCollab"),
      free: t("shellAccountRowCollabFree"),
      member: t("shellAccountRowCollabMember"),
    },
    {
      feature: t("shellAccountRowRelay"),
      free: t("shellAccountRowRelayFree"),
      member: t("shellAccountRowRelayMember"),
    },
  ];

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="account">{t("tipAccount")}</TipBanner>

      <OrgSeatPanel refreshToken={refreshToken} />

      <CloudCollabTab
        sections={["account"]}
        projectDir=""
        refreshToken={refreshToken}
        profileInfo={profileInfo}
        onProjectsChanged={onProjectsChanged}
      />

      <Panel>
        <PanelHeader
          title={t("shellAccountCompareTitle")}
          desc={t("shellAccountCompareDesc")}
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-ink-100 bg-ink-50/70 text-[11px] uppercase tracking-wider text-ink-500">
              <tr>
                <th className="px-4 py-2.5 font-semibold">{t("shellAccountColFeature")}</th>
                <th className="px-4 py-2.5 font-semibold">{t("shellAccountColFree")}</th>
                <th className="px-4 py-2.5 font-semibold">{t("shellAccountColMember")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-ink-100 text-ink-700">
              {rows.map((r) => (
                <tr key={r.feature}>
                  <td className="px-4 py-2.5 font-medium text-ink-900">{r.feature}</td>
                  <td className="px-4 py-2.5 text-ink-600">{r.free}</td>
                  <td className="px-4 py-2.5 text-ink-800">{r.member}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {profileInfo && (
        <Panel>
          <PanelHeader
            title={t("shellAccountDataTitle")}
            desc={t("shellAccountDataDesc")}
          />
          <div className="space-y-2 px-4 py-3.5 text-xs text-ink-700">
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              <span className="text-ink-500">{t("shellAccountDataRoot")}</span>
              <code className="font-mono text-[11px] text-ink-800">
                {profileInfo.data_dir}
              </code>
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              <span className="text-ink-500">{t("shellAccountDataKey")}</span>
              <code className="font-mono text-[11px] text-ink-800">
                {profileInfo.membership_dir || profileInfo.membership_key || "—"}
              </code>
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              <span className="text-ink-500">{t("shellAccountDataPlugins")}</span>
              <code className="font-mono text-[11px] text-ink-800">
                {profileInfo.plugins_dir || "—"}
              </code>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}
