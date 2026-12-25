import type { UseFormRegister } from "react-hook-form";
import { Select } from "../../components/ui/Select";
import { useI18n } from "../../i18n";
import type { PlatformFormValues } from "./formModel";

export function EgressIPFamilyField({ register }: { register: UseFormRegister<PlatformFormValues> }) {
  const { t } = useI18n();
  return (
    <div className="field-group">
      <label className="field-label" htmlFor="egress-ip-family">
        {t("节点出口 IP 版本")}
      </label>
      <Select id="egress-ip-family" {...register("egress_ip_family")}>
        <option value="ALL">{t("全部")}</option>
        <option value="IPV4">IPv4</option>
        <option value="IPV6">IPv6</option>
      </Select>
    </div>
  );
}
