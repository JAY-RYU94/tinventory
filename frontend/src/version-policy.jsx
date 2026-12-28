import { ActionFormDialog, FormField } from "./form-controls";
import { versionStatus } from "./labels";

const parseVersions = (value) => value.split(/[,\n]/).map((entry) => entry.trim()).filter(Boolean);
export const versionViolation = (row) => versionStatus(row)?.[1] === "err";

const policyText = (policy) => (policy ? [
  policy.minimum_versions.length && `최소 ${policy.minimum_versions.join(", ")}`,
  policy.blocked_versions.length && `제한 ${policy.blocked_versions.join(", ")}`,
].filter(Boolean).join(" · ") : "");

export function VersionStatus({ row }) {
  const [label, tone] = versionStatus(row) || [];
  return label ? <div className="version-status"><span className={`badge ${tone}`} title={policyText(row.version_policy)}>{label}</span></div> : null;
}

export function PolicySummary({ product }) {
  const text = policyText(product.version_policy);
  return text && <span className="batch-item-sub one-line" title={text}>{text}</span>;
}

export function VersionPolicyDialog({ product, submit, opener, onClose, reread }) {
  const rule = product.version_policy;
  return <ActionFormDialog title={`${product.product_name || product.name} 버전 정책`} label="버전 정책 저장"
    opener={opener} onClose={onClose} reread={reread} submit={(data) => submit({
      source: product.source, name: product.name, arch: product.arch, expected_revision: rule?.revision ?? null,
      minimum_versions: parseVersions(data.get("minimum_versions")), blocked_versions: parseVersions(data.get("blocked_versions")),
    })}>
    <p className="full">{product.name} · {product.source} {product.arch}의 모든 설치에 적용합니다. 정책을 위반하면 별도 표시하며 사용 승인은 유지합니다.</p>
    <FormField label="계열별 최소 버전" hint="예를 들어 3.13.14와 3.14.9를 지정하면 각 계열의 하한 이상과 3.15 이상을 허용합니다.">
      <textarea name="minimum_versions" rows={3} placeholder="3.13.14, 3.14.9" defaultValue={rule?.minimum_versions.join("\n") || ""} />
    </FormField>
    <FormField label="제한 버전" hint="정확히 일치하는 버전은 최소 버전을 충족해도 위반으로 표시합니다.">
      <textarea name="blocked_versions" rows={3} placeholder="3.13.16, 3.14.11" defaultValue={rule?.blocked_versions.join("\n") || ""} />
    </FormField>
    <p className="hint full">쉼표나 줄바꿈으로 구분하세요. 두 칸을 모두 비우고 저장하면 제한을 해제합니다.</p>
  </ActionFormDialog>;
}
