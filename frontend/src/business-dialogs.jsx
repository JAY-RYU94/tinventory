import { ActionFormDialog, EditorDialog, FormField } from "./form-controls";
import { SortableGrid } from "./ui-table";

const preapprovalFields = [
  ["name", "패키지명", 512, "예: corp-tool"], ["source", "출처", 64, "예: dpkg"],
  ["arch", "아키텍처", 32, "미기록이면 비워 두세요"],
];

export function PreapprovalDialog({ item, lockProduct, opener, onClose, submit, errorMessage }) {
  return <ActionFormDialog title="중앙 사전 허용 등록" opener={opener} onClose={onClose} label="사전 허용 등록"
    errorMessage={errorMessage} submit={(data) => submit(Object.fromEntries([...data].map(([key, value]) => [key, value.trim()])) )}>
    {lockProduct && <strong className="full">{item.product_name || item.name} · 현재 설치된 호스트 {item.host_count}대</strong>}
    <p className="full">패키지명·출처·아키텍처가 같은 제품의 모든 버전을 모든 호스트에서 허용합니다. 버전 정책과 CVE 영향은 별도로 표시됩니다.</p>
    {preapprovalFields.map(([key, label, max, placeholder]) => <FormField key={key} label={label}>
      <input type="text" name={key} readOnly={lockProduct} required={!lockProduct && key !== "arch"} maxLength={max}
        defaultValue={item[key] || ""} placeholder={lockProduct ? "미기록" : placeholder} />
    </FormField>)}
  </ActionFormDialog>;
}

export function ClassificationDialog({ product, categories, lastChange, opener, onClose, submit, errorMessage }) {
  return <ActionFormDialog title={`${product.product_name || product.name} 분류`} opener={opener} onClose={onClose}
    label="분류 저장" errorMessage={errorMessage} submit={(data) => {
      const evidence = data.get("evidence").trim();
      if (!evidence) throw new Error("관리자 분류 근거를 입력하세요.");
      return submit({
        source: product.source, name: product.name, arch: product.arch, category: data.get("category"),
        product_name: data.get("product_name").trim(), publisher: data.get("publisher").trim(), evidence,
        expected_revision: product.revision ?? null,
      });
    }}>
    <FormField label="분류"><select name="category" defaultValue={product.category}>
      {Object.entries(categories).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
    </select></FormField>
    <FormField label="제품 표시명"><input name="product_name" type="text" maxLength={512} defaultValue={product.product_name || product.name} /></FormField>
    <FormField label="게시자"><input name="publisher" type="text" maxLength={255} defaultValue={product.publisher || ""} /></FormField>
    <FormField label="관리자 분류 근거" hint="분류 확인 필요 상태에서도 사용 승인 신청을 접수할 수 있습니다. 승인하려면 업무용 앱으로 분류해야 합니다.">
      <textarea name="evidence" required maxLength={1000} rows={4} placeholder="패키지 메타데이터·게시자·업무 소유자 확인 등 분류 근거"
        defaultValue={product.classification_evidence || ""} />
    </FormField>
    {lastChange && <p className="hint full">최근 변경 {lastChange}</p>}
  </ActionFormDialog>;
}

export function ClassificationHistory({ product, rows, productLabel, time, opener, onClose }) {
  const columns = [
    { title: "시각", sort: (row) => row.changed_at, render: (row) => time(row.changed_at) },
    { title: "변경자", render: (row) => row.changed_by_name },
    { title: "이전 분류", render: (row) => productLabel(row.old_category || "미분류") },
    { title: "새 분류", render: (row) => productLabel(row.new_category) },
    { title: "근거", render: (row) => row.evidence },
  ];
  return <EditorDialog title={`${product.name} 분류 이력`} opener={opener} onClose={onClose}>
    {(close) => <><SortableGrid frame={{ title: "분류 변경", icon: "events" }} columns={columns} rows={rows}
      emptyMessage="분류 변경 이력이 없습니다." /><div className="dialog-actions"><button type="button" onClick={() => close()}>닫기</button></div></>}
  </EditorDialog>;
}

export function HostRequestChoices({ product, choices, opener, onClose }) {
  return <EditorDialog title="호스트별 사용 승인 요청" className="host-request-chooser-dialog" opener={opener} onClose={onClose}>
    {(close) => <div className="host-request-chooser">
      <p>{product.product_name || product.name}을 사용할 호스트를 선택하세요. 한 번 승인하면 같은 제품의 모든 버전에 적용됩니다.</p>
      <ul className="host-request-choice-list">{choices.map(({ host, href, versions }) => <li key={host.host_id} className="host-request-choice">
        <a className="host-request-choice-link" href={href}>{host.hostname || host.host_id}</a>
        <span className="muted"> · {host.asset_no || "자산 미등록"} · 설치 버전 {versions.join(", ")}</span>
      </li>)}</ul>
      <div className="dialog-actions"><button type="button" onClick={() => close()}>취소</button></div>
    </div>}
  </EditorDialog>;
}
