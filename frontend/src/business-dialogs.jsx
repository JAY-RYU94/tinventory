import { ActionFormDialog, EditorDialog, FormField } from "./form-controls";
import { hostOptions } from "./host-groups";
import { number, PRODUCT_CATEGORIES, productLabel } from "./labels";
import { Lazy } from "./lazy";
import { timeEl } from "./time";
import { SortableGrid } from "./ui-table";

const preapprovalFields = [
  ["name", "패키지명", 512, "예: corp-tool"], ["source", "출처", 64, "예: dpkg"],
  ["arch", "아키텍처", 32, "미기록이면 비워 두세요"],
];

// lockProduct 는 목록에서 고른 제품이라 고치지 못하게 한다. 그 행에는 host_count 가 있어야 한다.
export function PreapprovalDialog({ item, lockProduct, opener, onClose, submit, reread }) {
  return <ActionFormDialog title="중앙 사전 허용 등록" opener={opener} onClose={onClose} reread={reread} label="사전 허용 등록"
    submit={(data) => {
      const rule = Object.fromEntries([...data].map(([key, value]) => [key, value.trim()]));
      const blank = preapprovalFields.filter(([key]) => key !== "arch" && !rule[key]).map(([, label]) => label);
      if (blank.length) throw new Error(`빈칸만 적은 칸이 있습니다: ${blank.join(", ")}`);
      return submit(rule);
    }}>
    {lockProduct && <strong className="full">{item.product_name || item.name} · 현재 설치된 호스트 {number(item.host_count)}대</strong>}
    <p className="full">패키지명·출처·아키텍처가 같은 제품의 모든 버전을 모든 호스트에서 허용합니다. 버전 정책과 CVE 영향은 별도로 표시됩니다.</p>
    {preapprovalFields.map(([key, label, max, placeholder]) => <FormField key={key} label={label}>
      <input type="text" name={key} readOnly={lockProduct} required={!lockProduct && key !== "arch"} maxLength={max}
        defaultValue={item[key] || ""} placeholder={lockProduct ? "미기록" : placeholder} />
    </FormField>)}
  </ActionFormDialog>;
}

export function ClassificationDialog({ product, saved, lastChange, opener, onClose, submit, reread }) {
  const current = saved || { ...product, evidence: product.classification_evidence };
  return <ActionFormDialog title={`${product.product_name || product.name} 분류`} opener={opener} onClose={onClose} reread={reread}
    label="분류 저장" submit={(data) => {
      const evidence = data.get("evidence").trim();
      if (!evidence) throw new Error("관리자 분류 근거를 입력하세요.");
      return submit({
        source: product.source, name: product.name, arch: product.arch, category: data.get("category"),
        product_name: data.get("product_name").trim(), publisher: data.get("publisher").trim(), evidence,
        expected_revision: saved?.revision ?? null,
      });
    }}>
    <FormField label="분류"><select name="category" defaultValue={current.category}>
      {Object.entries(PRODUCT_CATEGORIES).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
    </select></FormField>
    <FormField label="제품 표시명"><input name="product_name" type="text" maxLength={512} defaultValue={current.product_name || product.name} /></FormField>
    <FormField label="게시자"><input name="publisher" type="text" maxLength={255} defaultValue={current.publisher || ""} /></FormField>
    <FormField label="관리자 분류 근거" hint="분류 확인 필요 상태에서도 사용 승인 신청을 접수할 수 있습니다. 승인하려면 업무용 앱으로 분류해야 합니다.">
      <textarea name="evidence" required maxLength={1000} rows={4} placeholder="패키지 메타데이터·게시자·업무 소유자 확인 등 분류 근거"
        defaultValue={current.evidence || ""} />
    </FormField>
    {lastChange && <p className="hint full">최근 변경 {lastChange}</p>}
  </ActionFormDialog>;
}

export function ClassificationHistory({ product, rows, opener, onClose }) {
  const columns = [
    { title: "시각", sort: (row) => row.changed_at, render: (row) => timeEl(row.changed_at) },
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

const focusOnArrival = (link) => link?.focus();

// 호스트는 창을 연 뒤에 온다. 그때까지 초점은 하나뿐인 '취소'에 있다가 첫 호스트로 간다.
export function HostRequestChoices({ product, load, opener, onClose }) {
  return <EditorDialog title="호스트별 사용 승인 요청" className="host-request-chooser-dialog" opener={opener} onClose={onClose}>
    {(close) => <div className="host-request-chooser">
      <Lazy what="설치된 호스트를" load={load}>{(hosts) => {
        if (!hosts.length) return <p>요청 범위에 이 제품이 설치된 호스트가 없습니다. 관리자가 호스트 범위를 지정했는지 확인하세요.</p>;
        const names = new Map(hostOptions(hosts)); // 이름이 같은 호스트에는 ID 가 붙는다
        return <>
          <p>{product.product_name || product.name}을 사용할 호스트를 선택하세요. 한 번 승인하면 같은 제품의 모든 버전에 적용됩니다.</p>
          <ul className="host-request-choice-list">{hosts.map(({ host_id, asset_no, href, versions }, index) => <li key={host_id} className="host-request-choice">
            <a className="host-request-choice-link" href={href} ref={index ? null : focusOnArrival}>{names.get(host_id)}</a><span className="muted"> · {asset_no || "자산 미등록"} · 설치 버전 {versions}</span>
          </li>)}</ul>
        </>;
      }}</Lazy>
      <div className="dialog-actions"><button type="button" onClick={() => close()}>취소</button></div>
    </div>}
  </EditorDialog>;
}
