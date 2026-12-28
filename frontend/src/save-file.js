// 서버에서 받은 파일과 화면에서 만든 파일을 같은 방법으로 내려받는다.
export function saveFile(blob, filename) {
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}
