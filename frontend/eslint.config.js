import reactHooks from "eslint-plugin-react-hooks";

const readonly = (names) => Object.fromEntries(names.map((name) => [name, "readonly"]));
// 브라우저 전역을 통째로 허용하면 status·name·event 같은 흔한 이름은 정의하지 않고 써도 통과한다. 실제로 쓰는 것만 적는다.
const browser = readonly([
  "AbortSignal", "alert", "Blob", "clearInterval", "clearTimeout", "confirm", "console", "crypto", "document", "fetch", "FormData", "HashChangeEvent", "history",
  "location", "navigator", "sessionStorage", "setInterval", "setTimeout", "TextDecoder", "TextEncoder", "URL", "URLSearchParams", "window",
]);

export default [
  {
    plugins: { "react-hooks": reactHooks },
    rules: {
      "no-undef": "error",
      "no-unused-vars": "error",
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "error",
    },
  },
  { files: ["src/**/*.{js,jsx}"], languageOptions: { globals: browser, parserOptions: { ecmaFeatures: { jsx: true } } } },
  { files: ["*.{js,mjs}"], languageOptions: { globals: readonly(["process", "URL"]) } },
];
