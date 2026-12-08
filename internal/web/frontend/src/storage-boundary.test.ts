import { describe, expect, it } from "vitest";

// Credential storage boundary. After sign-in the admin token or developer API
// key lives only in the HttpOnly session cookie set by the server; the page
// never keeps a credential itself. Anything put into localStorage,
// sessionStorage or IndexedDB (or cached by a service worker) is readable by
// any script running on the origin, so one XSS bug would leak it, and it
// survives logout and browser restarts. The only browser storage the frontend
// may use is the theme preference in src/lib/theme.ts (plus the inline
// bootstrap script in index.html that reads the same key, see theme.test.tsx).

const modules = import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./vite-env.d.ts"], {
  query: "?raw",
  import: "default",
  eager: true,
});

const allowed = new Set(["./lib/theme.ts"]);

/** A quoted string that is exactly one storage API name. */
const storageKey = /^(["'])(?:localStorage|sessionStorage|indexedDB|serviceWorker)\1$/;

const blank = (text: string) => text.replace(/[^\n]/g, " ");

/**
 * Blanks out comments and string/template literals (keeping line breaks), so
 * that UI copy such as "页面不会使用 localStorage 或 sessionStorage 保存凭据" is
 * not mistaken for a use of the API. Code inside a template's ${...} is kept.
 */
function stripLiterals(source: string): string {
  return scanCode(source, 0, false)[0];
}

/** Scans code from start; with inExpression it stops after the `}` closing a ${...}. */
function scanCode(source: string, start: number, inExpression: boolean): [string, number] {
  let out = "";
  let i = start;
  let depth = 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "/" && next === "/") {
      let end = source.indexOf("\n", i);
      if (end < 0) end = source.length;
      out += blank(source.slice(i, end));
      i = end;
    } else if (ch === "/" && next === "*") {
      let end = source.indexOf("*/", i + 2);
      end = end < 0 ? source.length : end + 2;
      out += blank(source.slice(i, end));
      i = end;
    } else if (ch === '"' || ch === "'") {
      let end = i + 1;
      while (end < source.length && source[end] !== ch && source[end] !== "\n") {
        end += source[end] === "\\" ? 2 : 1;
      }
      end = Math.min(end + 1, source.length);
      // A literal that is exactly a storage API name is kept, so that
      // window["localStorage"] stays visible; prose that mentions the name is
      // longer than the name and is blanked like any other string.
      const literal = source.slice(i, end);
      out += storageKey.test(literal) ? literal : blank(literal);
      i = end;
    } else if (ch === "`") {
      out += " ";
      i += 1;
      while (i < source.length && source[i] !== "`") {
        if (source[i] === "$" && source[i + 1] === "{") {
          out += "  ";
          const [code, end] = scanCode(source, i + 2, true);
          out += code;
          i = end;
        } else {
          const step = source[i] === "\\" ? 2 : 1;
          out += blank(source.slice(i, i + step));
          i += step;
        }
      }
      out += i < source.length ? " " : "";
      i += 1;
    } else {
      if (inExpression && ch === "{") depth += 1;
      if (inExpression && ch === "}") {
        if (depth === 0) return [out + " ", i + 1];
        depth -= 1;
      }
      out += ch;
      i += 1;
    }
  }
  return [out, i];
}

// A storage API name used as code. There is no TypeScript parser here, so the
// name counts as code when it is:
//   - a member: window.localStorage, navigator.serviceWorker;
//   - used: localStorage.setItem(...), sessionStorage["k"], indexedDB.open(...);
//   - a value: `const s = localStorage;`, `save(localStorage)`, `return
//     sessionStorage`, `{ localStorage }`, or alone on a line of a wrapped
//     expression. This is what catches an alias or a helper argument.
// A bare word inside a sentence of JSX text ("不会使用 localStorage 或
// sessionStorage 保存凭据") matches none of these. JSX text that puts the name
// next to punctuation would; write such copy as a string expression, which is
// blanked before matching.
const name = "(?:localStorage|sessionStorage|indexedDB|serviceWorker)";
const storageAPI = new RegExp(
  [
    `\\.\\s*${name}\\b`,
    `\\b${name}\\s*(?:\\??\\.|[[(;,)\\]}=])`,
    `(?:[=(,:?!&|[{]|\\.\\.\\.|\\b(?:return|typeof|await|new|case|void)\\s)\\s*${name}\\b`,
    `^\\s*${name}\\s*$`,
  ].join("|"),
);

// window["localStorage"]: stripLiterals keeps a string literal that is exactly
// a storage API name, so the bracket form is matched on the stripped code too.
const storageKeyAccess = new RegExp(`\\[\\s*["']${name}["']\\s*\\]`);

const usesStorage = (code: string) => storageAPI.test(code) || storageKeyAccess.test(code);

describe("browser storage boundary", () => {
  const files = Object.entries(modules);

  it("scans the frontend sources, including the theme module", () => {
    expect(files.length).toBeGreaterThan(20);
    expect(files.some(([path]) => path === "./lib/theme.ts")).toBe(true);
    expect(storageAPI.test(stripLiterals(modules["./lib/theme.ts"]))).toBe(true);
  });

  it("ignores the API names inside strings and comments", () => {
    expect(storageAPI.test(stripLiterals(`const a = "window.localStorage"; // localStorage.setItem()\n`))).toBe(false);
    expect(storageAPI.test(stripLiterals(`const a = 1;\nwindow.sessionStorage.setItem("k", v);\n`))).toBe(true);
    expect(storageAPI.test(stripLiterals("const h = `Bearer ${localStorage.getItem(\"token\")}`;\n"))).toBe(true);
    expect(storageAPI.test(stripLiterals("const s = `a ${`b ${x}`} localStorage.c`;\n"))).toBe(false);
  });

  it("sees a storage API passed around as a value, but not named in JSX text", () => {
    const hit = (line: string) => usesStorage(stripLiterals(line));
    for (const line of [
      "const storage = localStorage;",
      "const storage = window.sessionStorage",
      "save(localStorage, credential);",
      "save(credential, sessionStorage)",
      "return localStorage",
      "const { localStorage: storage } = window;",
      "const stores = [localStorage, sessionStorage];",
      "const s = enabled ? indexedDB : null;",
      "    localStorage",
      'window["localStorage"].setItem("token", credential);',
      "const sw = navigator.serviceWorker;",
    ]) {
      expect(hit(line), line).toBe(true);
    }
    for (const line of [
      "            登录成功后仅使用服务端设置的 HttpOnly Cookie；页面不会使用 localStorage 或 sessionStorage 保存凭据。",
      'const copy = "localStorage";',
      'save("localStorage", value);',
      "const localStorageNote = 1;",
      '// Do not use window["localStorage"] for credentials',
      `const message = 'Never use window["localStorage"]';`,
      '/* window["sessionStorage"].setItem("token", t) */',
    ]) {
      expect(hit(line), line).toBe(false);
    }
  });

  it("keeps credentials out of localStorage, sessionStorage, IndexedDB and service workers", () => {
    const hits: string[] = [];
    for (const [path, raw] of files) {
      if (allowed.has(path)) {
        continue;
      }
      const lines = raw.split(/\r?\n/);
      stripLiterals(raw)
        .split(/\r?\n/)
        .forEach((line, index) => {
          if (usesStorage(line)) {
            hits.push(`${path}:${index + 1}: ${lines[index].trim()}`);
          }
        });
    }
    expect(
      hits,
      "Browser storage rule: only src/lib/theme.ts may use localStorage (for the theme preference); never store a token, API key or other credential in localStorage, sessionStorage, IndexedDB or a service worker, because any script on the page can read it. Rely on the server's HttpOnly session cookie instead.",
    ).toEqual([]);
  });
});
