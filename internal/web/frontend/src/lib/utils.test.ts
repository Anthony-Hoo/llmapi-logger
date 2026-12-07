import { describe, expect, it } from "vitest";

import { cn } from "./utils";
import utilsSource from "./utils.ts?raw";

// The test runner blanks stylesheet imports (also with ?raw), so the token
// file is read from disk (same approach as theme.test.tsx; no Node typings).
declare const process: { getBuiltinModule(id: "node:fs"): { readFileSync(path: URL, encoding: "utf8"): string } };
const indexCSS = process.getBuiltinModule("node:fs").readFileSync(new URL("../index.css", import.meta.url), "utf8");

const tokens = (value: string) => value.split(" ");

describe("cn", () => {
  it("keeps the signature: skips falsy values", () => {
    expect(cn("a", false, null, undefined, "b")).toBe("a b");
  });

  it("lets later height override the default", () => {
    const out = tokens(cn("h-10 px-3", "h-9"));
    expect(out).toContain("h-9");
    expect(out).not.toContain("h-10");
    expect(out).toContain("px-3");
  });

  it("resolves padding, rounded and shadow conflicts", () => {
    const out = tokens(cn("px-4 py-2 rounded-md shadow-xs", "px-8 rounded-lg shadow-card"));
    expect(out).toEqual(expect.arrayContaining(["px-8", "py-2", "rounded-lg", "shadow-card"]));
    for (const dropped of ["px-4", "rounded-md", "shadow-xs"]) {
      expect(out).not.toContain(dropped);
    }
  });

  it("keeps project theme tokens and does not drop unrelated classes", () => {
    const out = tokens(cn("bg-primary/90 text-primary-foreground border-border shadow-xs shadow-overlay rounded-xs outline-hidden", "ring-2 ring-ring"));
    expect(out).toEqual(expect.arrayContaining(["bg-primary/90", "text-primary-foreground", "border-border", "shadow-overlay", "rounded-xs", "outline-hidden", "ring-2", "ring-ring"]));
    expect(out).not.toContain("shadow-xs");
  });

  it("treats type-scale tokens as sizes and color tokens as colors", () => {
    expect(cn("text-body text-muted", "text-label")).toBe("text-muted text-label");
    expect(cn("text-body-sm text-foreground", "text-subtle")).toBe("text-body-sm text-subtle");
    expect(cn("text-caption", "text-success-fg")).toBe("text-caption text-success-fg");
    expect(cn("bg-surface", "bg-primary")).toBe("bg-primary");
    expect(cn("border-border", "border-border-strong")).toBe("border-border-strong");
  });

  it("knows the semantic spacing, shadow and container tokens", () => {
    expect(cn("p-card", "pt-0")).toBe("p-card pt-0");
    expect(cn("p-4", "p-card")).toBe("p-card");
    expect(cn("space-y-3", "space-y-stack")).toBe("space-y-stack");
    expect(cn("gap-4", "gap-section")).toBe("gap-section");
    expect(cn("shadow-card", "shadow-overlay")).toBe("shadow-overlay");
    expect(cn("max-w-md", "max-w-page")).toBe("max-w-page");
  });

  it("keeps a size token and a color token side by side", () => {
    expect(tokens(cn("text-muted", "text-body"))).toEqual(["text-muted", "text-body"]);
  });
});

// tailwind-merge only knows Tailwind's default scale names. A project token
// from index.css (@theme) that is missing from the extendTailwindMerge theme
// in utils.ts gets misclassified: `text-body` is taken for a text color, so
// cn("text-muted", "text-body") silently drops one of the two classes.
describe("tailwind-merge theme registration", () => {
  const namespaces = ["text", "spacing", "shadow", "container"] as const;
  // Tailwind's own scale names (text-xs, shadow-lg, max-w-2xl, ...) are known to
  // tailwind-merge already and need no registration.
  const tailwindDefault = /^(?:\d*x[sl]|sm|md|lg|base)$/;

  function cssTokens(): Map<string, Set<string>> {
    const found = new Map(namespaces.map((ns) => [ns, new Set<string>()]));
    for (const match of indexCSS.matchAll(/^\s*--(text|spacing|shadow|container)-([a-z0-9-]+)\s*:/gm)) {
      const [, ns, name] = match;
      if (name.includes("--") || tailwindDefault.test(name)) {
        continue; // --text-body--line-height is a modifier of text-body
      }
      found.get(ns as (typeof namespaces)[number])?.add(name);
    }
    return found;
  }

  function registeredTokens(): Map<string, Set<string>> {
    const found = new Map(namespaces.map((ns) => [ns, new Set<string>()]));
    for (const match of utilsSource.matchAll(/^\s*(text|spacing|shadow|container):\s*\[([^\]]*)\]/gm)) {
      const [, ns, list] = match;
      for (const item of list.matchAll(/"([^"]+)"/g)) {
        found.get(ns as (typeof namespaces)[number])?.add(item[1]);
      }
    }
    return found;
  }

  it("finds the tokens on both sides", () => {
    expect(cssTokens().get("text")?.has("body")).toBe(true);
    expect(registeredTokens().get("text")?.has("body")).toBe(true);
  });

  for (const ns of namespaces) {
    it(`registers every --${ns}-* token from index.css`, () => {
      const css = [...(cssTokens().get(ns) ?? [])].sort();
      const registered = [...(registeredTokens().get(ns) ?? [])].sort();
      expect(
        registered,
        `tailwind-merge registration rule: the ${ns} list in src/lib/utils.ts (extendTailwindMerge theme) must name exactly the --${ns}-* tokens defined in src/index.css; add or remove the token there too, otherwise cn() treats it as the wrong class group and drops classes.`,
      ).toEqual(css);
    });
  }
});
