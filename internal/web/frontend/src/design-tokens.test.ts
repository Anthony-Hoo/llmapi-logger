import { describe, expect, it } from "vitest";

// Guards the token system: component code may only use the semantic/brand
// tokens defined in index.css (@theme), so that every surface, text and state
// color follows the light/dark theme and the type scale stays consistent. Raw
// Tailwind palette classes, default type-scale sizes, arbitrary pixel font
// sizes and literal colors are rejected. index.css resets Tailwind's default
// color, type, radius and shadow namespaces, so most raw classes would silently
// produce no style at all.

const modules = import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./vite-env.d.ts"], {
  query: "?raw",
  import: "default",
  eager: true,
});

/** The brand mark artwork is fixed (same as public/favicon.svg). */
function withoutBrandMark(path: string, source: string): string {
  if (!path.endsWith("/app.tsx")) {
    return source;
  }
  return source.replace(/function BrandMark[\s\S]*?\r?\n}\r?\n/, "");
}

interface Rule {
  name: string;
  pattern: RegExp;
  /** What to do instead; shown when the rule fails. */
  fix: string;
  /** Files (as "./path") where the pattern is allowed. */
  allow?: string[];
}

const palette =
  "slate|gray|zinc|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose";
const colorUtility = "bg|text|border|ring|from|via|to|fill|stroke|accent|outline|divide";
const rules: Rule[] = [
  {
    name: "raw Tailwind palette class",
    pattern: new RegExp(`\\b(?:${colorUtility})-(?:${palette})-\\d{2,3}\\b`),
    fix: "Use a semantic color token from src/index.css (surface, foreground, muted, border, primary, success, ...) instead.",
  },
  {
    // The neutral and primary scales are identical in both themes, so a role
    // such as "surface" or "selected" written with them breaks in dark mode.
    name: "neutral-*/primary-* scale class outside the allowed files",
    pattern: new RegExp(`\\b(?:${colorUtility})-(?:neutral|primary)-\\d{2,3}\\b`),
    fix: "Use a semantic token (surface, muted, selected, border-strong, ...) so the color follows the dark theme; the raw neutral/primary scale is only for places that look the same in both themes (the fixed-dark image lightbox, brand accent hover borders).",
    allow: ["./components/image-attachments.tsx", "./components/insights/session-card.tsx", "./components/insights/tree-page.tsx"],
  },
  {
    name: "arbitrary font size",
    pattern: /\btext-\[\d+(?:\.\d+)?(?:px|rem|em)\]/,
    fix: "Use a type-scale token (text-caption, text-label, text-body-sm, text-body, text-title, text-heading, text-display, text-code).",
  },
  {
    name: "Tailwind default type scale",
    pattern: /\btext-(?:xs|sm|base|lg|xl|[2-9]xl)\b/,
    fix: "Use a type-scale token (text-caption, text-label, text-body-sm, text-body, text-title, text-heading, text-display, text-code); the default sizes are reset in index.css.",
  },
  {
    name: "separate leading-* line height",
    pattern: /\bleading-/,
    fix: "Drop the leading-* class: each text-* size token already carries its paired line height.",
  },
  {
    name: "literal hex color",
    pattern: /["'`]#[0-9a-fA-F]{3,8}\b/,
    fix: "Add or reuse a color token in src/index.css and reference it (class name, or colorVar() in src/lib/tokens.ts for SVG/charts).",
  },
  {
    // tree-layout.ts derives lineage hues algorithmically (documented exception).
    name: "literal rgb()/hsl() color",
    pattern: /["'`](?:rgba?|hsla?)\((?!\$\{lineageHue)/,
    fix: "Add or reuse a color token in src/index.css and reference it (class name, or colorVar() in src/lib/tokens.ts for SVG/charts).",
  },
  {
    name: "gradient",
    pattern: /\bbg-(?:gradient|linear|radial)-/,
    fix: "Use a flat semantic background token; the design has no gradients outside the brand mark.",
  },
  {
    name: "one-off shadow",
    pattern: /\bshadow-(?:sm|md|lg|xl|2xl|soft|\[)/,
    fix: "Use shadow-xs, shadow-card or shadow-overlay; shadow-lg is kept only for the BrandMark logo.",
  },
  {
    name: "rounded-xl",
    pattern: /\brounded(?:-[a-z]{1,2})?-xl\b/,
    fix: "Use rounded-xs, rounded-sm, rounded-md or rounded-lg (cards); rounded-xl is kept only for the BrandMark logo.",
  },
  {
    name: "legacy shadcn token",
    pattern: /\b(?:muted-foreground|bg-muted|bg-secondary|bg-accent|destructive|bg-card|border-input)\b/,
    fix: "Use the project's semantic tokens (text-muted, bg-surface-sunken, bg-surface, danger, border-border, ...).",
  },
];

describe("design tokens", () => {
  const files = Object.entries(modules);

  it("scans the component sources", () => {
    expect(files.length).toBeGreaterThan(20);
    expect(files.some(([path]) => path.endsWith("/app.tsx"))).toBe(true);
  });

  for (const { name, pattern, fix, allow = [] } of rules) {
    it(`has no ${name}`, () => {
      const hits: string[] = [];
      for (const [path, raw] of files) {
        if (allow.includes(path)) {
          continue;
        }
        withoutBrandMark(path, raw)
          .split(/\r?\n/)
          .forEach((line, index) => {
            if (pattern.test(line)) {
              hits.push(`${path}:${index + 1}: ${line.trim()}`);
            }
          });
      }
      expect(hits, `Design token rule (${name}): ${fix}`).toEqual([]);
    });
  }

  it("styles every built-in recharts Tooltip with chartTooltip", () => {
    // recharts' default tooltip is a white box with black text whatever the
    // theme, so it is unreadable in dark mode. A <Tooltip> either spreads
    // chartTooltip (src/lib/tokens.ts) or renders its own content= component
    // styled with token classes.
    const hits: string[] = [];
    let checked = 0;
    for (const [path, raw] of files) {
      if (!/import\s*\{[^}]*\bTooltip\b[^}]*\}\s*from\s*"recharts"/.test(raw)) {
        continue;
      }
      for (const match of raw.matchAll(/<Tooltip\b[\s\S]*?\/>/g)) {
        checked += 1;
        if (!/\{\s*\.\.\.chartTooltip\s*\}|\bcontent=/.test(match[0])) {
          const line = raw.slice(0, match.index).split("\n").length;
          hits.push(`${path}:${line}: ${match[0].replace(/\s+/g, " ")}`);
        }
      }
    }
    expect(checked).toBeGreaterThan(0);
    expect(
      hits,
      "Chart tooltip rule: add {...chartTooltip} from src/lib/tokens.ts to the recharts <Tooltip> (or pass a content= component styled with token classes), otherwise it renders as a white box with black text in the dark theme.",
    ).toEqual([]);
  });
});
