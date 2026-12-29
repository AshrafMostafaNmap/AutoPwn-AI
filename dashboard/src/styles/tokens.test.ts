import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const STYLES_DIR = dirname(fileURLToPath(import.meta.url));
const TOKENS_PATH = join(STYLES_DIR, "tokens.css");
const INDEX_PATH = join(STYLES_DIR, "index.css");
const MOTION_PATH = join(STYLES_DIR, "motion.css");

const EXPECTED_FILES = [
  "index.css",
  "tokens.css",
  "base.css",
  "layout.css",
  "components.css",
  "chat.css",
  "pages.css",
  "motion.css",
];

const FG_TOKENS = ["--fg", "--tx2", "--mute", "--acc", "--critical", "--high", "--medium", "--low"] as const;
const SURFACE_TOKENS = ["--bg", "--panel", "--side", "--side-on", "--sub"] as const;
const DEAD_SELECTORS = [".app.dark", ".fg", ".reports-actions", ".reports-empty", ".reports-exports"] as const;

type TokenMap = Record<string, string>;

function stripComments(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function readStyles(): Array<{ name: string; raw: string; css: string }> {
  const names = readdirSync(STYLES_DIR).filter((name) => name.endsWith(".css")).sort();
  return names.map((name) => {
    const raw = readFileSync(join(STYLES_DIR, name), "utf8");
    return { name, raw, css: stripComments(raw) };
  });
}

function extractBlockBody(css: string, selectorPattern: RegExp): string | null {
  const match = selectorPattern.exec(css);
  if (!match) return null;
  const openIdx = css.indexOf("{", match.index + match[0].length - 1);
  if (openIdx === -1) return null;
  let depth = 0;
  for (let i = openIdx; i < css.length; i++) {
    if (css[i] === "{") depth++;
    else if (css[i] === "}") {
      depth--;
      if (depth === 0) return css.slice(openIdx + 1, i);
    }
  }
  return null;
}

function parseCustomProps(block: string): TokenMap {
  const tokens: TokenMap = {};
  const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(block)) !== null) {
    const key = match[1];
    const val = match[2];
    if (key && val) tokens[key] = val.trim();
  }
  return tokens;
}

function resolveToken(tokens: TokenMap, name: string, seen = new Set<string>()): string {
  if (seen.has(name)) throw new Error(`Circular token reference for ${name}`);
  const value = tokens[name];
  if (!value) throw new Error(`Missing token ${name}`);
  const varMatch = /^var\((--[a-z0-9-]+)\)$/i.exec(value);
  const target = varMatch?.[1];
  if (!target) return value;
  seen.add(name);
  return resolveToken(tokens, target, seen);
}

function parseHexRgb(value: string): [number, number, number] {
  const trimmed = value.trim();
  const short = /^#([0-9a-f])([0-9a-f])([0-9a-f])$/i.exec(trimmed);
  if (short && short[1] && short[2] && short[3]) {
    return [
      parseInt(short[1] + short[1], 16),
      parseInt(short[2] + short[2], 16),
      parseInt(short[3] + short[3], 16),
    ];
  }
  const full = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(trimmed);
  if (full && full[1] && full[2] && full[3]) {
    return [parseInt(full[1], 16), parseInt(full[2], 16), parseInt(full[3], 16)];
  }
  throw new Error(`Expected hex color, got "${value}"`);
}

function relativeLuminance(hex: string): number {
  const [r = 0, g = 0, b = 0] = parseHexRgb(hex).map((channel) => {
    const c = channel / 255;
    return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const light = Math.max(l1, l2);
  const dark = Math.min(l1, l2);
  return (light + 0.05) / (dark + 0.05);
}

function loadThemes(): { light: TokenMap; dark: TokenMap } {
  const css = stripComments(readFileSync(TOKENS_PATH, "utf8"));
  const lightBlock = extractBlockBody(css, /(?:^|\n)\s*:root\s*\{/);
  const darkBlock = extractBlockBody(css, /:root\[data-theme="dark"\]\s*\{/);
  if (!lightBlock) throw new Error("Missing :root block in tokens.css");
  if (!darkBlock) throw new Error('Missing :root[data-theme="dark"] block in tokens.css');
  const light = parseCustomProps(lightBlock);
  const dark = { ...light, ...parseCustomProps(darkBlock) };
  return { light, dark };
}

function splitMediaBlocks(css: string): Array<{ prelude: string; body: string }> {
  const blocks: Array<{ prelude: string; body: string }> = [];
  const re = /@media\s+([^{]+)\{/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(css)) !== null) {
    const openIdx = match.index + match[0].length - 1;
    let depth = 0;
    for (let i = openIdx; i < css.length; i++) {
      if (css[i] === "{") depth++;
      else if (css[i] === "}") {
        depth--;
        if (depth === 0) {
          const prelude = match[1];
          if (prelude) blocks.push({ prelude: prelude.trim(), body: css.slice(openIdx + 1, i) });
          break;
        }
      }
    }
  }
  return blocks;
}

function stripNoPrefMedia(css: string): string {
  const re = /@media\s*\(\s*prefers-reduced-motion\s*:\s*no-preference\s*\)\s*\{/g;
  let result = "";
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = re.exec(css)) !== null) {
    result += css.slice(cursor, match.index);
    const openIdx = match.index + match[0].length - 1;
    let depth = 0;
    let endIdx = css.length;
    for (let i = openIdx; i < css.length; i++) {
      if (css[i] === "{") depth++;
      else if (css[i] === "}") {
        depth--;
        if (depth === 0) {
          endIdx = i + 1;
          break;
        }
      }
    }
    cursor = endIdx;
    re.lastIndex = endIdx;
  }
  return result + css.slice(cursor);
}

function hasSelector(css: string, selector: string): boolean {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(^|[\\s,{>+~])${escaped}(?=$|[\\s,:{>+~.[#])`, "m");
  // Inspect only rule headers (outside declaration blocks)
  const headers: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < css.length; i++) {
    if (css[i] === "{") {
      if (depth === 0) headers.push(css.slice(start, i));
      else headers.push(css.slice(start, i));
      depth++;
      start = i + 1;
    } else if (css[i] === "}") {
      depth = Math.max(0, depth - 1);
      start = i + 1;
    } else if (css[i] === ";" && depth > 0) {
      start = i + 1;
    }
  }
  return headers.some((h) => !h.trim().startsWith("@") && re.test(h));
}

describe("modular CSS system", () => {
  it("replaces monolithic app.css with the 8-file modular structure", () => {
    expect(existsSync(join(STYLES_DIR, "app.css"))).toBe(false);
    for (const file of EXPECTED_FILES) {
      expect(existsSync(join(STYLES_DIR, file)), `missing ${file}`).toBe(true);
    }
    const indexCss = stripComments(readFileSync(INDEX_PATH, "utf8"));
    const imports = [...indexCss.matchAll(/@import\s+["']\.\/([^"']+)["']\s*;/g)].map((m) => m[1]);
    expect(imports).toEqual([
      "tokens.css",
      "base.css",
      "layout.css",
      "components.css",
      "chat.css",
      "pages.css",
      "motion.css",
    ]);
  });

  it("unifies sidebar width at --side-w: 240px", () => {
    const { light } = loadThemes();
    expect(light["--side-w"]).toBe("240px");
  });

  it("meets WCAG 2.2 AA contrast >= 4.5:1 for text and severity tokens across all surfaces in both themes", () => {
    const themes = loadThemes();
    const failures: string[] = [];
    for (const [themeName, tokens] of Object.entries(themes)) {
      for (const fg of FG_TOKENS) {
        const fgHex = resolveToken(tokens, fg);
        for (const surface of SURFACE_TOKENS) {
          const bgHex = resolveToken(tokens, surface);
          const ratio = contrastRatio(fgHex, bgHex);
          if (ratio < 4.5) {
            failures.push(`${themeName}: ${fg} (${fgHex}) on ${surface} (${bgHex}) = ${ratio.toFixed(2)}:1 (< 4.5)`);
          }
        }
      }
      const onBrand = resolveToken(tokens, "--on-brand");
      const brand = resolveToken(tokens, "--brand");
      const brandRatio = contrastRatio(onBrand, brand);
      if (brandRatio < 4.5) {
        failures.push(`${themeName}: --on-brand (${onBrand}) on --brand (${brand}) = ${brandRatio.toFixed(2)}:1 (< 4.5)`);
      }
    }
    expect(failures).toEqual([]);
  });

  it("meets WCAG 1.4.11 non-text contrast >= 3.0:1 for --line-ui on --bg and --panel in both themes", () => {
    const themes = loadThemes();
    const failures: string[] = [];
    for (const [themeName, tokens] of Object.entries(themes)) {
      const lineUi = resolveToken(tokens, "--line-ui");
      for (const surface of ["--bg", "--panel"] as const) {
        const bgHex = resolveToken(tokens, surface);
        const ratio = contrastRatio(lineUi, bgHex);
        if (ratio < 3.0) {
          failures.push(`${themeName}: --line-ui (${lineUi}) on ${surface} (${bgHex}) = ${ratio.toFixed(2)}:1 (< 3.0)`);
        }
      }
    }
    expect(failures).toEqual([]);
  });

  it("contains zero pure #000000 or #000 values anywhere across dashboard/src/styles/*.css", () => {
    const files = readStyles();
    const hits: string[] = [];
    const pureBlackRe = /#000(?:000)?(?![0-9a-fA-F])/g;
    for (const { name, raw } of files) {
      const matches = raw.match(pureBlackRe);
      if (matches) hits.push(`${name}: ${matches.join(", ")}`);
    }
    expect(hits).toEqual([]);
  });

  it("removes all dead selectors", () => {
    const files = readStyles();
    const hits: string[] = [];
    for (const { name, css } of files) {
      for (const sel of DEAD_SELECTORS) {
        if (hasSelector(css, sel)) hits.push(`${name}: ${sel}`);
      }
    }
    expect(hits).toEqual([]);
  });

  it("gates translate/scale transitions inside prefers-reduced-motion: no-preference and includes a reduce kill-switch", () => {
    const motionCss = stripComments(readFileSync(MOTION_PATH, "utf8"));
    const mediaBlocks = splitMediaBlocks(motionCss);
    const hasReduce = mediaBlocks.some(
      (b) =>
        /prefers-reduced-motion\s*:\s*reduce/.test(b.prelude) &&
        /animation-duration\s*:/.test(b.body) &&
        /transition-duration\s*:/.test(b.body),
    );
    expect(hasReduce, "missing prefers-reduced-motion: reduce kill-switch in motion.css").toBe(true);

    const hasNoPref = mediaBlocks.some(
      (b) =>
        /prefers-reduced-motion\s*:\s*no-preference/.test(b.prelude) &&
        /transition\s*:[^;]*\b(?:translate|scale)\b/.test(b.body),
    );
    expect(hasNoPref, "expected translate/scale transitions inside prefers-reduced-motion: no-preference").toBe(true);

    const leaks: string[] = [];
    for (const { name, css } of readStyles()) {
      const outside = stripNoPrefMedia(css);
      const decls = outside.match(/transition(?:-property)?\s*:[^;]*(?:\btranslate\b|\bscale\b)[^;]*/g);
      if (decls) leaks.push(`${name}: ${decls.join(" | ")}`);
    }
    expect(leaks).toEqual([]);
  });

  it("enforces 44px minimum hit areas under @media (pointer: coarse)", () => {
    const allCss = readStyles().map((f) => f.css).join("\n");
    const coarseBlocks = splitMediaBlocks(allCss).filter((b) => /pointer\s*:\s*coarse/.test(b.prelude));
    expect(coarseBlocks.length, "missing @media (pointer: coarse) block").toBeGreaterThan(0);
    const combined = coarseBlocks.map((b) => b.body).join("\n");
    expect(combined).toMatch(/min-height\s*:\s*44px/);
    expect(combined).toMatch(/min-width\s*:\s*44px/);
  });
});
