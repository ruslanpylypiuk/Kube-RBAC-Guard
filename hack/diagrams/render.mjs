// Renders docs/diagrams/how-it-works.{excalidraw,-light.svg,-dark.svg} from one scene.
// The .excalidraw file opens on excalidraw.com for editing; the SVGs are what the README shows.
// Run: cd hack/diagrams && npm install && npm run render
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import rough from "roughjs";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "../../docs/diagrams");
const font = readFileSync(join(here, "fonts/Virgil-Regular.woff2")).toString("base64");

const W = 1320;
const H = 450;

// Fill keys map to Excalidraw's palette in light mode and a muted equivalent in dark mode.
const themes = {
  light: {
    stroke: "#1e1e1e", text: "#1e1e1e", muted: "#495057",
    fill: { blue: "#a5d8ff", violet: "#d0bfff", yellow: "#ffec99", green: "#b2f2bb", red: "#ffc9c9", gray: "#e9ecef" },
  },
  dark: {
    stroke: "#ced4da", text: "#e9ecef", muted: "#adb5bd",
    fill: { blue: "#1e3a5f", violet: "#3b2d63", yellow: "#5c4a12", green: "#1f4d2b", red: "#5c1f1f", gray: "#343a40" },
  },
};

const box = (x, y, w, h, fill, title, sub) => ({ kind: "rect", x, y, w, h, fill, title, sub });
const ellipse = (x, y, w, h, fill, title, sub) => ({ kind: "ellipse", x, y, w, h, fill, title, sub });
const arrow = (points, dashed = false) => ({ kind: "arrow", points, dashed });
const label = (x, y, text, size = 16, anchor = "middle", muted = true) => ({ kind: "text", x, y, text, size, anchor, muted });

const scene = [
  box(40, 170, 220, 100, "blue", "kube-apiserver", "audit policy: Metadata"),
  box(440, 170, 220, 100, "violet", "collect", "normalize · dedupe · count"),
  box(465, 30, 170, 56, "gray", "/metrics", null),
  ellipse(780, 158, 190, 124, "yellow", "SQLite", "counts + cursor"),
  box(1060, 170, 220, 100, "green", "report", "match rules to usage"),

  arrow([[260, 196], [440, 196]]),
  label(350, 184, "audit log file"),
  arrow([[260, 244], [440, 244]]),
  label(350, 268, "audit webhook"),

  arrow([[550, 170], [550, 86]]),
  label(560, 134, "Prometheus", 16, "start"),

  arrow([[660, 220], [780, 220]]),
  label(720, 206, "commit"),

  arrow([[970, 220], [1060, 220]]),
  label(1015, 206, "usage"),

  arrow([[150, 270], [150, 330], [1110, 330], [1110, 270]], true),
  label(630, 354, "RBAC snapshot, read-only"),

  arrow([[1230, 270], [1230, 372]]),
  label(1220, 352, "Markdown / JSON", 16, "end"),

  box(760, 380, 104, 46, "green", "Used", null),
  box(880, 380, 116, 46, "red", "Unused", null),
  box(1012, 380, 156, 46, "gray", "Unobservable", null),
  box(1184, 380, 128, 46, "yellow", "Redundant", null),
];

const gen = rough.generator();
let seedCounter = 0;
const nextSeed = () => 1000 + seedCounter++ * 7919;

function roundedRectPath(x, y, w, h, r) {
  return `M${x + r},${y} L${x + w - r},${y} Q${x + w},${y} ${x + w},${y + r} L${x + w},${y + h - r} Q${x + w},${y + h} ${x + w - r},${y + h} L${x + r},${y + h} Q${x},${y + h} ${x},${y + h - r} L${x},${y + r} Q${x},${y} ${x + r},${y}`;
}

function arrowHead([x1, y1], [x2, y2], len = 16, spread = Math.PI / 7) {
  const a = Math.atan2(y2 - y1, x2 - x1);
  return [a + Math.PI - spread, a + Math.PI + spread].map((t) => [x2 + len * Math.cos(t), y2 + len * Math.sin(t)]);
}

function svgPaths(drawable) {
  return gen.toPaths(drawable).map((p) => {
    const fill = p.fill && p.fill !== "none" ? p.fill : "none";
    return `<path d="${p.d}" stroke="${p.stroke}" stroke-width="${p.strokeWidth}" fill="${fill}" stroke-linecap="round" stroke-linejoin="round"${p.dashed ? ' stroke-dasharray="10 8"' : ""}/>`;
  });
}

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function renderSVG(theme) {
  seedCounter = 0;
  const t = themes[theme];
  const out = [];
  const text = (x, y, s, size, anchor, color) =>
    out.push(`<text x="${x}" y="${y}" font-family="Virgil, Segoe Print, Comic Sans MS, cursive" font-size="${size}" fill="${color}" text-anchor="${anchor}" dominant-baseline="middle">${esc(s)}</text>`);

  for (const el of scene) {
    const opts = { seed: nextSeed(), roughness: 1, bowing: 1, strokeWidth: 2, stroke: t.stroke };
    if (el.kind === "rect" || el.kind === "ellipse") {
      const shapeOpts = { ...opts, fill: t.fill[el.fill], fillStyle: "solid" };
      const d = el.kind === "rect"
        ? gen.path(roundedRectPath(el.x, el.y, el.w, el.h, Math.min(16, el.h / 4)), shapeOpts)
        : gen.ellipse(el.x + el.w / 2, el.y + el.h / 2, el.w, el.h, shapeOpts);
      out.push(...svgPaths(d));
      const cx = el.x + el.w / 2;
      const cy = el.y + el.h / 2;
      if (el.sub) {
        text(cx, cy - 14, el.title, 24, "middle", t.text);
        text(cx, cy + 20, el.sub, 16, "middle", t.muted);
      } else {
        text(cx, cy + 1, el.title, el.h < 50 ? 18 : 22, "middle", t.text);
      }
    } else if (el.kind === "arrow") {
      const lineOpts = { ...opts, strokeLineDash: el.dashed ? [10, 8] : undefined };
      const lines = gen.linearPath(el.points, lineOpts);
      const paths = gen.toPaths(lines).map((p) => ({ ...p, dashed: el.dashed }));
      for (const p of paths) {
        out.push(`<path d="${p.d}" stroke="${p.stroke}" stroke-width="${p.strokeWidth}" fill="none" stroke-linecap="round" stroke-linejoin="round"${p.dashed ? ' stroke-dasharray="10 8"' : ""}/>`);
      }
      const n = el.points.length;
      for (const tip of arrowHead(el.points[n - 2], el.points[n - 1])) {
        out.push(...svgPaths(gen.line(el.points[n - 1][0], el.points[n - 1][1], tip[0], tip[1], { ...opts, seed: nextSeed() })));
      }
    } else if (el.kind === "text") {
      text(el.x, el.y, el.text, el.size, el.anchor, el.muted ? t.muted : t.text);
    }
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="KubeRBACGuard: the API server's audit log or audit webhook feeds collect, which commits counts and a cursor to SQLite; report reads usage and a read-only RBAC snapshot and outputs Used, Unused, Unobservable and Redundant verdicts as Markdown or JSON.">
<style>@font-face{font-family:"Virgil";src:url(data:font/woff2;base64,${font}) format("woff2");}</style>
${out.join("\n")}
</svg>
`;
}

// Excalidraw scene: same geometry, editable on excalidraw.com.
function renderExcalidraw() {
  seedCounter = 0;
  const elements = [];
  let n = 0;
  const base = (type, x, y, w, h, extra = {}) => ({
    id: `kbg-${n++}`, type, x, y, width: w, height: h, angle: 0,
    strokeColor: "#1e1e1e", backgroundColor: "transparent", fillStyle: "solid",
    strokeWidth: 2, strokeStyle: "solid", roughness: 1, opacity: 100,
    groupIds: [], frameId: null, roundness: null, seed: nextSeed(), version: 1,
    versionNonce: n * 31, isDeleted: false, boundElements: null, updated: 1, link: null, locked: false,
    ...extra,
  });
  const textEl = (x, y, s, size, align = "center", color = "#1e1e1e", containerId = null) => {
    const w = s.length * size * 0.55;
    return base("text", align === "center" ? x - w / 2 : align === "right" ? x - w : x, y - size * 0.625, w, size * 1.25, {
      strokeColor: color, text: s, originalText: s, fontSize: size, fontFamily: 1,
      textAlign: align, verticalAlign: "middle", containerId, autoResize: true, lineHeight: 1.25,
    });
  };

  for (const el of scene) {
    if (el.kind === "rect" || el.kind === "ellipse") {
      const shape = base(el.kind === "rect" ? "rectangle" : "ellipse", el.x, el.y, el.w, el.h, {
        backgroundColor: themes.light.fill[el.fill],
        roundness: el.kind === "rect" ? { type: 3 } : { type: 2 },
      });
      elements.push(shape);
      const cx = el.x + el.w / 2;
      const cy = el.y + el.h / 2;
      if (el.sub) {
        elements.push(textEl(cx, cy - 14, el.title, 24));
        elements.push(textEl(cx, cy + 20, el.sub, 16, "center", themes.light.muted));
      } else {
        elements.push(textEl(cx, cy, el.title, el.h < 50 ? 18 : 22));
      }
    } else if (el.kind === "arrow") {
      const [x0, y0] = el.points[0];
      const xs = el.points.map((p) => p[0]);
      const ys = el.points.map((p) => p[1]);
      elements.push(base("arrow", x0, y0, Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys), {
        points: el.points.map(([x, y]) => [x - x0, y - y0]),
        strokeStyle: el.dashed ? "dashed" : "solid",
        roundness: { type: 2 }, startBinding: null, endBinding: null,
        startArrowhead: null, endArrowhead: "arrow", lastCommittedPoint: null, elbowed: false,
      }));
    } else if (el.kind === "text") {
      elements.push(textEl(el.x, el.y, el.text, el.size, el.anchor === "start" ? "left" : el.anchor === "end" ? "right" : "center", themes.light.muted));
    }
  }

  return JSON.stringify({
    type: "excalidraw", version: 2, source: "https://github.com/ruslanpylypiuk/Kube-RBAC-Guard",
    elements, appState: { viewBackgroundColor: "#ffffff", gridSize: null }, files: {},
  }, null, 2) + "\n";
}

mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, "how-it-works-light.svg"), renderSVG("light"));
writeFileSync(join(outDir, "how-it-works-dark.svg"), renderSVG("dark"));
writeFileSync(join(outDir, "how-it-works.excalidraw"), renderExcalidraw());
console.log("wrote docs/diagrams/how-it-works{-light.svg,-dark.svg,.excalidraw}");
