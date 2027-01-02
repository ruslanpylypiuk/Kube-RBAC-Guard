// Takes the UI screenshots in docs/images from `kuberbacguard demo`: `make screenshots`.
//
// The clusters one needs more clusters than the demo has, so it is taken from a
// copy of the demo's database that holds it under several names, each with data
// as old as FLEET says.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import sharp from "sharp";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const BIN = join(ROOT, "bin/kuberbacguard");
const PORT = Number(process.env.PORT || 19600);
const VIEWPORT = { width: 1440, height: 900 };
const SCALE = 2;

const MINUTE = 60, HOUR = 60 * MINUTE, DAY = 24 * HOUR;
// rbac and log are how many seconds older than the demo's they are.
const FLEET = [
  { name: "data-platform" },
  { name: "edge-ams-02" },
  { name: "edge-fra-01" },
  { name: "legacy-onprem", rbac: 12 * DAY + 3 * HOUR, log: 12 * DAY + 3 * HOUR },
  { name: "ml-research", noRBAC: true },
  { name: "prod-ap-south-1", rbac: 2 * DAY + 6 * HOUR, log: 2 * DAY + 6 * HOUR },
  { name: "prod-eu-west-1" },
  { name: "prod-us-east-1" },
  { name: "sandbox", log: 5 * HOUR + 19 * MINUTE },
  { name: "staging-eu" },
];
const OPENED = "prod-eu-west-1";

// The page asks for the system's fonts, which differ by machine.
const fontFace = (family, file) => {
  const data = readFileSync(new URL(`node_modules/@fontsource-variable/${file}`, import.meta.url)).toString("base64");
  return `@font-face { font-family: "${family}"; font-weight: 100 900; src: url(data:font/woff2;base64,${data}); }`;
};
const FONTS = `${fontFace("Shot Sans", "inter/files/inter-latin-wght-normal.woff2")}
${fontFace("Shot Mono", "jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2")}
:root { --ui: "Shot Sans", sans-serif !important; --mono: "Shot Mono", monospace !important; }`;

const running = [];

// Starts the binary and resolves to what it logged once it answers on port.
async function start(port, ...args) {
  const child = spawn(BIN, [...args, "--listen", `127.0.0.1:${port}`], { stdio: ["ignore", "ignore", "pipe"] });
  const exited = new Promise(resolve => child.once("close", resolve));
  running.push(() => { child.kill("SIGINT"); return exited; });
  let log = "";
  child.stderr.on("data", chunk => { log += chunk; });
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) break;
    // a server someone else left on the port would answer too, so wait for this one's line
    if (log.includes("serving the UI on")) {
      const res = await fetch(`http://127.0.0.1:${port}/api/v1/clusters`).catch(() => null);
      if (res?.ok && !(await res.json()).counting) return log;
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`kuberbacguard ${args.join(" ")} did not start:\n${log}`);
}

async function except(port, body) {
  const res = await fetch(`http://127.0.0.1:${port}/api/v1/exceptions?cluster=demo`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: `http://127.0.0.1:${port}` },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`exception: ${res.status} ${await res.text()}`);
}

// Copies the demo's database to file, with the demo under every name in FLEET.
function writeFleet(demoDB, file) {
  const demo = new DatabaseSync(demoDB, { readOnly: true });
  demo.prepare("VACUUM INTO ?").run(file);
  demo.close();
  const db = new DatabaseSync(file);
  const columns = table => db.prepare("SELECT name FROM pragma_table_info(?)").all(table).map(c => c.name);
  const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all().map(t => t.name)
    .filter(t => columns(t).includes("cluster"));
  for (const c of FLEET) {
    if (c.name === OPENED) continue;
    const older = { windows: ["log", "start_at", "end_at"], snapshots: ["rbac", "taken_at", "checked_at"] };
    for (const [table, [age, ...times]] of Object.entries(older)) {
      if (c.noRBAC && table === "snapshots") continue;
      const values = columns(table).map(col => col === "cluster" ? "?" : times.includes(col) ? `${col} - ${c[age] || 0} * 1000000000` : col);
      db.prepare(`INSERT INTO ${table} (${columns(table)}) SELECT ${values} FROM ${table} WHERE cluster = 'demo'`).run(c.name);
    }
  }
  for (const table of tables) db.prepare(`UPDATE ${table} SET cluster = ? WHERE cluster = 'demo'`).run(OPENED);
  db.close();
}

async function open(browser, url) {
  const context = await browser.newContext({
    viewport: VIEWPORT, deviceScaleFactor: SCALE, colorScheme: "dark", reducedMotion: "reduce",
    bypassCSP: true, locale: "en-US", timezoneId: "UTC",
  });
  const page = await context.newPage();
  await page.goto(url);
  await page.addStyleTag({ content: FONTS });
  await page.locator(".node").first().waitFor();
  const dated = page.locator("#datingClose");
  if (await dated.isVisible()) await dated.click();
  // the page lays itself out by the width of its text, so again in these fonts
  await page.evaluate(() => Promise.all([...document.fonts].map(f => f.load())));
  await page.setViewportSize({ width: VIEWPORT.width - 1, height: VIEWPORT.height });
  await page.setViewportSize(VIEWPORT);
  return page;
}

async function shoot(page, name) {
  await page.mouse.move(VIEWPORT.width / 2, VIEWPORT.height - 1);
  await page.waitForTimeout(1000);
  const file = join(ROOT, "docs/images", name);
  const before = statSync(file, { throwIfNoEntry: false })?.size ?? 0;
  const info = await sharp(await page.screenshot()).png({ palette: true, colours: 256, dither: 0, effort: 10, compressionLevel: 9 }).toFile(file);
  console.log(`docs/images/${name} ${info.width}x${info.height} ${before} -> ${info.size} bytes`);
  await page.context().close();
}

const work = mkdtempSync(join(tmpdir(), "kuberbacguard-shots-"));
let browser;
try {
  // CHROME names a browser to use in place of the one playwright-core installs
  browser = await chromium.launch({ executablePath: process.env.CHROME || undefined });

  const log = await start(PORT, "demo", "--serve");
  const demoDB = log.match(/ from (\S+\.db) /)[1];
  const deployer = { kind: "ClusterRoleBinding", name: "deployer" };
  await except(PORT, {
    subject: { kind: "ServiceAccount", namespace: "ci", name: "deployer" },
    binding: deployer, role: { ...deployer, kind: "ClusterRole" }, scope: { kind: "rule", ruleIndex: 2 },
    duration: "30d", reason: "break-glass access during the migration",
  });
  const demo = `http://127.0.0.1:${PORT}/#cluster=demo`;
  await shoot(await open(browser, demo), "ui-map.png");

  const finding = await open(browser, demo);
  await finding.locator(".node", { hasText: "runner" }).click();
  await shoot(finding, "ui-finding.png");

  const fleetDB = join(work, "fleet.db");
  writeFleet(demoDB, fleetDB);
  await start(PORT + 1, "serve", "--all-clusters", "--db", fleetDB, "--max-rbac-age", "24h", "--max-audit-lag", "1h", "--health-listen", "");
  const clusters = await open(browser, `http://127.0.0.1:${PORT + 1}/#cluster=${OPENED}`);
  await clusters.getByRole("button", { name: OPENED }).click();
  await shoot(clusters, "ui-clusters.png");
} finally {
  await browser?.close();
  await Promise.all(running.map(stop => stop()));
  rmSync(work, { recursive: true, force: true });
}
