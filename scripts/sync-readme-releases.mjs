#!/usr/bin/env node
/**
 * Syncs README.md release banner & Milestone Codename table from VERSION + CHANGELOG.md.
 * Usage:
 *   node scripts/sync-readme-releases.mjs          # update README.md in place
 *   node scripts/sync-readme-releases.mjs --check  # exit 1 if README.md is out of date
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const VERSION_PATH = path.join(ROOT, "VERSION");
const CHANGELOG_PATH = path.join(ROOT, "CHANGELOG.md");
const README_PATH = path.join(ROOT, "README.md");

const checkOnly = process.argv.includes("--check");

const currentVersion = fs.readFileSync(VERSION_PATH, "utf8").trim();
const changelog = fs.readFileSync(CHANGELOG_PATH, "utf8");
const readmeOrig = fs.readFileSync(README_PATH, "utf8");

// Parse all releases from CHANGELOG.md:
// ## [2026.15.0.0] — *"Ora Oceloto"* (2026-12-29)
// *Golden Ocelot — ...*
const lines = changelog.split(/\r?\n/);
const entries = [];
for (let i = 0; i < lines.length; i++) {
  const m = lines[i].match(/^## \[(\d+\.\d+\.\d+\.\d+)\]\s+[—-]\s+\*"([^"]+)"\*\s+\((\d{4}-\d{2}-\d{2})\)/);
  if (!m) continue;
  const [, version, codename, date] = m;
  const [year, milestone, shipment, fix] = version.split(".").map(Number);
  let subtitle = "";
  for (let j = i + 1; j < Math.min(i + 4, lines.length); j++) {
    const trimmed = lines[j].trim();
    if (!trimmed) continue;
    const sm = trimmed.match(/^\*([^*]+)\*$/);
    if (sm) subtitle = sm[1].trim();
    break;
  }
  entries.push({ version, year, milestone, shipment, fix, codename, date, subtitle });
}

if (!entries.length) {
  console.error("[sync-readme] No release headers found in CHANGELOG.md");
  process.exit(1);
}

// Group by Year.Milestone, keeping the main milestone entry (shipment=0, fix=0 or first with subtitle)
// and tracking whether patch/shipment releases exist under that milestone.
const milestoneMap = new Map();
for (const e of entries) {
  const key = `${e.year}.${e.milestone}`;
  const existing = milestoneMap.get(key);
  if (!existing) {
    milestoneMap.set(key, {
      key,
      year: e.year,
      milestone: e.milestone,
      latestVersion: e.version,
      baseVersion: e.version,
      codename: e.codename,
      date: e.date,
      subtitle: e.subtitle,
      count: 1,
    });
  } else {
    existing.count += 1;
    // Prefer the subtitle from the milestone base release (x.y.0.0) if present
    if (e.subtitle && (!existing.subtitle || (e.shipment === 0 && e.fix === 0))) {
      existing.subtitle = e.subtitle;
    }
    if (e.shipment === 0 && e.fix === 0) {
      existing.baseVersion = e.version;
    }
  }
}

const milestones = Array.from(milestoneMap.values()).sort((a, b) =>
  a.year !== b.year ? a.year - b.year : a.milestone - b.milestone
);

const latest = entries.find((e) => e.version === currentVersion) || entries[0];

// Build markdown list/table for README.md
const tableLines = [
  "<!-- MILESTONES:START -->",
  "| Version | Esperanto Codename | Date | Highlights |",
  "| :--- | :--- | :--- | :--- |",
  ...milestones.map((m) => {
    const verLabel = m.count > 1 ? `\`${m.year}.${m.milestone}.x.x\` (latest \`${m.latestVersion}\`)` : `\`${m.latestVersion}\``;
    const desc = (m.subtitle || "").replace(/\|/g, "\\|");
    return `| ${verLabel} | ***${m.codename}*** | ${m.date} | ${desc} |`;
  }),
  "<!-- MILESTONES:END -->",
];
const milestonesBlock = tableLines.join("\n");

let readmeNext = readmeOrig;

// 1. Update top release banner
readmeNext = readmeNext.replace(
  /(> \*\*Vard网 \(VardNet\)\*\*.*— Release \*\*)[^*]+(\*\* \(Node\.js 24 LTS\))/,
  `$1${currentVersion} *"${latest.codename}"*$2`
);

// 2. Replace MILESTONES block
if (readmeNext.includes("<!-- MILESTONES:START -->") && readmeNext.includes("<!-- MILESTONES:END -->")) {
  readmeNext = readmeNext.replace(
    /<!-- MILESTONES:START -->[\s\S]*?<!-- MILESTONES:END -->/,
    milestonesBlock
  );
} else {
  console.error("[sync-readme] Missing <!-- MILESTONES:START --> / <!-- MILESTONES:END --> markers in README.md");
  process.exit(1);
}

// Preserve original line ending style
if (readmeOrig.includes("\r\n")) {
  readmeNext = readmeNext.replace(/\r?\n/g, "\r\n");
}

if (checkOnly) {
  if (readmeNext !== readmeOrig) {
    console.error("[sync-readme] README.md is out of sync with VERSION/CHANGELOG.md. Run: node scripts/sync-readme-releases.mjs");
    process.exit(1);
  }
  console.log(`[sync-readme] OK: README.md is in sync with v${currentVersion} ("${latest.codename}", ${milestones.length} milestones).`);
} else {
  if (readmeNext !== readmeOrig) {
    fs.writeFileSync(README_PATH, readmeNext, "utf8");
    console.log(`[sync-readme] Updated README.md to v${currentVersion} ("${latest.codename}", ${milestones.length} milestones).`);
  } else {
    console.log(`[sync-readme] README.md already up to date (v${currentVersion}, ${milestones.length} milestones).`);
  }
}
