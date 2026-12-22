/**
 * Nexus Protocol — Daily Public Metrics Snapshot Updater
 * Pulls live GitHub Stars/Forks + npm last-month downloads into docs/data/metrics.json
 * Usage: node scripts/update-metrics.mjs [--agents=10] [--volume=125.5] [--community=210]
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const metricsPath = path.resolve(__dirname, "../docs/data/metrics.json");
const data = JSON.parse(fs.readFileSync(metricsPath, "utf8"));

const args = Object.fromEntries(
  process.argv.slice(2).filter((a) => a.startsWith("--")).map((a) => {
    const [k, v] = a.slice(2).split("=");
    return [k, v];
  })
);

try {
  const gh = await fetch(`https://api.github.com/repos/${data.repo}`, { headers: { "User-Agent": "nexus-metrics-updater" } }).then((r) => r.json());
  if (typeof gh.stargazers_count === "number") data.verifiedSnapshot.githubStars = gh.stargazers_count;
  if (typeof gh.forks_count === "number") data.verifiedSnapshot.githubForks = gh.forks_count;
} catch {}

let npmTotal = 0;
let published = 0;
for (const pkg of data.npmPackages) {
  try {
    const res = await fetch(`https://api.npmjs.org/downloads/point/last-month/${encodeURIComponent(pkg)}`);
    if (res.ok) {
      const j = await res.json();
      if (typeof j.downloads === "number") {
        npmTotal += j.downloads;
        published += 1;
      }
    }
  } catch {}
}
if (published > 0) {
  data.verifiedSnapshot.npmDownloadsLastMonth = npmTotal;
  data.verifiedSnapshot.npmStatus = `${published}/${data.npmPackages.length} packages live on npm`;
}

if (args.agents !== undefined) data.verifiedSnapshot.activeAgents = Number(args.agents);
if (args.volume !== undefined) data.verifiedSnapshot.mainnetVolumeUsd = Number(args.volume);
if (args.community !== undefined) data.verifiedSnapshot.communityMembers = Number(args.community);

const today = new Date().toISOString().slice(0, 10);
data.updatedAt = new Date().toISOString();
const hist = (data.dailyHistory || []).filter((h) => h.date !== today);
hist.push({
  date: today,
  githubStars: data.verifiedSnapshot.githubStars,
  npmDownloads: data.verifiedSnapshot.npmDownloadsLastMonth,
  activeAgents: data.verifiedSnapshot.activeAgents,
  mainnetVolumeUsd: data.verifiedSnapshot.mainnetVolumeUsd,
  communityMembers: data.verifiedSnapshot.communityMembers,
});
data.dailyHistory = hist.slice(-90);

fs.writeFileSync(metricsPath, JSON.stringify(data, null, 2) + "\n", "utf8");
console.log(JSON.stringify({ updated: true, date: today, snapshot: data.verifiedSnapshot }));
