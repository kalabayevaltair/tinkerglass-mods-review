#!/usr/bin/env node
// Automated release watcher for already-approved community mods in tinkerglass-org/tinkerglass-mods.
// Zero external dependencies (Node 24 ESM). Never approves, attests, or closes issues — it only
// opens a Mod Review issue with pre-check results and leaves final approval to a human maintainer.
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
  appendFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const CACHE_VERSION = 1;
export const ALLOWED_NEEDED = new Set(["libc.so", "libdl.so", "libm.so", "liblog.so"]);
export const FIELD_IDS = { owner: 51538223, repo: 51538252, version: 51538294 };
export const DEFAULT_MIN_AGE_MS = 10 * 60 * 1000;
export const ISSUES_REFRESH_TTL_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_MAX_ISSUES = 5;

export const LABEL_WAITING_AUTHOR = "review:waiting-author";
export const LABEL_READY = "review:ready";
export const LABEL_CHECKS_PASSED = "review:checks-passed";
export const LABEL_CHECKS_FAILED = "review:checks-failed";
export const AUTHOR_CHECKLIST_MARKER = "<!-- mod-watch:author-checklist -->";
export const AUTHOR_CHECKLIST_TEXT = "Tested on real goggles hardware and ready for maintainer review";

const READY_COMMENT_MARKER = "<!-- mod-watch:ready -->";
const CHECKS_COMMENT_MARKER = "<!-- mod-review:checks -->";
const GITHUB_API = "https://api.github.com";
const EXCLUDED_OWNER = "tinkerglass-org";
const GITHUB_USERNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const READY_CMD_RE = /^\/ready(?:[ \t]+(.*))?$/;
const STABLE_TAG_RE =
  /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const RELEASE_URL_RE =
  /^https:\/\/github\.com\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+)\/releases\/tag\/([A-Za-z0-9._+-]+)$/;
const OWNER_REPO_SEG_RE = /^[A-Za-z0-9._-]+$/;
const TAG_SEG_RE = /^[A-Za-z0-9._+-]+$/;
const MOD_ARCHIVE_RE = /^tinkerglass-mod(?:-[A-Za-z0-9._-]+)?\.zip$/;
const SHA40_RE = /^[0-9a-f]{40}$/;

const EM_AARCH64 = 183;
const SHT_STRTAB = 3;
const SHT_DYNAMIC = 6;
const DT_NULL = 0n;
const DT_NEEDED = 1n;
const DT_TEXTREL = 22n;
const DT_FLAGS = 30n;
const DF_TEXTREL = 4n;

const isObject = (value) => !!value && typeof value === "object" && !Array.isArray(value);

// ---------------------------------------------------------------------------
// 1. Strict SemVer stable tag parsing & comparison
// ---------------------------------------------------------------------------

/** Parse a stable SemVer tag (no prereleases, no leading zeroes, <= 64 chars). */
export function parseStableTag(tag) {
  if (typeof tag !== "string" || tag.length === 0 || tag.length > 64) return null;
  const match = STABLE_TAG_RE.exec(tag);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    return null;
  }
  return {
    raw: tag,
    major,
    minor,
    patch,
    normalized: `${major}.${minor}.${patch}`,
    build: match[4] ?? null,
  };
}

export function isStableTag(tag) {
  return parseStableTag(tag) !== null;
}

/** Compare two stable SemVer tags numerically, ignoring +build metadata per SemVer 2.0.0. */
export function compareStableTags(a, b) {
  const pa = parseStableTag(a);
  const pb = parseStableTag(b);
  if (!pa || !pb) throw new Error(`Cannot compare non-stable tags: ${String(a)} vs ${String(b)}`);
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  return 0;
}

function parseTimestampMs(value) {
  if (typeof value !== "string" || !value) return NaN;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : NaN;
}

/** Pick the highest stable non-draft, non-prerelease GitHub release (tie-breaking on newest date). */
export function pickNewestStableRelease(releases) {
  if (!Array.isArray(releases)) return null;
  let best = null;
  let bestTime = -Infinity;
  for (const rel of releases) {
    if (!isObject(rel) || rel.draft === true || rel.prerelease === true) continue;
    if (!isStableTag(rel.tag_name)) continue;
    const relTime = parseTimestampMs(rel.published_at || rel.created_at);
    const comparableTime = Number.isFinite(relTime) ? relTime : -Infinity;
    if (!best) {
      best = rel;
      bestTime = comparableTime;
      continue;
    }
    const cmp = compareStableTags(rel.tag_name, best.tag_name);
    if (cmp > 0 || (cmp === 0 && comparableTime > bestTime)) {
      best = rel;
      bestTime = comparableTime;
    }
  }
  return best;
}

// ---------------------------------------------------------------------------
// 2. Issue parsing, approved-repo indexing & deduplication
// ---------------------------------------------------------------------------

function extractFormSection(body, heading) {
  if (typeof body !== "string" || !body) return "";
  const lines = body.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const target = `### ${heading}`;
  let active = false;
  for (const line of lines) {
    if (line === target) {
      active = true;
      continue;
    }
    if (active && line.startsWith("### ")) break;
    if (active && line.trim().length > 0) return line.trim();
  }
  return "";
}

function normalizeFieldMap(fieldValues) {
  const map = new Map();
  if (Array.isArray(fieldValues)) {
    for (const item of fieldValues) {
      if (isObject(item) && typeof item.issue_field_name === "string" && typeof item.value === "string") {
        map.set(item.issue_field_name, item.value.trim());
      }
    }
  } else if (isObject(fieldValues)) {
    for (const [k, v] of Object.entries(fieldValues)) {
      if (typeof v === "string") map.set(k, v.trim());
    }
  }
  return map;
}

function makeReleaseRef(owner, repo, tag) {
  if (
    !OWNER_REPO_SEG_RE.test(owner) ||
    !OWNER_REPO_SEG_RE.test(repo) ||
    !TAG_SEG_RE.test(tag)
  ) {
    return null;
  }
  return {
    owner,
    repo,
    key: `${owner.toLowerCase()}/${repo.toLowerCase()}`,
    tag,
  };
}

/** Extract { owner, repo, key, tag } from issue form body or fallback issue-field-values. */
export function parseIssueReleaseRef(body, fieldValues) {
  const rawRelease = extractFormSection(body, "Release");
  if (rawRelease) {
    const cleaned = rawRelease
      .replace(/^<([^<>]+)>$/, "$1")
      .trim()
      .replace(/\/+$/, "");
    const m = RELEASE_URL_RE.exec(cleaned);
    if (m) {
      const ref = makeReleaseRef(m[1], m[2], m[3]);
      if (ref) return ref;
    }
  }

  const bodyOwner = extractFormSection(body, "Mod Owner");
  const bodyRepo = extractFormSection(body, "Mod Repo");
  const bodyTag = extractFormSection(body, "Mod Version");
  if (bodyOwner && bodyRepo && bodyTag) {
    const ref = makeReleaseRef(bodyOwner, bodyRepo, bodyTag);
    if (ref) return ref;
  }

  const fields = normalizeFieldMap(fieldValues);
  const fOwner = fields.get("Mod Owner") || "";
  const fRepo = fields.get("Mod Repo") || "";
  const fTag = fields.get("Mod Version") || "";
  if (fOwner && fRepo && fTag) {
    return makeReleaseRef(fOwner, fRepo, fTag);
  }
  return null;
}

/**
 * Build the index of approved community mod repos, open issues, and seen tags.
 * Supports both raw GitHub REST issue objects and slim cached issue records.
 */
export function buildModIndex(issues) {
  const byRepo = new Map();
  const ensure = (ref) => {
    let rec = byRepo.get(ref.key);
    if (!rec) {
      rec = {
        key: ref.key,
        owner: ref.owner,
        repo: ref.repo,
        approved: [],
        latestApproved: null,
        openIssues: [],
        seenTags: new Set(),
      };
      byRepo.set(ref.key, rec);
    }
    return rec;
  };

  for (const issue of issues ?? []) {
    if (!isObject(issue) || issue.pull_request != null) continue;
    const ref = issue.ref ?? parseIssueReleaseRef(issue.body, issue.fieldValues ?? issue.issue_field_values);
    if (!ref) continue;
    const rec = ensure(ref);
    const issueNumber = issue.number;
    const typeName = issue.typeName ?? issue.type?.name ?? null;
    const state = issue.state;
    const stateReason = issue.state_reason ?? null;
    const parsedTag = parseStableTag(ref.tag);

    rec.seenTags.add(ref.tag);
    if (parsedTag) rec.seenTags.add(parsedTag.normalized);

    if (state === "open") {
      rec.openIssues.push({ issueNumber, tag: ref.tag, typeName, key: ref.key, state });
    }

    if (
      typeName === "Mod Review" &&
      state === "closed" &&
      stateReason === "completed" &&
      parsedTag &&
      ref.owner.toLowerCase() !== EXCLUDED_OWNER
    ) {
      rec.approved.push({ issueNumber, tag: ref.tag, normalized: parsedTag.normalized });
    }
  }

  const approvedRepos = new Map();
  for (const [key, rec] of byRepo) {
    if (rec.approved.length === 0) continue;
    rec.approved.sort((a, b) => compareStableTags(b.tag, a.tag) || b.issueNumber - a.issueNumber);
    rec.latestApproved = rec.approved[0];
    rec.openIssues.sort((a, b) => a.issueNumber - b.issueNumber);
    approvedRepos.set(key, rec);
  }
  return { byRepo, approvedRepos };
}

/** Open Mod Review issues for the same repo with a valid stable tag strictly older than candidateTag. */
export function selectSupersededOpenIssues(repoRecord, candidateTag) {
  if (!isStableTag(candidateTag)) return [];
  const targetKey = String(repoRecord?.key ?? "").toLowerCase();
  if (!targetKey) return [];
  return (repoRecord?.openIssues ?? [])
    .filter((item) => {
      if (!isObject(item)) return false;
      if (item.state !== undefined && item.state !== "open") return false;
      if (item.typeName !== "Mod Review") return false;
      if (item.key !== undefined && String(item.key).toLowerCase() !== targetKey) return false;
      return isStableTag(item.tag) && compareStableTags(item.tag, candidateTag) < 0;
    })
    .sort((a, b) => a.issueNumber - b.issueNumber);
}

/** Deterministic fingerprint of a release and its mod archive assets. */
export function releaseFingerprint(release) {
  const assets = (Array.isArray(release?.assets) ? release.assets : [])
    .filter((a) => isObject(a) && typeof a.name === "string" && MOD_ARCHIVE_RE.test(a.name))
    .map((a) => `${a.name}:${a.id ?? ""}:${a.size ?? ""}:${a.digest ?? ""}:${a.updated_at ?? ""}`)
    .sort();
  return [
    String(release?.id ?? ""),
    String(release?.tag_name ?? ""),
    String(release?.updated_at || release?.published_at || ""),
    ...assets,
  ].join("|");
}

export function evaluateCandidate({
  repoRecord,
  releases,
  nowMs = Date.now(),
  minAgeMs = DEFAULT_MIN_AGE_MS,
  failedFingerprint = null,
  force = false,
}) {
  const latest = pickNewestStableRelease(releases);
  if (!latest) {
    return { action: "skip", reason: "no-stable-release", persistEtag: true };
  }
  const parsed = parseStableTag(latest.tag_name);
  if (!parsed) {
    return { action: "skip", reason: "no-stable-release", persistEtag: true };
  }
  if (compareStableTags(latest.tag_name, repoRecord.latestApproved.tag) <= 0) {
    return { action: "skip", reason: "up-to-date", tag: latest.tag_name, persistEtag: true };
  }
  if (repoRecord.seenTags.has(parsed.normalized) || repoRecord.seenTags.has(latest.tag_name)) {
    const matchingOpen = (repoRecord.openIssues ?? []).find((item) => {
      if (item.tag === latest.tag_name) return true;
      const p = parseStableTag(item.tag);
      return p !== null && p.normalized === parsed.normalized;
    });
    if (matchingOpen) {
      return {
        action: "skip",
        reason: "open-issue-exists",
        tag: latest.tag_name,
        issueNumber: matchingOpen.issueNumber,
        persistEtag: true,
      };
    }
    return {
      action: "skip",
      reason: "tag-already-reviewed",
      tag: latest.tag_name,
      persistEtag: true,
    };
  }
  const blockingOpen = (repoRecord.openIssues ?? []).find(
    (item) => isStableTag(item.tag) && compareStableTags(item.tag, latest.tag_name) >= 0,
  );
  if (blockingOpen) {
    return {
      action: "skip",
      reason: "open-issue-exists",
      tag: latest.tag_name,
      issueNumber: blockingOpen.issueNumber,
      persistEtag: true,
    };
  }

  const supersededIssues = selectSupersededOpenIssues(repoRecord, latest.tag_name);

  const publishedMs = parseTimestampMs(latest.published_at || latest.created_at);
  const ageMs = Number.isFinite(publishedMs) ? nowMs - publishedMs : Infinity;
  if (!force && Number.isFinite(publishedMs) && ageMs < minAgeMs) {
    return {
      action: "defer",
      reason: "too-new",
      tag: latest.tag_name,
      ageMs: Math.max(0, ageMs),
      persistEtag: false,
    };
  }

  const fingerprint = releaseFingerprint(latest);
  if (!force && failedFingerprint && failedFingerprint === fingerprint) {
    return {
      action: "skip",
      reason: "previously-failed-unchanged",
      tag: latest.tag_name,
      fingerprint,
      persistEtag: true,
    };
  }

  return {
    action: "check",
    release: latest,
    parsed,
    fingerprint,
    supersededIssues,
    persistEtag: true,
  };
}

// ---------------------------------------------------------------------------
// 3. Pure-JS ELF64 DT_NEEDED & DT_TEXTREL inspector
// ---------------------------------------------------------------------------

/** Inspect a 64-bit little-endian AArch64 ELF binary for DT_NEEDED and DT_TEXTREL. */
export function inspectElfNeeded(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const fail = (error) => ({ ok: false, needed: [], disallowed: [], textrel: false, error });
  if (bytes.length < 64) return fail("file too short for ELF64 header");
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return fail("bad ELF magic");
  }
  if (bytes[4] !== 2) return fail("not a 64-bit ELF file");
  if (bytes[5] !== 1) return fail("not a little-endian ELF file");
  if (bytes[6] !== 1) return fail("unsupported ELF version");

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const inRange = (off, size) => off >= 0 && size >= 0 && off + size <= bytes.length;
  const u16 = (off) => (inRange(off, 2) ? view.getUint16(off, true) : null);
  const u32 = (off) => (inRange(off, 4) ? view.getUint32(off, true) : null);
  const u64 = (off) => {
    if (!inRange(off, 8)) return null;
    const v = view.getBigUint64(off, true);
    return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : null;
  };

  const machine = u16(18);
  if (machine !== EM_AARCH64) return fail(`unexpected ELF machine ${String(machine)} (expected AArch64/${EM_AARCH64})`);
  const shoff = u64(40);
  const shentsize = u16(58);
  const shnum = u16(60);
  if (shoff === null || shentsize === null || shnum === null || shnum === 0) {
    return fail("ELF has no valid section table");
  }
  if (shentsize < 64) return fail("bad ELF section header size");
  if (!inRange(shoff, shentsize * shnum)) return fail("truncated ELF section table");

  const sections = [];
  for (let i = 0; i < shnum; i++) {
    const base = shoff + i * shentsize;
    const type = u32(base + 4);
    const offset = u64(base + 24);
    const size = u64(base + 32);
    const link = u32(base + 40);
    const entsize = u64(base + 56);
    if (type === null || offset === null || size === null || link === null || entsize === null) {
      return fail("truncated ELF section header");
    }
    sections.push({ type, offset, size, link, entsize });
  }

  const decoder = new TextDecoder();
  const cstr = (strtab, off) => {
    if (off < 0 || off >= strtab.length) return null;
    let end = off;
    while (end < strtab.length && strtab[end] !== 0) end++;
    return decoder.decode(strtab.subarray(off, end));
  };

  const neededSet = new Set();
  let textrel = false;

  for (const sec of sections) {
    if (sec.type !== SHT_DYNAMIC) continue;
    if (!inRange(sec.offset, sec.size)) return fail("truncated SHT_DYNAMIC section");
    const strsec = sections[sec.link];
    if (!strsec || strsec.type !== SHT_STRTAB || !inRange(strsec.offset, strsec.size)) {
      return fail("SHT_DYNAMIC has no valid SHT_STRTAB");
    }
    const strtab = bytes.subarray(strsec.offset, strsec.offset + strsec.size);
    const step = sec.entsize || 16;
    if (step < 16) return fail("bad SHT_DYNAMIC entry size");
    for (let relOff = 0; relOff + 16 <= sec.size; relOff += step) {
      const pos = sec.offset + relOff;
      const tag = view.getBigUint64(pos, true);
      const val = view.getBigUint64(pos + 8, true);
      if (tag === DT_NULL) break;
      if (tag === DT_NEEDED) {
        if (val > BigInt(Number.MAX_SAFE_INTEGER)) return fail("bad DT_NEEDED offset");
        const name = cstr(strtab, Number(val));
        if (name === null) return fail("DT_NEEDED offset outside string table");
        neededSet.add(name);
      } else if (tag === DT_TEXTREL) {
        textrel = true;
      } else if (tag === DT_FLAGS && (val & DF_TEXTREL) !== 0n) {
        textrel = true;
      }
    }
  }

  const needed = [...neededSet].sort();
  const disallowed = needed.filter((lib) => !ALLOWED_NEEDED.has(lib));
  const ok = disallowed.length === 0 && !textrel;
  return { ok, needed, disallowed, textrel };
}

function sortedKeys(obj) {
  return isObject(obj) ? Object.keys(obj).sort() : [];
}

function sortedMap(obj) {
  if (!isObject(obj)) return {};
  const out = {};
  for (const k of Object.keys(obj).sort()) out[k] = String(obj[k]);
  return out;
}

/** Extract surface metadata and verify ELF DT_NEEDED/DT_TEXTREL across an extracted release tree. */
export function inspectExtractedRelease(extractDir) {
  const archives = [];
  const problems = [];
  const entries = readdirSync(extractDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const root = join(extractDir, entry.name);
    const metaPath = join(root, "release.json");
    if (!existsSync(metaPath)) continue;
    const meta = JSON.parse(readFileSync(metaPath, "utf8"));
    const m = meta.manifest ?? {};
    const archiveName = `${entry.name}.zip`;
    const elf = {};

    for (const file of meta.files ?? []) {
      if (file.label !== "lib" && file.label !== "exec") continue;
      const fullPath = join(root, "files", file.path);
      if (!existsSync(fullPath)) {
        const res = { ok: false, needed: [], disallowed: [], textrel: false, error: "missing file in archive" };
        elf[file.path] = res;
        problems.push(`${archiveName}:${file.path}: ${res.error}`);
        continue;
      }
      const res = inspectElfNeeded(readFileSync(fullPath));
      elf[file.path] = res;
      if (!res.ok) {
        const parts = [];
        if (res.error) parts.push(res.error);
        if (res.disallowed.length) parts.push(`disallowed DT_NEEDED: ${res.disallowed.join(", ")}`);
        if (res.textrel) parts.push("DT_TEXTREL present");
        problems.push(`${archiveName}:${file.path}: ${parts.join("; ")}`);
      }
    }

    const menu = (Array.isArray(m.menu) ? m.menu : [])
      .map((item) => `${String(item.label ?? "")} (${String(item.kind ?? "app")} -> ${String(item.run ?? "")})`)
      .sort();
    const configKeys = sortedKeys(m.config).map((key) =>
      m.config[key]?.secret === true ? `${key} [secret]` : key,
    );
    const home = isObject(m.home)
      ? {
          card: m.home.card === true,
          status: typeof m.home.status === "string" ? m.home.status : null,
          pills: Array.isArray(m.home.pills) ? [...m.home.pills].map(String).sort() : [],
          logs: Array.isArray(m.home.logs)
            ? m.home.logs.map((l) => `${String(l.label ?? "")}:${String(l.file ?? "")}`).sort()
            : [],
        }
      : null;

    archives.push({
      archiveName,
      modId: String(m.id ?? ""),
      version: String(m.version ?? ""),
      buildSdk: String(meta.sdk ?? ""),
      manifestSdk: String(m.sdk ?? ""),
      maturity: String(m.maturity ?? "stable"),
      summary: String(m.summary ?? ""),
      platforms: sortedMap(m.platforms),
      requires: sortedMap(m.requires),
      conflicts: sortedMap(m.conflicts),
      capabilities: [...new Set((Array.isArray(m.capabilities) ? m.capabilities : []).map(String))].sort(),
      preload: !!m.build?.preload,
      bins: sortedKeys(m.build?.bins),
      images: sortedKeys(m.build?.images),
      panel: meta.panel?.entry ?? m.web?.panel ?? null,
      menu,
      configKeys,
      dataSlots: sortedKeys(m.data),
      home,
      files: (Array.isArray(meta.files) ? meta.files : [])
        .map((f) => `${f.path} (${f.label}:${f.mode})`)
        .sort(),
      elf,
    });
  }

  const elfOk = problems.length === 0;
  let elfSummary;
  if (!elfOk) {
    elfSummary = problems.join("; ");
  } else {
    const uniqueLibs = new Set();
    let elfCount = 0;
    for (const a of archives) {
      for (const info of Object.values(a.elf)) {
        elfCount++;
        for (const lib of info.needed) uniqueLibs.add(lib);
      }
    }
    const libsText = [...uniqueLibs].sort().join(", ") || "none";
    elfSummary = `${elfCount} AArch64 ELF file(s) clean (DT_NEEDED: ${libsText}; no DT_TEXTREL)`;
  }

  return { archives, elfOk, elfSummary };
}

// ---------------------------------------------------------------------------
// 4. Declared surface & SDK comparison
// ---------------------------------------------------------------------------

/** Extract bullet items from the latest github-actions[bot] AI review comment's Declared behaviour. */
export function extractAiDeclared(comments) {
  if (!Array.isArray(comments)) return [];
  let latest = null;
  for (const c of comments) {
    if (
      isObject(c) &&
      c.user?.login === "github-actions[bot]" &&
      typeof c.body === "string" &&
      c.body.startsWith("<!-- mod-review:ai -->")
    ) {
      latest = c.body;
    }
  }
  if (!latest) return [];
  const lines = latest.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const out = [];
  let active = false;
  for (const line of lines) {
    if (line === "### Declared behaviour") {
      active = true;
      continue;
    }
    if (active && line.startsWith("### ")) break;
    if (active && line.startsWith("- ")) {
      const item = line.slice(2).trim();
      if (item) out.push(item);
    }
  }
  return out;
}

function diffSets(prevArr, nextArr) {
  const prevSet = new Set(prevArr ?? []);
  const nextSet = new Set(nextArr ?? []);
  return {
    added: [...nextSet].filter((x) => !prevSet.has(x)).sort(),
    removed: [...prevSet].filter((x) => !nextSet.has(x)).sort(),
  };
}

function diffMaps(prevMap, nextMap) {
  const p = isObject(prevMap) ? prevMap : {};
  const n = isObject(nextMap) ? nextMap : {};
  const keys = [...new Set([...Object.keys(p), ...Object.keys(n)])].sort();
  const changes = [];
  for (const k of keys) {
    if (!(k in p)) changes.push(`+${k}: ${n[k]}`);
    else if (!(k in n)) changes.push(`-${k}: ${p[k]}`);
    else if (p[k] !== n[k]) changes.push(`${k}: ${p[k]} -> ${n[k]}`);
  }
  return changes;
}

function pushListDiff(items, label, prevArr, nextArr) {
  const { added, removed } = diffSets(prevArr, nextArr);
  if (added.length || removed.length) {
    const parts = [];
    if (added.length) parts.push(`+${added.join(", +")}`);
    if (removed.length) parts.push(`-${removed.join(", -")}`);
    items.push(`${label}: ${parts.join("; ")}`);
  }
}

/** Compare two extracted release surfaces (previous approved vs candidate). */
export function diffSurfaces(prevSurface, nextSurface) {
  if (!prevSurface) {
    return {
      changed: false,
      summary: "Previous approved release surface unavailable for comparison.",
      items: [],
    };
  }
  const items = [];
  const prevList = prevSurface.archives ?? [];
  const nextList = nextSurface.archives ?? [];
  const prevByName = new Map(prevList.map((a) => [a.archiveName, a]));
  const prevByMod = new Map();
  for (const a of prevList) {
    if (!prevByMod.has(a.modId)) prevByMod.set(a.modId, a);
  }
  const matchedPrev = new Set();

  for (const next of nextList) {
    let prev = prevByName.get(next.archiveName);
    let renamed = false;
    if (!prev) {
      const candidate = prevByMod.get(next.modId);
      if (candidate && !matchedPrev.has(candidate)) {
        prev = candidate;
        renamed = true;
      }
    }
    if (!prev) {
      items.push(`Added archive: ${next.archiveName} (${next.modId} ${next.version}, SDK ${next.buildSdk})`);
      continue;
    }
    matchedPrev.add(prev);
    const prefix = nextList.length > 1 || prevList.length > 1 ? `[${next.archiveName}] ` : "";
    if (renamed) items.push(`${prefix}Archive renamed: ${prev.archiveName} -> ${next.archiveName}`);
    if (prev.modId !== next.modId) items.push(`${prefix}mod.id: ${prev.modId} -> ${next.modId}`);
    if (prev.buildSdk !== next.buildSdk) items.push(`${prefix}Build SDK (release.json): ${prev.buildSdk} -> ${next.buildSdk}`);
    if (prev.manifestSdk !== next.manifestSdk) items.push(`${prefix}Manifest SDK range: ${prev.manifestSdk} -> ${next.manifestSdk}`);
    if (prev.maturity !== next.maturity) items.push(`${prefix}Maturity: ${prev.maturity} -> ${next.maturity}`);

    const platChanges = diffMaps(prev.platforms, next.platforms);
    if (platChanges.length) items.push(`${prefix}Platforms: ${platChanges.join(", ")}`);
    const reqChanges = diffMaps(prev.requires, next.requires);
    if (reqChanges.length) items.push(`${prefix}Requires: ${reqChanges.join(", ")}`);
    const confChanges = diffMaps(prev.conflicts, next.conflicts);
    if (confChanges.length) items.push(`${prefix}Conflicts: ${confChanges.join(", ")}`);

    pushListDiff(items, `${prefix}Capabilities`, prev.capabilities, next.capabilities);
    if (prev.preload !== next.preload) items.push(`${prefix}Preload library: ${prev.preload} -> ${next.preload}`);
    pushListDiff(items, `${prefix}Binaries`, prev.bins, next.bins);

    const imgDiff = diffSets(prev.images, next.images);
    if (imgDiff.added.length || imgDiff.removed.length) {
      const parts = [];
      if (imgDiff.added.length) parts.push(`+${imgDiff.added.join(", +")}`);
      if (imgDiff.removed.length) parts.push(`-${imgDiff.removed.join(", -")}`);
      items.push(`${prefix}Radio firmware images (build.images): ${parts.join("; ")}`);
    }

    if ((prev.panel ?? null) !== (next.panel ?? null)) {
      items.push(`${prefix}Web panel: ${prev.panel ?? "none"} -> ${next.panel ?? "none"}`);
    }

    const elfPaths = [...new Set([...Object.keys(prev.elf ?? {}), ...Object.keys(next.elf ?? {})])].sort();
    for (const p of elfPaths) {
      const pElf = prev.elf?.[p];
      const nElf = next.elf?.[p];
      if (!pElf && nElf) {
        items.push(`${prefix}ELF DT_NEEDED (${p}): new [${nElf.needed.join(", ") || "none"}]`);
      } else if (pElf && !nElf) {
        items.push(`${prefix}ELF DT_NEEDED (${p}): removed`);
      } else {
        pushListDiff(items, `${prefix}ELF DT_NEEDED (${p})`, pElf.needed, nElf.needed);
      }
    }

    pushListDiff(items, `${prefix}Menu`, prev.menu, next.menu);
    pushListDiff(items, `${prefix}Config keys`, prev.configKeys, next.configKeys);
    pushListDiff(items, `${prefix}Data slots`, prev.dataSlots, next.dataSlots);
    if (JSON.stringify(prev.home ?? null) !== JSON.stringify(next.home ?? null)) {
      items.push(`${prefix}Home surface changed`);
    }
    pushListDiff(items, `${prefix}Files`, prev.files, next.files);
  }

  for (const prev of prevList) {
    if (!matchedPrev.has(prev)) {
      items.push(`Removed archive: ${prev.archiveName} (${prev.modId} ${prev.version})`);
    }
  }

  return {
    changed: items.length > 0,
    summary: items.length
      ? `${items.length} declared surface/SDK change(s) detected.`
      : "No declared surface, SDK, or DT_NEEDED changes vs previous approved release.",
    items,
  };
}

// ---------------------------------------------------------------------------
// 5. Safe Markdown rendering
// ---------------------------------------------------------------------------

/** Sanitize untrusted single-line text for GitHub Markdown (no pings, HTML, control chars, or pipes). */
export function sanitizeInline(input, maxLen = 400) {
  let s = String(input ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (s.length > maxLen) s = `${s.slice(0, maxLen - 1)}…`;
  return s
    .replace(/@/g, "@\u200b")
    .replace(/</g, "&lt;")
    .replace(/\|/g, "\\|");
}

/** Sanitize untrusted multi-line text while neutralizing pings, HTML, and heading injection. */
export function sanitizeBlock(input, maxLen = 2000) {
  let s = String(input ?? "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
    .trim();
  if (s.length > maxLen) s = `${s.slice(0, maxLen - 1)}…`;
  return s
    .replace(/@/g, "@\u200b")
    .replace(/</g, "&lt;")
    .replace(/^(\s*)(#{1,6})(\s)/gm, "$1\\$2$3");
}

function sanitizeChecksMarkdown(md) {
  return String(md ?? "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/@/g, "@\u200b")
    .replace(/</g, "&lt;");
}

function shortCommit(sha) {
  return typeof sha === "string" && SHA40_RE.test(sha) ? sha.slice(0, 7) : sha;
}

/** Render a Mod Review issue strictly matching .github/ISSUE_TEMPLATE/mod-review.yml. */
export function renderReviewIssue({
  owner,
  repo,
  tag,
  prevApproved,
  review,
  surface,
  surfaceDiff,
  prevCommit = null,
  prevAiDeclared = [],
  supersededIssues = [],
}) {
  const primary = surface.archives[0] ?? {
    modId: repo,
    version: tag.replace(/^v/, ""),
    maturity: "stable",
    summary: "",
  };
  const modId = primary.modId || repo;
  const releaseUrl = `https://github.com/${owner}/${repo}/releases/tag/${tag}`;
  const title = `Update: ${modId} ${tag}`;

  const summaryBlock = primary.summary
    ? sanitizeBlock(primary.summary, 1000)
    : "_No summary provided in manifest._";
  const archiveNames = review.archives.map((a) => `\`${sanitizeInline(a.name, 100)}\``).join(", ") || "none";
  const whatLines = [
    summaryBlock,
    "",
    `Mod id \`${sanitizeInline(modId, 64)}\`, maturity \`${sanitizeInline(primary.maturity, 32)}\`, archive(s): ${archiveNames}.`,
    `Updates previously approved \`${sanitizeInline(prevApproved.tag, 64)}\` from #${prevApproved.issueNumber}.`,
  ];

  const newCommit = (() => {
    const commits = [...new Set(review.archives.map((a) => a.commit).filter((c) => SHA40_RE.test(String(c))))];
    return commits.length === 1 ? commits[0] : null;
  })();
  const compareFrom = prevCommit && SHA40_RE.test(prevCommit) ? prevCommit : prevApproved.tag;
  const compareTo = newCommit ?? tag;
  const compareUrl = `https://github.com/${owner}/${repo}/compare/${encodeURIComponent(compareFrom)}...${encodeURIComponent(compareTo)}`;

  const notesLines = [
    "Automated update submission for an already-approved repository. **Human review and explicit `/attest` remain required — this bot never approves or attests releases.**",
    "",
    `- **Diff:** ${compareUrl} (\`${sanitizeInline(shortCommit(compareFrom), 64)}\` → \`${sanitizeInline(shortCommit(compareTo), 64)}\`)`,
    `- **Pre-checks:** \`tg mod review\` ${review.ok ? "passed" : "failed"}; ${sanitizeInline(surface.elfSummary, 300)}`,
    `- **Surface & SDK comparison (\`${sanitizeInline(prevApproved.tag, 64)}\` → \`${sanitizeInline(tag, 64)}\`):** ${sanitizeInline(surfaceDiff.summary, 300)}`,
  ];

  if (surfaceDiff.items.length > 0) {
    for (const item of surfaceDiff.items.slice(0, 40)) {
      notesLines.push(`  - ${sanitizeInline(item, 300)}`);
    }
    if (surfaceDiff.items.length > 40) {
      notesLines.push(`  - … and ${surfaceDiff.items.length - 40} more change(s)`);
    }
  }

  const buildWorkflowWarn = review.checks.find((c) => c.id === "build-workflow" && c.status === "warn");
  if (buildWorkflowWarn) {
    notesLines.push(`- **Build workflow warning:** ${sanitizeInline(buildWorkflowWarn.detail, 300)}`);
  }

  if (supersededIssues.length > 0) {
    const list = supersededIssues.map((s) => `#${s.issueNumber} (\`${sanitizeInline(s.tag, 64)}\`)`).join(", ");
    notesLines.push(`- **Supersedes open issue(s):** ${list}`);
  }

  if (prevAiDeclared.length > 0) {
    notesLines.push("", `**Previously declared behaviour (from #${prevApproved.issueNumber} AI review):**`);
    for (const item of prevAiDeclared.slice(0, 30)) {
      notesLines.push(`- ${sanitizeInline(item, 300)}`);
    }
  }

  const authorPing = GITHUB_USERNAME_RE.test(owner) ? `@${owner}` : "the repository owner";
  notesLines.push(
    "",
    AUTHOR_CHECKLIST_MARKER,
    `- [ ] ${AUTHOR_CHECKLIST_TEXT}`,
    "",
    `> **Waiting for author confirmation (\`${LABEL_WAITING_AUTHOR}\`):** ${authorPing} — after testing this release on hardware, reply with \`/ready\` (e.g. \`/ready Goggles 3 01.00.1600\`) to move this issue into the review queue. Maintainers/collaborators may also check the box above.`,
  );

  const body = [
    "### Release",
    "",
    releaseUrl,
    "",
    "### What the mod does",
    "",
    ...whatLines,
    "",
    "### Tested on",
    "",
    "Not tested on a device",
    "",
    "### Goggles firmware tested",
    "",
    "_No response_",
    "",
    "### Anything reviewers should look at",
    "",
    ...notesLines,
    "",
  ].join("\n");

  return { title, body };
}

/**
 * Render the <!-- mod-review:checks --> bot comment matching mod-review.yml and mod-attest.yml.
 * Preserves verbatim backticked 64-hex archive SHA-256 hashes required by /attest.
 */
export function renderChecksComment({ checksMd, owner, repo, approvedList, elfSummary, ok }) {
  const approvedText = approvedList.map((a) => `${sanitizeInline(a.tag, 64)} in #${a.issueNumber}`).join(", ");
  const extraRows = [
    `| ✅ | Earlier versions | ${sanitizeInline(`${owner}/${repo}`, 160)}: ${approvedText} approved |`,
    `| ${ok ? "✅" : "❌"} | ELF dependencies | ${sanitizeInline(elfSummary, 300)} |`,
  ];

  const lines = sanitizeChecksMarkdown(checksMd).split("\n");
  let sawTable = false;
  let inserted = false;
  const merged = [];
  for (const line of lines) {
    if (line.startsWith("|")) sawTable = true;
    else if (sawTable && !inserted) {
      merged.push(...extraRows);
      inserted = true;
    }
    merged.push(line);
  }
  if (sawTable && !inserted) merged.push(...extraRows);

  const out = [
    "<!-- mod-review:checks -->",
    "## Mod review checks",
    "",
    merged.join("\n").trimEnd(),
    "",
    "---",
    "_If the release changes, edit the issue or comment `/recheck` (issue author or maintainer) to check again._",
  ];
  if (ok) {
    out.push("_A maintainer (maintain or admin permission) can comment `/ai-review` to request an AI-assisted review of the source. It is advisory; only maintainers can request it._");
  }
  out.push("");
  return out.join("\n");
}

// ---------------------------------------------------------------------------
// 6. Cache & GitHub API client
// ---------------------------------------------------------------------------

export function createEmptyCache() {
  return {
    version: CACHE_VERSION,
    issues: { etag: null, fetchedAt: 0, items: [], fieldCache: {} },
    repos: {},
    failedChecks: {},
    approvedSurfaces: {},
  };
}

export function loadCache(filePath) {
  if (!filePath || !existsSync(filePath)) return createEmptyCache();
  try {
    const raw = JSON.parse(readFileSync(filePath, "utf8"));
    if (!isObject(raw) || raw.version !== CACHE_VERSION) return createEmptyCache();
    return {
      version: CACHE_VERSION,
      issues: isObject(raw.issues)
        ? {
            etag: typeof raw.issues.etag === "string" ? raw.issues.etag : null,
            fetchedAt: Number.isFinite(raw.issues.fetchedAt) ? raw.issues.fetchedAt : 0,
            items: Array.isArray(raw.issues.items) ? raw.issues.items : [],
            fieldCache: isObject(raw.issues.fieldCache) ? raw.issues.fieldCache : {},
          }
        : { etag: null, fetchedAt: 0, items: [], fieldCache: {} },
      repos: isObject(raw.repos) ? raw.repos : {},
      failedChecks: isObject(raw.failedChecks) ? raw.failedChecks : {},
      approvedSurfaces: isObject(raw.approvedSurfaces) ? raw.approvedSurfaces : {},
    };
  } catch {
    return createEmptyCache();
  }
}

export function saveCache(filePath, cache) {
  if (!filePath) return;
  const dir = dirname(resolve(filePath));
  mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(cache, null, 2) + "\n", "utf8");
  renameSync(tmp, filePath);
}

function parseNextLink(linkHeader) {
  if (!linkHeader) return null;
  for (const part of linkHeader.split(",")) {
    const m = /<([^>]+)>\s*;\s*rel="next"/.exec(part);
    if (m) return m[1];
  }
  return null;
}

function slimRelease(rel) {
  const assets = (Array.isArray(rel?.assets) ? rel.assets : [])
    .filter((a) => isObject(a) && typeof a.name === "string" && MOD_ARCHIVE_RE.test(a.name))
    .map((a) => ({
      id: a.id,
      name: a.name,
      size: a.size,
      digest: a.digest ?? null,
      updated_at: a.updated_at ?? null,
    }));
  return {
    id: rel.id,
    tag_name: rel.tag_name,
    draft: Boolean(rel.draft),
    prerelease: Boolean(rel.prerelease),
    published_at: rel.published_at ?? null,
    created_at: rel.created_at ?? null,
    updated_at: rel.updated_at ?? null,
    html_url: rel.html_url ?? null,
    assets,
  };
}

export function createGitHubClient({ fetchImpl = globalThis.fetch, token = "", dryRun = false } = {}) {
  const stats = { requests: 0, notModified: 0, rateLimitRemaining: null, rateLimitReset: null };

  async function request(method, urlOrPath, { etag = null, body = undefined } = {}) {
    if (dryRun && method !== "GET") {
      throw new Error(`Refusing mutating ${method} ${urlOrPath} in dry-run mode`);
    }
    const url = urlOrPath.startsWith("https://") ? urlOrPath : `${GITHUB_API}${urlOrPath}`;
    const headers = {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "tinkerglass-mod-watch/1",
    };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (etag) headers["If-None-Match"] = etag;
    if (body !== undefined) headers["Content-Type"] = "application/json";

    stats.requests++;
    const res = await fetchImpl(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    const remaining = res.headers?.get?.("x-ratelimit-remaining");
    const reset = res.headers?.get?.("x-ratelimit-reset");
    if (remaining !== null && remaining !== undefined && /^\d+$/.test(remaining)) {
      stats.rateLimitRemaining = Number(remaining);
    }
    if (reset !== null && reset !== undefined && /^\d+$/.test(reset)) {
      stats.rateLimitReset = Number(reset);
    }

    if (res.status === 304) {
      stats.notModified++;
      return { status: 304, data: null, headers: res.headers };
    }
    const text = await res.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch { data = text; }
    }
    return { status: res.status, data, headers: res.headers };
  }

  return { request, stats };
}

function slimIssueRecord(issue, ref, fieldValues) {
  return {
    number: issue.number,
    state: issue.state,
    state_reason: issue.state_reason ?? null,
    updated_at: issue.updated_at ?? null,
    typeName: issue.type?.name ?? null,
    ref,
    fieldValues: fieldValues ?? [],
  };
}

/**
 * Validate external repository_dispatch / workflow_dispatch target inputs.
 * Never trusts caller strings: rejects path traversal, URLs, malformed slugs,
 * excluded org repos, and non-stable tags before any upstream release request.
 */
export function validateDispatchTarget({ repo = "", tag = "", requireRepo = false } = {}) {
  if (typeof repo !== "string") return { ok: false, fatal: true, reason: "invalid-repo" };
  if (typeof tag !== "string") return { ok: false, fatal: true, reason: "invalid-tag" };
  const rawRepo = repo.trim();
  const rawTag = tag.trim();

  if (!rawRepo) {
    if (requireRepo) return { ok: false, fatal: true, reason: "missing-repo" };
    if (rawTag) return { ok: false, fatal: true, reason: "tag-without-repo" };
    return { ok: true, owner: null, repoName: null, key: null, tag: null };
  }

  if (rawRepo.length > 128) return { ok: false, fatal: true, reason: "invalid-repo" };
  const repoMatch = /^([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+)$/.exec(rawRepo);
  if (!repoMatch) return { ok: false, fatal: true, reason: "invalid-repo" };
  const owner = repoMatch[1];
  const repoName = repoMatch[2];
  if (owner === "." || owner === ".." || repoName === "." || repoName === ".." || owner.includes("..") || repoName.includes("..")) {
    return { ok: false, fatal: true, reason: "invalid-repo" };
  }
  const key = `${owner.toLowerCase()}/${repoName.toLowerCase()}`;
  if (owner.toLowerCase() === EXCLUDED_OWNER) {
    return { ok: false, fatal: false, reason: "excluded-org-repo", key, tag: rawTag || null };
  }

  if (rawTag) {
    if (rawTag.length > 64 || !TAG_SEG_RE.test(rawTag)) {
      return { ok: false, fatal: true, reason: "invalid-tag", key };
    }
    if (!isStableTag(rawTag)) {
      return { ok: false, fatal: false, reason: "non-stable-tag", key, tag: rawTag };
    }
  }

  return { ok: true, owner, repoName, key, tag: rawTag || null };
}

export async function discoverUpdates({
  client,
  repoSlug,
  cache,
  nowMs = Date.now(),
  minAgeMs = DEFAULT_MIN_AGE_MS,
  onlyRepo = "",
  onlyTag = "",
  requireRepo = false,
  skipUnapproved = false,
  force = false,
}) {
  const target = validateDispatchTarget({ repo: onlyRepo, tag: onlyTag, requireRepo });
  if (!target.ok) {
    if (target.fatal || !skipUnapproved) {
      throw new Error(`Invalid dispatch target (${target.reason}): ${String(onlyRepo)} ${String(onlyTag)}`.trim());
    }
    console.warn(`::notice::Skipping dispatch target ${target.key ?? onlyRepo}: ${target.reason} (0 GitHub API calls).`);
    return {
      repoSlug,
      issuesFrom304: false,
      approvedCount: 0,
      polledCount: 0,
      candidates: [],
      decisions: [
        {
          repo: target.key || onlyRepo,
          approvedTag: null,
          action: "skip",
          reason: target.reason,
          tag: target.tag || null,
          issueNumber: null,
        },
      ],
      cacheDirty: false,
      stats: { ...client.stats },
    };
  }

  let cacheDirty = false;
  const issuesPath = `/repos/${repoSlug}/issues?state=all&sort=updated&direction=desc&per_page=100`;
  const ageOfIssues = nowMs - (cache.issues.fetchedAt || 0);
  const canUseIssuesEtag =
    !force &&
    Boolean(cache.issues.etag) &&
    cache.issues.items.length > 0 &&
    ageOfIssues >= 0 &&
    ageOfIssues < ISSUES_REFRESH_TTL_MS;

  let issueRecords = cache.issues.items;
  let issuesFrom304 = false;

  const firstPage = await client.request("GET", issuesPath, {
    etag: canUseIssuesEtag ? cache.issues.etag : null,
  });

  if (firstPage.status === 304) {
    issuesFrom304 = true;
  } else if (firstPage.status === 200 && Array.isArray(firstPage.data)) {
    const rawIssues = [...firstPage.data];
    let nextUrl = parseNextLink(firstPage.headers?.get?.("link") ?? null);
    while (nextUrl) {
      const page = await client.request("GET", nextUrl);
      if (page.status !== 200 || !Array.isArray(page.data)) {
        throw new Error(`Failed to paginate issues: HTTP ${page.status}`);
      }
      rawIssues.push(...page.data);
      nextUrl = parseNextLink(page.headers?.get?.("link") ?? null);
    }

    const fieldCache = {};
    const nextRecords = [];
    for (const issue of rawIssues) {
      if (!isObject(issue) || issue.pull_request != null) continue;
      let ref = parseIssueReleaseRef(issue.body, []);
      let fieldValues = [];
      if (!ref) {
        const cached = cache.issues.fieldCache[String(issue.number)];
        if (cached && cached.updated_at === issue.updated_at && Array.isArray(cached.values)) {
          fieldValues = cached.values;
          fieldCache[String(issue.number)] = cached;
        } else {
          const fvRes = await client.request("GET", `/repos/${repoSlug}/issues/${issue.number}/issue-field-values`);
          if (fvRes.status === 200 && Array.isArray(fvRes.data)) {
            fieldValues = fvRes.data.map((f) => ({
              issue_field_name: f.issue_field_name,
              value: f.value,
            }));
            fieldCache[String(issue.number)] = { updated_at: issue.updated_at ?? null, values: fieldValues };
          } else if (fvRes.status === 404) {
            fieldCache[String(issue.number)] = { updated_at: issue.updated_at ?? null, values: [] };
          }
        }
        ref = parseIssueReleaseRef(issue.body, fieldValues);
      }
      nextRecords.push(slimIssueRecord(issue, ref, fieldValues));
    }

    cache.issues = {
      etag: firstPage.headers?.get?.("etag") ?? null,
      fetchedAt: nowMs,
      items: nextRecords,
      fieldCache,
    };
    issueRecords = nextRecords;
    cacheDirty = true;
  } else {
    throw new Error(`Failed to list issues for ${repoSlug}: HTTP ${firstPage.status}`);
  }

  const index = buildModIndex(issueRecords);
  const targets = [...index.approvedRepos.values()].sort((a, b) => a.key.localeCompare(b.key));
  const filterKey = target.key ?? "";
  if (filterKey && !index.approvedRepos.has(filterKey)) {
    if (!skipUnapproved) {
      throw new Error(`Repository "${onlyRepo}" is not in the approved Mod Review index (refusing to poll untrusted repo).`);
    }
    console.warn(`::notice::Refusing unapproved repository ${filterKey}: not in approved Mod Review index (0 upstream release calls).`);
    return {
      repoSlug,
      issuesFrom304,
      approvedCount: targets.length,
      polledCount: 0,
      candidates: [],
      decisions: [
        {
          repo: filterKey,
          approvedTag: null,
          action: "skip",
          reason: "unapproved-repo",
          tag: target.tag,
          issueNumber: null,
        },
      ],
      cacheDirty,
      stats: { ...client.stats },
    };
  }
  const selectedTargets = filterKey ? targets.filter((t) => t.key === filterKey) : targets;

  const candidates = [];
  const decisions = [];

  for (const repoRecord of selectedTargets) {
    const cachedRepo = isObject(cache.repos[repoRecord.key]) ? cache.repos[repoRecord.key] : {};
    const relRes = await client.request("GET", `/repos/${repoRecord.owner}/${repoRecord.repo}/releases?per_page=10`, {
      etag: !force && typeof cachedRepo.releasesEtag === "string" ? cachedRepo.releasesEtag : null,
    });

    let releases;
    let newEtag = cachedRepo.releasesEtag ?? null;
    let releasesChanged = false;
    if (relRes.status === 304) {
      releases = Array.isArray(cachedRepo.releases) ? cachedRepo.releases : [];
    } else if (relRes.status === 200 && Array.isArray(relRes.data)) {
      releases = relRes.data.map(slimRelease);
      newEtag = relRes.headers?.get?.("etag") ?? null;
      releasesChanged = true;
    } else {
      decisions.push({ repo: repoRecord.key, approvedTag: repoRecord.latestApproved.tag, action: "error", reason: `HTTP ${relRes.status}` });
      continue;
    }

    let evalReleases = releases;
    let usedSingleTagFallback = false;
    if (target.tag) {
      const matched = releases.find((r) => r.tag_name === target.tag);
      if (matched) {
        evalReleases = [matched];
      } else {
        const tagRes = await client.request(
          "GET",
          `/repos/${repoRecord.owner}/${repoRecord.repo}/releases/tags/${encodeURIComponent(target.tag)}`,
        );
        if (tagRes.status === 404) {
          decisions.push({
            repo: repoRecord.key,
            approvedTag: repoRecord.latestApproved.tag,
            action: "skip",
            reason: "release-not-found",
            tag: target.tag,
            issueNumber: null,
          });
          if (releasesChanged) {
            cache.repos[repoRecord.key] = {
              releasesEtag: newEtag,
              releases,
              checkedAt: new Date(nowMs).toISOString(),
            };
            cacheDirty = true;
          }
          continue;
        }
        if (tagRes.status !== 200 || !isObject(tagRes.data)) {
          decisions.push({
            repo: repoRecord.key,
            approvedTag: repoRecord.latestApproved.tag,
            action: "error",
            reason: `HTTP ${tagRes.status}`,
            tag: target.tag,
          });
          continue;
        }
        evalReleases = [slimRelease(tagRes.data)];
        usedSingleTagFallback = true;
      }
    }

    const failedEntry = cache.failedChecks[repoRecord.key];
    const decision = evaluateCandidate({
      repoRecord,
      releases: evalReleases,
      nowMs,
      minAgeMs,
      failedFingerprint: failedEntry?.fingerprint ?? null,
      force,
    });

    if (releasesChanged && decision.persistEtag) {
      cache.repos[repoRecord.key] = {
        releasesEtag: newEtag,
        releases,
        checkedAt: new Date(nowMs).toISOString(),
      };
      cacheDirty = true;
    } else if (usedSingleTagFallback && relRes.status === 304 && cachedRepo.releasesEtag) {
      cache.repos[repoRecord.key] = {
        ...cachedRepo,
        releasesEtag: null,
      };
      cacheDirty = true;
    }

    decisions.push({
      repo: repoRecord.key,
      approvedTag: repoRecord.latestApproved.tag,
      action: decision.action,
      reason: decision.reason ?? null,
      tag: decision.tag ?? decision.release?.tag_name ?? null,
      issueNumber: decision.issueNumber ?? null,
    });

    if (decision.action === "check") {
      candidates.push({
        key: repoRecord.key,
        owner: repoRecord.owner,
        repo: repoRecord.repo,
        tag: decision.release.tag_name,
        publishedAt: decision.release.published_at || decision.release.created_at || null,
        fingerprint: decision.fingerprint,
        latestApproved: repoRecord.latestApproved,
        approved: repoRecord.approved,
        supersededIssues: decision.supersededIssues ?? [],
      });
    }
  }

  return {
    repoSlug,
    issuesFrom304,
    approvedCount: targets.length,
    polledCount: selectedTargets.length,
    candidates,
    decisions,
    cacheDirty,
    stats: { ...client.stats },
  };
}

// ---------------------------------------------------------------------------
// 7. Processing candidates (tg mod review + ELF + surface diff + issue creation)
// ---------------------------------------------------------------------------

function isTransientReviewFailure(review, stderrText) {
  const combined = [
    stderrText ?? "",
    ...(review?.checks ?? []).filter((c) => c.status === "fail").map((c) => c.detail ?? ""),
  ].join("\n");
  return /\bHTTP\s+(429|5\d\d)\b|ETIMEDOUT|ECONNRESET|ENOTFOUND|EAI_AGAIN|fetch failed|aborted/i.test(combined);
}

function runTgModReview({ platformDir, url, outDir, token }) {
  const cli = join(platformDir, "bin", "tg.js");
  if (!existsSync(cli)) {
    throw new Error(`tinkerglass CLI not found at ${cli}`);
  }
  const mdPath = join(outDir, "checks.md");
  const extractDir = join(outDir, "release");
  const env = { ...process.env };
  if (token) env.GITHUB_TOKEN = token;

  let stdout = "";
  let stderr = "";
  let exitCode = 0;
  try {
    stdout = execFileSync(
      process.execPath,
      [cli, "mod", "review", url, "--json", `--markdown=${mdPath}`, `--extract=${extractDir}`],
      { cwd: platformDir, env, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch (err) {
    if (typeof err?.status === "number") {
      exitCode = err.status;
      stdout = String(err.stdout ?? "");
      stderr = String(err.stderr ?? "");
    } else {
      throw err;
    }
  }

  let review = null;
  if (stdout.trim()) {
    try {
      review = JSON.parse(stdout);
    } catch {
      review = null;
    }
  }
  const checksMd = existsSync(mdPath) ? readFileSync(mdPath, "utf8") : "";
  return { exitCode, review, checksMd, extractDir, stderr };
}

async function loadPreviousContext({ candidate, cache, platformDir, client, token, workRoot }) {
  const cacheKey = `${candidate.key}@${candidate.latestApproved.tag}`;
  const cached = cache.approvedSurfaces[cacheKey];
  if (cached && isObject(cached.surface)) {
    return { surface: cached.surface, commit: cached.commit ?? null, aiDeclared: cached.aiDeclared ?? [], dirty: false };
  }

  let surface = null;
  let commit = null;
  let aiDeclared = [];
  let dirty = false;

  try {
    const prevDir = join(workRoot, `prev-${candidate.owner}-${candidate.repo}-${candidate.latestApproved.issueNumber}`);
    mkdirSync(prevDir, { recursive: true });
    const prevUrl = `https://github.com/${candidate.owner}/${candidate.repo}/releases/tag/${candidate.latestApproved.tag}`;
    const res = runTgModReview({ platformDir, url: prevUrl, outDir: prevDir, token });
    if (res.review?.ok && existsSync(res.extractDir)) {
      surface = inspectExtractedRelease(res.extractDir);
      const commits = [...new Set((res.review.archives ?? []).map((a) => a.commit).filter((c) => SHA40_RE.test(String(c))))];
      commit = commits.length === 1 ? commits[0] : null;
      dirty = true;
    }
  } catch {
    surface = null;
  }

  try {
    const commentsRes = await client.request(
      "GET",
      `/repos/${client.repoSlug}/issues/${candidate.latestApproved.issueNumber}/comments?per_page=100`,
    );
    if (commentsRes.status === 200 && Array.isArray(commentsRes.data)) {
      aiDeclared = extractAiDeclared(commentsRes.data);
    }
  } catch {
    aiDeclared = [];
  }

  if (surface) {
    cache.approvedSurfaces[cacheKey] = { surface, commit, aiDeclared };
  }
  return { surface, commit, aiDeclared, dirty };
}

/** Format the comment posted when closing a superseded Mod Review issue. */
export function formatSupersededComment(newIssueNumber, newTag) {
  const displayTag = String(newTag ?? "").startsWith("v") ? String(newTag) : `v${String(newTag ?? "")}`;
  return `Superseded by #${newIssueNumber} (${displayTag}).`;
}

/**
 * Close older open Mod Review issues from the same repository after the newer issue is created.
 * Re-verifies every issue live before commenting and closing; makes zero mutations in dry-run mode.
 */
export async function closeSupersededIssues({
  client,
  repoSlug,
  candidate,
  newIssueNumber,
  newTag,
  dryRun = false,
}) {
  const closed = [];
  const skipped = [];
  const wouldSupersede = [];
  const list = selectSupersededOpenIssues(
    { key: candidate.key, openIssues: candidate.supersededIssues ?? [] },
    newTag,
  );
  if (list.length === 0) return { closed, skipped, wouldSupersede };

  const comment = formatSupersededComment(newIssueNumber ?? "NEW", newTag);
  if (dryRun) {
    for (const item of list) {
      wouldSupersede.push({ issueNumber: item.issueNumber, tag: item.tag, comment });
    }
    return { closed, skipped, wouldSupersede };
  }

  for (const item of list) {
    if (item.issueNumber === newIssueNumber) {
      skipped.push({ issueNumber: item.issueNumber, reason: "self" });
      continue;
    }
    const liveRes = await client.request("GET", `/repos/${repoSlug}/issues/${item.issueNumber}`);
    if (liveRes.status !== 200 || !isObject(liveRes.data)) {
      skipped.push({ issueNumber: item.issueNumber, reason: `fetch-failed-${liveRes.status}` });
      continue;
    }
    const live = liveRes.data;
    if (live.state !== "open") {
      skipped.push({ issueNumber: item.issueNumber, reason: "already-closed" });
      continue;
    }
    if (live.pull_request != null) {
      skipped.push({ issueNumber: item.issueNumber, reason: "is-pr" });
      continue;
    }
    if ((live.type?.name ?? null) !== "Mod Review") {
      skipped.push({ issueNumber: item.issueNumber, reason: "not-mod-review" });
      continue;
    }

    let fieldValues = [];
    let liveRef = parseIssueReleaseRef(live.body, []);
    if (!liveRef) {
      const fvRes = await client.request("GET", `/repos/${repoSlug}/issues/${item.issueNumber}/issue-field-values`);
      if (fvRes.status === 200 && Array.isArray(fvRes.data)) {
        fieldValues = fvRes.data.map((f) => ({ issue_field_name: f.issue_field_name, value: f.value }));
      }
      liveRef = parseIssueReleaseRef(live.body, fieldValues);
    }
    if (!liveRef || liveRef.key !== candidate.key) {
      skipped.push({ issueNumber: item.issueNumber, reason: "repo-mismatch" });
      continue;
    }
    if (!isStableTag(liveRef.tag) || compareStableTags(liveRef.tag, newTag) >= 0) {
      skipped.push({ issueNumber: item.issueNumber, reason: "tag-not-older" });
      continue;
    }

    const commentRes = await client.request("POST", `/repos/${repoSlug}/issues/${item.issueNumber}/comments`, {
      body: { body: comment },
    });
    if (commentRes.status !== 201) {
      skipped.push({ issueNumber: item.issueNumber, reason: `comment-failed-${commentRes.status}` });
      continue;
    }
    const patchRes = await client.request("PATCH", `/repos/${repoSlug}/issues/${item.issueNumber}`, {
      body: { state: "closed", state_reason: "not_planned" },
    });
    if (patchRes.status !== 200) {
      skipped.push({ issueNumber: item.issueNumber, reason: `close-failed-${patchRes.status}` });
      continue;
    }
    closed.push({ issueNumber: item.issueNumber, tag: liveRef.tag, comment });
  }

  return { closed, skipped, wouldSupersede };
}

async function createReviewIssueLive({ client, repoSlug, candidate, title, body, checksComment }) {
  let issueRes = await client.request("POST", `/repos/${repoSlug}/issues`, {
    body: { title, body, type: "Mod Review" },
  });
  if (
    issueRes.status === 422 &&
    /type/i.test(JSON.stringify(issueRes.data ?? ""))
  ) {
    console.warn(`::warning::${repoSlug} rejected issue type "Mod Review"; retrying without type.`);
    issueRes = await client.request("POST", `/repos/${repoSlug}/issues`, {
      body: { title, body },
    });
  }
  if (issueRes.status !== 201 || !issueRes.data?.number) {
    throw new Error(`Failed to create issue on ${repoSlug}: HTTP ${issueRes.status} ${JSON.stringify(issueRes.data ?? "")}`);
  }
  const number = issueRes.data.number;

  // GITHUB_TOKEN-created issues do not trigger `on: issues: [opened]` workflows, so populate
  // org issue fields, the checks comment, and the initial waiting-author label directly.
  const fieldRes = await client.request("POST", `/repos/${repoSlug}/issues/${number}/issue-field-values`, {
    body: {
      issue_field_values: [
        { field_id: FIELD_IDS.owner, value: candidate.owner },
        { field_id: FIELD_IDS.repo, value: candidate.repo },
        { field_id: FIELD_IDS.version, value: candidate.tag },
      ],
    },
  });
  if (fieldRes.status !== 200 && fieldRes.status !== 201) {
    console.warn(`::warning::could not set issue-field-values on #${number}: HTTP ${fieldRes.status}`);
  }

  const commentRes = await client.request("POST", `/repos/${repoSlug}/issues/${number}/comments`, {
    body: { body: checksComment },
  });
  if (commentRes.status !== 201) {
    throw new Error(`Created #${number} but failed to post checks comment: HTTP ${commentRes.status}`);
  }

  const labelRes = await client.request("POST", `/repos/${repoSlug}/issues/${number}/labels`, {
    body: { labels: [LABEL_WAITING_AUTHOR] },
  });
  if (labelRes.status !== 200 && labelRes.status !== 201) {
    console.warn(`::warning::could not label #${number} with ${LABEL_WAITING_AUTHOR}: HTTP ${labelRes.status}`);
  }

  return { number, url: issueRes.data.html_url ?? `https://github.com/${repoSlug}/issues/${number}` };
}

export async function processCandidates({
  client,
  repoSlug,
  plan,
  cache,
  platformDir,
  token = "",
  dryRun = false,
  force = false,
  minAgeMs = DEFAULT_MIN_AGE_MS,
  maxIssues = DEFAULT_MAX_ISSUES,
  nowMs = Date.now(),
}) {
  client.repoSlug = repoSlug;
  const workRoot = mkdtempSync(join(tmpdir(), "tg-mod-watch-"));
  let cacheDirty = false;
  let createdCount = 0;
  const results = [];

  try {
    for (const candidate of plan.candidates ?? []) {
      if (createdCount >= maxIssues) {
        results.push({ repo: candidate.key, tag: candidate.tag, outcome: "deferred-cap" });
        continue;
      }

      const candDir = join(workRoot, `cand-${candidate.owner}-${candidate.repo}`);
      mkdirSync(candDir, { recursive: true });
      const url = `https://github.com/${candidate.owner}/${candidate.repo}/releases/tag/${candidate.tag}`;

      let reviewRun;
      try {
        reviewRun = runTgModReview({ platformDir, url, outDir: candDir, token });
      } catch (err) {
        results.push({ repo: candidate.key, tag: candidate.tag, outcome: "error", reason: err.message });
        continue;
      }

      if (!reviewRun.review || isTransientReviewFailure(reviewRun.review, reviewRun.stderr)) {
        results.push({
          repo: candidate.key,
          tag: candidate.tag,
          outcome: "transient-error",
          reason: (reviewRun.stderr || "missing review JSON").trim().slice(0, 200),
        });
        continue;
      }

      const surface =
        reviewRun.review.ok && existsSync(reviewRun.extractDir)
          ? inspectExtractedRelease(reviewRun.extractDir)
          : { archives: [], elfOk: false, elfSummary: "skipped (tg mod review failed)" };

      if (!reviewRun.review.ok || !surface.elfOk) {
        const reason = !reviewRun.review.ok
          ? (reviewRun.review.checks ?? [])
              .filter((c) => c.status === "fail")
              .map((c) => `${c.id}: ${c.detail}`)
              .join("; ") || "tg mod review failed"
          : surface.elfSummary;
        const pubMs = parseTimestampMs(candidate.publishedAt);
        if (!force && (!Number.isFinite(pubMs) || nowMs - pubMs >= minAgeMs)) {
          cache.failedChecks[candidate.key] = {
            fingerprint: candidate.fingerprint,
            tag: candidate.tag,
            at: new Date(nowMs).toISOString(),
            reason: reason.slice(0, 300),
          };
          cacheDirty = true;
        }
        results.push({ repo: candidate.key, tag: candidate.tag, outcome: "checks-failed", reason });
        continue;
      }

      const prev = await loadPreviousContext({ candidate, cache, platformDir, client, token, workRoot });
      if (prev.dirty) cacheDirty = true;

      const surfaceDiff = diffSurfaces(prev.surface, surface);
      const supersededList = selectSupersededOpenIssues(
        { key: candidate.key, openIssues: candidate.supersededIssues ?? [] },
        candidate.tag,
      );
      const { title, body } = renderReviewIssue({
        owner: candidate.owner,
        repo: candidate.repo,
        tag: candidate.tag,
        prevApproved: candidate.latestApproved,
        review: reviewRun.review,
        surface,
        surfaceDiff,
        prevCommit: prev.commit,
        prevAiDeclared: prev.aiDeclared,
        supersededIssues: supersededList,
      });
      const checksComment = renderChecksComment({
        checksMd: reviewRun.checksMd,
        owner: candidate.owner,
        repo: candidate.repo,
        approvedList: candidate.approved,
        elfSummary: surface.elfSummary,
        ok: true,
      });

      if (dryRun) {
        const supersede = await closeSupersededIssues({
          client,
          repoSlug,
          candidate: { ...candidate, supersededIssues: supersededList },
          newIssueNumber: null,
          newTag: candidate.tag,
          dryRun: true,
        });
        results.push({
          repo: candidate.key,
          tag: candidate.tag,
          outcome: "dry-run-ready",
          title,
          body,
          checksComment,
          initialLabels: [LABEL_WAITING_AUTHOR],
          wouldSupersede: supersede.wouldSupersede,
          elfSummary: surface.elfSummary,
          surfaceDiff,
        });
        createdCount++;
        continue;
      }

      const created = await createReviewIssueLive({
        client,
        repoSlug,
        candidate,
        title,
        body,
        checksComment,
      });
      const supersede = await closeSupersededIssues({
        client,
        repoSlug,
        candidate: { ...candidate, supersededIssues: supersededList },
        newIssueNumber: created.number,
        newTag: candidate.tag,
        dryRun: false,
      });
      if (cache.issues) {
        cache.issues.etag = null;
        cacheDirty = true;
      }
      if (cache.failedChecks[candidate.key]) {
        delete cache.failedChecks[candidate.key];
        cacheDirty = true;
      }
      createdCount++;
      results.push({
        repo: candidate.key,
        tag: candidate.tag,
        outcome: "issue-created",
        issueNumber: created.number,
        issueUrl: created.url,
        title,
        initialLabels: [LABEL_WAITING_AUTHOR],
        supersededClosed: supersede.closed,
        supersededSkipped: supersede.skipped,
      });
    }
  } finally {
    rmSync(workRoot, { recursive: true, force: true });
  }

  return { createdCount, results, cacheDirty, stats: { ...client.stats } };
}

// ---------------------------------------------------------------------------
// 8. Author readiness confirmation (/ready comment or checklist checkbox)
// ---------------------------------------------------------------------------

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const CHECKBOX_UNCHECKED_RE = new RegExp(`^- \\[ \\] ${escapeRegExp(AUTHOR_CHECKLIST_TEXT)}\\s*$`, "m");
const CHECKBOX_CHECKED_RE = new RegExp(`^- \\[[xX]\\] ${escapeRegExp(AUTHOR_CHECKLIST_TEXT)}\\s*$`, "m");

function checklistSlice(body) {
  if (typeof body !== "string") return "";
  const idx = body.indexOf(AUTHOR_CHECKLIST_MARKER);
  if (idx < 0) return "";
  return body.slice(idx + AUTHOR_CHECKLIST_MARKER.length);
}

/** Parse a leading `/ready [optional note]` command from a comment body. */
export function parseReadyCommand(commentBody) {
  if (typeof commentBody !== "string") return null;
  const firstLine = commentBody.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")[0];
  const match = READY_CMD_RE.exec(firstLine);
  if (!match) return null;
  return { note: (match[1] ?? "").trim() };
}

export function isChecklistUnchecked(body) {
  const after = checklistSlice(body);
  return after.length > 0 && CHECKBOX_UNCHECKED_RE.test(after);
}

export function isChecklistChecked(body) {
  const after = checklistSlice(body);
  return after.length > 0 && CHECKBOX_CHECKED_RE.test(after);
}

/** Tick the author readiness checkbox strictly after the mod-watch marker. */
export function tickAuthorChecklist(body) {
  if (typeof body !== "string") return body;
  const idx = body.indexOf(AUTHOR_CHECKLIST_MARKER);
  if (idx < 0) return body;
  const head = body.slice(0, idx + AUTHOR_CHECKLIST_MARKER.length);
  const tail = body.slice(idx + AUTHOR_CHECKLIST_MARKER.length);
  const updatedTail = tail.replace(CHECKBOX_UNCHECKED_RE, `- [x] ${AUTHOR_CHECKLIST_TEXT}`);
  return `${head}${updatedTail}`;
}

/**
 * Authorize `/ready` or checklist confirmation:
 * - Rejects bots and invalid usernames.
 * - Allows the mod repository owner (case-insensitive) or repo admin/maintain collaborators.
 */
export async function authorizeReadyActor({ client, repoSlug, actor, repoOwner }) {
  if (typeof actor !== "string" || actor.endsWith("[bot]") || !GITHUB_USERNAME_RE.test(actor)) {
    return { allowed: false, role: null, reason: "invalid-or-bot-actor" };
  }
  if (typeof repoOwner === "string" && repoOwner.length > 0 && actor.toLowerCase() === repoOwner.toLowerCase()) {
    return { allowed: true, role: "repo-owner", reason: "matches-mod-owner" };
  }
  const permRes = await client.request("GET", `/repos/${repoSlug}/collaborators/${encodeURIComponent(actor)}/permission`);
  if (permRes.status === 200 && (permRes.data?.permission === "admin" || permRes.data?.permission === "maintain")) {
    return { allowed: true, role: "maintainer", reason: `permission-${permRes.data.permission}` };
  }
  return { allowed: false, role: null, reason: `unauthorized-${permRes.status}` };
}

async function listIssueComments(client, repoSlug, issueNumber) {
  const all = [];
  let nextUrl = `/repos/${repoSlug}/issues/${issueNumber}/comments?per_page=100`;
  while (nextUrl) {
    const res = await client.request("GET", nextUrl);
    if (res.status !== 200 || !Array.isArray(res.data)) break;
    all.push(...res.data);
    nextUrl = parseNextLink(res.headers?.get?.("link") ?? null);
  }
  return all;
}

export async function handleReadyEvent({
  client,
  repoSlug,
  eventName,
  issueNumber,
  actor,
  commentId = null,
  commentBody = "",
  previousBody = null,
  dryRun = false,
}) {
  if (!Number.isSafeInteger(issueNumber) || issueNumber <= 0) {
    return { action: "skip", reason: "invalid-issue-number" };
  }

  let readyNote = "";
  if (eventName === "issue_comment") {
    const parsed = parseReadyCommand(commentBody);
    if (!parsed) return { action: "skip", reason: "not-ready-command" };
    readyNote = parsed.note;
  } else if (eventName !== "issues") {
    return { action: "skip", reason: "unsupported-event" };
  }

  const issueRes = await client.request("GET", `/repos/${repoSlug}/issues/${issueNumber}`);
  if (issueRes.status !== 200 || !isObject(issueRes.data)) {
    throw new Error(`Failed to read issue #${issueNumber} on ${repoSlug}: HTTP ${issueRes.status}`);
  }
  const issue = issueRes.data;
  if (issue.pull_request != null) return { action: "skip", reason: "is-pr" };
  if (issue.state !== "open") return { action: "skip", reason: "issue-closed" };
  if ((issue.type?.name ?? null) !== "Mod Review") return { action: "skip", reason: "not-mod-review" };

  const liveLabels = new Set(
    (Array.isArray(issue.labels) ? issue.labels : [])
      .map((l) => (typeof l === "string" ? l : l?.name))
      .filter((s) => typeof s === "string"),
  );
  if (!liveLabels.has(LABEL_WAITING_AUTHOR)) {
    return { action: "skip", reason: "not-waiting-author" };
  }

  if (eventName === "issues") {
    if (!isChecklistChecked(issue.body)) {
      return { action: "skip", reason: "checklist-not-checked" };
    }
    if (typeof previousBody === "string" && !isChecklistUnchecked(previousBody)) {
      return { action: "skip", reason: "checklist-already-checked" };
    }
  }

  let fieldValues = [];
  let ref = parseIssueReleaseRef(issue.body, []);
  if (!ref) {
    const fvRes = await client.request("GET", `/repos/${repoSlug}/issues/${issueNumber}/issue-field-values`);
    if (fvRes.status === 200 && Array.isArray(fvRes.data)) {
      fieldValues = fvRes.data.map((f) => ({ issue_field_name: f.issue_field_name, value: f.value }));
    }
    ref = parseIssueReleaseRef(issue.body, fieldValues);
  }
  if (!ref) {
    return { action: "skip", reason: "missing-release-ref" };
  }

  const auth = await authorizeReadyActor({ client, repoSlug, actor, repoOwner: ref.owner });
  if (!auth.allowed) {
    if (eventName === "issue_comment" && commentId && !dryRun) {
      await client.request("POST", `/repos/${repoSlug}/issues/comments/${commentId}/reactions`, {
        body: { content: "-1" },
      });
    }
    console.warn(`::notice::${String(actor)} may not mark #${issueNumber} ready (requires repo owner ${ref.owner} or maintainer).`);
    return { action: "denied", reason: auth.reason, issueNumber, actor };
  }

  const comments = await listIssueComments(client, repoSlug, issueNumber);
  const latestChecks = [...comments]
    .reverse()
    .find(
      (c) =>
        isObject(c) &&
        c.user?.login === "github-actions[bot]" &&
        typeof c.body === "string" &&
        c.body.startsWith(CHECKS_COMMENT_MARKER),
    );
  const checksPassed = !liveLabels.has(LABEL_CHECKS_FAILED) && Boolean(latestChecks?.body?.includes("**All checks passed**"));
  const labelsToAdd = checksPassed ? [LABEL_READY, LABEL_CHECKS_PASSED] : [LABEL_READY];
  const shouldTick = eventName === "issue_comment" && isChecklistUnchecked(issue.body);

  if (dryRun) {
    return {
      action: "dry-run-ready",
      issueNumber,
      actor,
      role: auth.role,
      checksPassed,
      labelsToAdd,
      removeLabel: LABEL_WAITING_AUTHOR,
      tickedChecklist: shouldTick,
    };
  }

  if (eventName === "issue_comment" && commentId) {
    await client.request("POST", `/repos/${repoSlug}/issues/comments/${commentId}/reactions`, {
      body: { content: "eyes" },
    });
  }

  const delRes = await client.request(
    "DELETE",
    `/repos/${repoSlug}/issues/${issueNumber}/labels/${encodeURIComponent(LABEL_WAITING_AUTHOR)}`,
  );
  if (delRes.status !== 200 && delRes.status !== 204 && delRes.status !== 404) {
    throw new Error(`Failed to remove ${LABEL_WAITING_AUTHOR} from #${issueNumber}: HTTP ${delRes.status}`);
  }

  const addRes = await client.request("POST", `/repos/${repoSlug}/issues/${issueNumber}/labels`, {
    body: { labels: labelsToAdd },
  });
  if (addRes.status !== 200 && addRes.status !== 201) {
    throw new Error(`Failed to add labels ${labelsToAdd.join(", ")} on #${issueNumber}: HTTP ${addRes.status}`);
  }

  if (shouldTick) {
    const nextBody = tickAuthorChecklist(issue.body);
    if (nextBody !== issue.body) {
      const patchRes = await client.request("PATCH", `/repos/${repoSlug}/issues/${issueNumber}`, {
        body: { body: nextBody },
      });
      if (patchRes.status !== 200) {
        console.warn(`::warning::could not tick checklist on #${issueNumber}: HTTP ${patchRes.status}`);
      }
    }
  }

  const roleLabel = auth.role === "repo-owner" ? "repo owner" : "maintainer";
  const noteLine = readyNote ? `\n\nAuthor note: ${sanitizeInline(readyNote, 300)}` : "";
  const checksLine = checksPassed
    ? `Automated pre-checks passed (\`${LABEL_CHECKS_PASSED}\`).`
    : `Run \`/recheck\` to refresh automated pre-checks before reviewing.`;
  const readyComment = [
    READY_COMMENT_MARKER,
    `Marked ready for maintainer review by @${actor} (${roleLabel}).${noteLine}`,
    "",
    `${checksLine} A maintainer can now review the diff and comment \`/ai-review\` or \`/attest\`.`,
  ].join("\n");

  const existingReady = comments.find(
    (c) =>
      isObject(c) &&
      c.user?.login === "github-actions[bot]" &&
      typeof c.body === "string" &&
      c.body.startsWith(READY_COMMENT_MARKER),
  );
  if (existingReady?.id) {
    const updRes = await client.request("PATCH", `/repos/${repoSlug}/issues/comments/${existingReady.id}`, {
      body: { body: readyComment },
    });
    if (updRes.status !== 200) {
      console.warn(`::warning::could not update ready comment on #${issueNumber}: HTTP ${updRes.status}`);
    }
  } else {
    const postRes = await client.request("POST", `/repos/${repoSlug}/issues/${issueNumber}/comments`, {
      body: { body: readyComment },
    });
    if (postRes.status !== 201) {
      console.warn(`::warning::could not post ready comment on #${issueNumber}: HTTP ${postRes.status}`);
    }
  }

  return {
    action: "ready",
    issueNumber,
    actor,
    role: auth.role,
    checksPassed,
    labelsToAdd,
    removeLabel: LABEL_WAITING_AUTHOR,
    tickedChecklist: shouldTick,
  };
}

// ---------------------------------------------------------------------------
// 8. CLI entrypoint
// ---------------------------------------------------------------------------

function parseCliArgs(argv) {
  const command = argv[0] ?? "";
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("--")) continue;
    const eq = arg.indexOf("=");
    if (eq >= 0) {
      opts[arg.slice(2, eq)] = arg.slice(eq + 1);
    } else if (argv[i + 1] && !argv[i + 1].startsWith("--")) {
      opts[arg.slice(2)] = argv[++i];
    } else {
      opts[arg.slice(2)] = "true";
    }
  }
  return { command, opts };
}

function appendGithubOutput(file, entries) {
  if (!file) return;
  const lines = Object.entries(entries).map(([k, v]) => `${k}=${String(v)}`);
  appendFileSync(file, lines.join("\n") + "\n", "utf8");
}

function appendStepSummary(file, lines) {
  if (!file) return;
  appendFileSync(file, lines.join("\n") + "\n", "utf8");
}

function parseBool(v) {
  return v === true || v === "true" || v === "1";
}

function parseNonNegativeInt(v, fallback) {
  if (v === undefined || v === "") return fallback;
  const n = Number(v);
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
}

async function main() {
  const { command, opts } = parseCliArgs(process.argv.slice(2));
  const repoSlug = opts["repo-slug"] || process.env.GITHUB_REPOSITORY || "tinkerglass-org/tinkerglass-mods";
  const cachePath = opts.cache || "";
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "";
  const dryRun = parseBool(opts["dry-run"] ?? process.env.DRY_RUN);
  const force = parseBool(opts.force ?? process.env.FORCE);
  const writeCache = parseBool(opts["write-cache"]);
  const minAgeMs = parseNonNegativeInt(opts["min-age-minutes"], 10) * 60 * 1000;
  const maxIssues = Math.max(1, parseNonNegativeInt(opts["max-issues"] ?? process.env.MAX_ISSUES, DEFAULT_MAX_ISSUES));
  const ghOutput = opts["github-output"] || process.env.GITHUB_OUTPUT || "";
  const stepSummary = opts["step-summary"] || process.env.GITHUB_STEP_SUMMARY || "";

  if (command === "discover") {
    const cache = loadCache(cachePath);
    const client = createGitHubClient({ token, dryRun: false });
    const onlyRepo = opts["only-repo"] ?? process.env.ONLY_REPO ?? "";
    const onlyTag = opts["only-tag"] ?? process.env.ONLY_TAG ?? "";
    const requireRepo = parseBool(opts["require-repo"]);
    const skipUnapproved = parseBool(opts["skip-unapproved"]);
    const result = await discoverUpdates({
      client,
      repoSlug,
      cache,
      minAgeMs,
      onlyRepo,
      onlyTag,
      requireRepo,
      skipUnapproved,
      force,
    });

    if (opts.out) {
      mkdirSync(dirname(resolve(opts.out)), { recursive: true });
      writeFileSync(opts.out, JSON.stringify(result, null, 2) + "\n", "utf8");
    }
    let cacheSaved = false;
    if (cachePath && result.cacheDirty && (!dryRun || writeCache)) {
      saveCache(cachePath, cache);
      cacheSaved = true;
    }

    appendGithubOutput(ghOutput, {
      has_candidates: result.candidates.length > 0 ? "true" : "false",
      candidate_count: result.candidates.length,
      cache_dirty: result.cacheDirty ? "true" : "false",
      cache_saved: cacheSaved ? "true" : "false",
    });

    const summaryLines = [
      "### Mod watch — discovery",
      "",
      `- Approved repos: **${result.approvedCount}** (polled: ${result.polledCount})`,
      `- Issues list: ${result.issuesFrom304 ? "`304 Not Modified` (cached)" : "refreshed"}`,
      `- New candidates: **${result.candidates.length}**`,
      `- GitHub API: ${result.stats.requests} request(s), ${result.stats.notModified} × \`304\`, remaining: ${result.stats.rateLimitRemaining ?? "n/a"}`,
      "",
      "| Repository | Approved | Candidate | Action | Reason |",
      "|---|---|---|---|---|",
      ...result.decisions.map((d) =>
        `| ${d.repo} | ${d.approvedTag ? `\`${d.approvedTag}\`` : "—"} | ${d.tag ? `\`${d.tag}\`` : "—"} | ${d.action} | ${d.reason ?? (d.issueNumber ? `#${d.issueNumber}` : "—")} |`,
      ),
      "",
    ];
    appendStepSummary(stepSummary, summaryLines);
    console.log(JSON.stringify({
      approvedCount: result.approvedCount,
      polledCount: result.polledCount,
      issuesFrom304: result.issuesFrom304,
      candidates: result.candidates.map((c) => `${c.key}@${c.tag}`),
      decisions: result.decisions,
      stats: result.stats,
      cacheDirty: result.cacheDirty,
      cacheSaved,
    }, null, 2));
    return;
  }

  if (command === "process") {
    if (!opts.plan || !opts.platform) {
      throw new Error("Usage: mod-watch.mjs process --plan=<plan.json> --platform=<tinkerglass-dir> [--cache=...] [--dry-run]");
    }
    const plan = JSON.parse(readFileSync(opts.plan, "utf8"));
    const cache = loadCache(cachePath);
    const client = createGitHubClient({ token, dryRun });
    const result = await processCandidates({
      client,
      repoSlug,
      plan,
      cache,
      platformDir: resolve(opts.platform),
      token,
      dryRun,
      force,
      minAgeMs,
      maxIssues,
    });

    let cacheSaved = false;
    if (cachePath && result.cacheDirty && (!dryRun || writeCache)) {
      saveCache(cachePath, cache);
      cacheSaved = true;
    }

    appendGithubOutput(ghOutput, {
      created_count: result.createdCount,
      cache_dirty: result.cacheDirty ? "true" : "false",
      cache_saved: cacheSaved ? "true" : "false",
    });

    const summaryLines = [
      "### Mod watch — pre-checks",
      "",
      `- Mode: ${dryRun ? "`dry-run`" : "live"}`,
      `- Processed: **${result.results.length}** (issues ${dryRun ? "ready" : "created"}: **${result.createdCount}**)`,
      `- GitHub API: ${result.stats.requests} request(s), ${result.stats.notModified} × \`304\`, remaining: ${result.stats.rateLimitRemaining ?? "n/a"}`,
      "",
      ...result.results.map((r) => {
        if (r.outcome === "issue-created") {
          const sup = r.supersededClosed?.length
            ? `; superseded ${r.supersededClosed.map((s) => `#${s.issueNumber}`).join(", ")}`
            : "";
          return `- ✅ \`${r.repo}@${r.tag}\`: opened #${r.issueNumber} (\`${LABEL_WAITING_AUTHOR}\`${sup}) (${r.issueUrl})`;
        }
        if (r.outcome === "dry-run-ready") {
          const sup = r.wouldSupersede?.length
            ? `; would supersede ${r.wouldSupersede.map((s) => `#${s.issueNumber} (${s.tag})`).join(", ")}`
            : "";
          return `- 🧪 \`${r.repo}@${r.tag}\`: dry-run ready — **${r.title}** (\`${LABEL_WAITING_AUTHOR}\`${sup}; ${r.surfaceDiff.summary})`;
        }
        return `- ⚠️ \`${r.repo}@${r.tag}\`: ${r.outcome}${r.reason ? ` — ${r.reason}` : ""}`;
      }),
      "",
    ];
    appendStepSummary(stepSummary, summaryLines);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (command === "ready") {
    const eventPath = opts["event-path"] || process.env.GITHUB_EVENT_PATH || "";
    const event = eventPath && existsSync(eventPath) ? JSON.parse(readFileSync(eventPath, "utf8")) : {};
    const eventName = opts["event-name"] || process.env.EVENT_NAME || process.env.GITHUB_EVENT_NAME || "";
    const issueNumber = Number(opts["issue-number"] || process.env.ISSUE_NUMBER || event.issue?.number || 0);
    const actor = opts.actor || process.env.ACTOR || event.comment?.user?.login || event.sender?.login || "";
    const rawCommentId = opts["comment-id"] || process.env.COMMENT_ID || event.comment?.id || "";
    const commentId = /^\d+$/.test(String(rawCommentId)) ? Number(rawCommentId) : null;
    const commentBody = typeof event.comment?.body === "string" ? event.comment.body : "";
    const previousBody = typeof event.changes?.body?.from === "string" ? event.changes.body.from : null;

    const client = createGitHubClient({ token, dryRun });
    const result = await handleReadyEvent({
      client,
      repoSlug,
      eventName,
      issueNumber,
      actor,
      commentId,
      commentBody,
      previousBody,
      dryRun,
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.error("Usage: mod-watch.mjs <discover|process|ready> [options]");
  process.exit(2);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`mod-watch error: ${err?.stack || err}`);
    process.exit(1);
  });
}
