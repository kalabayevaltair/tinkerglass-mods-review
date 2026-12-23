import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUTHOR_CHECKLIST_MARKER,
  AUTHOR_CHECKLIST_TEXT,
  authorizeReadyActor,
  buildModIndex,
  closeSupersededIssues,
  compareStableTags,
  createEmptyCache,
  createGitHubClient,
  DEFAULT_MIN_AGE_MS,
  diffSurfaces,
  discoverUpdates,
  evaluateCandidate,
  extractAiDeclared,
  formatSupersededComment,
  handleReadyEvent,
  inspectElfNeeded,
  isChecklistChecked,
  isChecklistUnchecked,
  isStableTag,
  LABEL_CHECKS_FAILED,
  LABEL_CHECKS_PASSED,
  LABEL_READY,
  LABEL_WAITING_AUTHOR,
  parseIssueReleaseRef,
  parseReadyCommand,
  parseStableTag,
  pickNewestStableRelease,
  processCandidates,
  releaseFingerprint,
  renderChecksComment,
  renderReviewIssue,
  sanitizeBlock,
  sanitizeInline,
  selectSupersededOpenIssues,
  tickAuthorChecklist,
  validateDispatchTarget,
} from "../.github/scripts/mod-watch.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function makeSyntheticElf64({
  machine = 183,
  eiClass = 2,
  eiData = 1,
  needed = ["libc.so", "libdl.so"],
  dtTextrel = false,
  dtFlags = 0n,
} = {}) {
  const strings = ["\0"];
  const offsets = new Map();
  let cursor = 1;
  for (const name of needed) {
    offsets.set(name, cursor);
    strings.push(name, "\0");
    cursor += Buffer.byteLength(name) + 1;
  }
  const strtab = Buffer.from(strings.join(""), "utf8");

  const dynEntries = [];
  for (const name of needed) dynEntries.push([1n, BigInt(offsets.get(name))]);
  if (dtTextrel) dynEntries.push([22n, 0n]);
  if (dtFlags !== 0n) dynEntries.push([30n, dtFlags]);
  dynEntries.push([0n, 0n]);
  const dynamic = Buffer.alloc(dynEntries.length * 16);
  dynEntries.forEach(([tag, val], i) => {
    dynamic.writeBigUInt64LE(tag, i * 16);
    dynamic.writeBigUInt64LE(val, i * 16 + 8);
  });

  const ehdrSize = 64;
  const shoff = ehdrSize;
  const shnum = 3; // NULL, .dynstr, .dynamic
  const shentsize = 64;
  const strOff = shoff + shnum * shentsize;
  const dynOff = strOff + strtab.length;
  const total = dynOff + dynamic.length;
  const buf = Buffer.alloc(total);

  // ELF header
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = eiClass;
  buf[5] = eiData;
  buf[6] = 1;
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(machine, 18);
  buf.writeBigUInt64LE(BigInt(shoff), 40);
  buf.writeUInt16LE(shentsize, 58);
  buf.writeUInt16LE(shnum, 60);

  // Section 1: SHT_STRTAB (.dynstr)
  const sh1 = shoff + shentsize;
  buf.writeUInt32LE(3, sh1 + 4);
  buf.writeBigUInt64LE(BigInt(strOff), sh1 + 24);
  buf.writeBigUInt64LE(BigInt(strtab.length), sh1 + 32);

  // Section 2: SHT_DYNAMIC (.dynamic -> link=1)
  const sh2 = shoff + 2 * shentsize;
  buf.writeUInt32LE(6, sh2 + 4);
  buf.writeBigUInt64LE(BigInt(dynOff), sh2 + 24);
  buf.writeBigUInt64LE(BigInt(dynamic.length), sh2 + 32);
  buf.writeUInt32LE(1, sh2 + 40);
  buf.writeBigUInt64LE(16n, sh2 + 56);

  strtab.copy(buf, strOff);
  dynamic.copy(buf, dynOff);
  return new Uint8Array(buf);
}

function makeResponse(status, body = null, headers = {}) {
  const lower = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  return {
    status,
    headers: { get: (name) => lower.get(String(name).toLowerCase()) ?? null },
    text: async () => (body === null ? "" : JSON.stringify(body)),
  };
}

function makeSurface(overrides = {}) {
  return {
    archives: [
      {
        archiveName: "tinkerglass-mod.zip",
        modId: "example",
        version: "1.0.0",
        buildSdk: "1.5.0",
        manifestSdk: "^1.5.0",
        maturity: "beta",
        summary: "Example mod summary",
        platforms: { zv902: "^1.0.1600" },
        requires: { "core.display": "^1.1.0" },
        conflicts: {},
        capabilities: ["overlay"],
        preload: true,
        bins: ["example_cli"],
        images: [],
        panel: null,
        menu: ["Example (app -> example_cli)"],
        configKeys: ["enabled"],
        dataSlots: [],
        home: null,
        files: ["mods/example/bin/example_cli (exec:0755)", "mods/example/example.so (lib:0644)"],
        elf: {
          "mods/example/example.so": { ok: true, needed: ["libc.so", "libdl.so"], disallowed: [], textrel: false },
          "mods/example/bin/example_cli": { ok: true, needed: ["libc.so"], disallowed: [], textrel: false },
        },
        ...overrides,
      },
    ],
    elfOk: true,
    elfSummary: "2 AArch64 ELF file(s) clean (DT_NEEDED: libc.so, libdl.so; no DT_TEXTREL)",
  };
}

test("parseStableTag and compareStableTags handle strict SemVer", () => {
  assert.deepEqual(parseStableTag("v1.2.3"), {
    raw: "v1.2.3",
    major: 1,
    minor: 2,
    patch: 3,
    normalized: "1.2.3",
    build: null,
  });
  assert.equal(parseStableTag("1.2.3+build.42")?.normalized, "1.2.3");
  assert.equal(parseStableTag("v1.2.3-rc.1"), null);
  assert.equal(parseStableTag("v1.2.3-alpha"), null);
  assert.equal(parseStableTag("v01.2.3"), null);
  assert.equal(parseStableTag("v1.02.3"), null);
  assert.equal(parseStableTag("release-1"), null);
  assert.equal(parseStableTag("v1.2.3+" + "a".repeat(70)), null);
  assert.equal(isStableTag("v2.0.1"), true);
  assert.equal(isStableTag("v2.0.1-beta.1"), false);

  assert.equal(compareStableTags("v1.10.0", "v1.9.0"), 1);
  assert.equal(compareStableTags("v1.9.0", "v1.10.0"), -1);
  assert.equal(compareStableTags("v1.2.3", "1.2.3"), 0);
  assert.equal(compareStableTags("v1.2.3+exp.1", "v1.2.3+exp.2"), 0);
  assert.throws(() => compareStableTags("v1.0.0-rc.1", "v1.0.0"));
});

test("pickNewestStableRelease ignores drafts and prereleases", () => {
  const best = pickNewestStableRelease([
    { tag_name: "v2.0.0-rc.1", draft: false, prerelease: true, published_at: "2026-12-22T00:00:00Z" },
    { tag_name: "v3.0.0", draft: true, prerelease: false, published_at: "2026-12-22T00:00:00Z" },
    { tag_name: "v1.9.9", draft: false, prerelease: false, published_at: "2026-12-20T00:00:00Z" },
    { tag_name: "v1.10.0", draft: false, prerelease: false, published_at: "2026-12-19T00:00:00Z" },
    { tag_name: "nightly", draft: false, prerelease: false, published_at: "2026-12-23T00:00:00Z" },
  ]);
  assert.equal(best?.tag_name, "v1.10.0");
});

test("parseIssueReleaseRef supports current form, autolink, legacy sections, and issue fields", () => {
  assert.deepEqual(
    parseIssueReleaseRef("### Release\n\n  <https://github.com/Alice/tinkerglass-mod-foo/releases/tag/v1.2.3/>  \n\n### What\nx"),
    { owner: "Alice", repo: "tinkerglass-mod-foo", key: "alice/tinkerglass-mod-foo", tag: "v1.2.3" },
  );
  assert.deepEqual(
    parseIssueReleaseRef("### Mod Owner\n\nBob\n\n### Mod Repo\n\ntinkerglass-mod-bar\n\n### Mod Version\n\nv0.5.0\n"),
    { owner: "Bob", repo: "tinkerglass-mod-bar", key: "bob/tinkerglass-mod-bar", tag: "v0.5.0" },
  );
  assert.deepEqual(
    parseIssueReleaseRef("### What the mod does\n\nOld form without owner/repo/tag", [
      { issue_field_name: "Mod Owner", value: "juliensnz" },
      { issue_field_name: "Mod Repo", value: "tinkerglass-mod-overlap" },
      { issue_field_name: "Mod Version", value: "v0.4.1" },
    ]),
    { owner: "juliensnz", repo: "tinkerglass-mod-overlap", key: "juliensnz/tinkerglass-mod-overlap", tag: "v0.4.1" },
  );
  assert.equal(parseIssueReleaseRef("### Release\n\nhttps://evil.example/a/b/releases/tag/v1.0.0", []), null);
});

test("buildModIndex and evaluateCandidate enforce trust boundary, dedup, settle window, and negative cache", () => {
  const issues = [
    // Approved community mod
    {
      number: 16,
      state: "closed",
      state_reason: "completed",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.0\n",
    },
    // Approved org mod — MUST be excluded
    {
      number: 11,
      state: "closed",
      state_reason: "completed",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/tinkerglass-org/tinkerglass-mod-sounds/releases/tag/v1.3.0\n",
    },
    // Closed not_planned — not approved, but tag is seen
    {
      number: 17,
      state: "closed",
      state_reason: "not_planned",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/bob/tinkerglass-mod-clock/releases/tag/v0.1.1\n",
    },
    // Previously approved mod with open mis-typed issue (type: null)
    {
      number: 15,
      state: "closed",
      state_reason: "completed",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/carol/tinkerglass-mod-lookup/releases/tag/v1.0.0\n",
    },
    {
      number: 31,
      state: "open",
      state_reason: null,
      type: null,
      body: "### Release\n\nhttps://github.com/carol/tinkerglass-mod-lookup/releases/tag/v1.0.1\n",
    },
    // Previously approved mod with closed not_planned v1.2.0
    {
      number: 40,
      state: "closed",
      state_reason: "completed",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/dave/tinkerglass-mod-hud/releases/tag/v1.1.0\n",
    },
    {
      number: 41,
      state: "closed",
      state_reason: "not_planned",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/dave/tinkerglass-mod-hud/releases/tag/1.2.0\n",
    },
    // PR must be ignored
    {
      number: 50,
      pull_request: {},
      state: "closed",
      state_reason: "completed",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/eve/tinkerglass-mod-pr/releases/tag/v1.0.0\n",
    },
  ];

  const { approvedRepos } = buildModIndex(issues);
  assert.deepEqual([...approvedRepos.keys()].sort(), [
    "alice/tinkerglass-mod-snow",
    "carol/tinkerglass-mod-lookup",
    "dave/tinkerglass-mod-hud",
  ]);

  const nowMs = Date.parse("2026-12-23T12:00:00Z");
  const relOldEnough = {
    id: 100,
    tag_name: "v2.0.1",
    draft: false,
    prerelease: false,
    published_at: "2026-12-23T11:30:00Z",
    assets: [{ id: 1, name: "tinkerglass-mod.zip", size: 1000, digest: "sha256:aaa" }],
  };
  const relTooNew = { ...relOldEnough, published_at: "2026-12-23T11:57:00Z" };

  // Same-tag open issue (even type: null) blocks duplicate
  assert.equal(
    evaluateCandidate({
      repoRecord: approvedRepos.get("carol/tinkerglass-mod-lookup"),
      releases: [{ ...relOldEnough, tag_name: "v1.0.1" }],
      nowMs,
    }).reason,
    "open-issue-exists",
  );

  // Newer release past an open type: null issue proceeds WITHOUT scheduling it for auto-close
  const pastUntyped = evaluateCandidate({
    repoRecord: approvedRepos.get("carol/tinkerglass-mod-lookup"),
    releases: [{ ...relOldEnough, tag_name: "v1.0.2" }],
    nowMs,
  });
  assert.equal(pastUntyped.action, "check");
  assert.deepEqual(pastUntyped.supersededIssues, []);

  // Normalized tag match ("1.2.0" vs "v1.2.0") blocks reopening not_planned tag
  assert.equal(
    evaluateCandidate({
      repoRecord: approvedRepos.get("dave/tinkerglass-mod-hud"),
      releases: [{ ...relOldEnough, tag_name: "v1.2.0" }],
      nowMs,
    }).reason,
    "tag-already-reviewed",
  );

  // Settle window defers WITHOUT persisting ETag
  const deferred = evaluateCandidate({
    repoRecord: approvedRepos.get("alice/tinkerglass-mod-snow"),
    releases: [relTooNew],
    nowMs,
    minAgeMs: DEFAULT_MIN_AGE_MS,
  });
  assert.equal(deferred.action, "defer");
  assert.equal(deferred.reason, "too-new");
  assert.equal(deferred.persistEtag, false);

  // Failed-fingerprint cache skips unchanged failed release, retries when asset changes or force=true
  const fp = releaseFingerprint(relOldEnough);
  assert.equal(
    evaluateCandidate({
      repoRecord: approvedRepos.get("alice/tinkerglass-mod-snow"),
      releases: [relOldEnough],
      nowMs,
      failedFingerprint: fp,
    }).reason,
    "previously-failed-unchanged",
  );
  assert.equal(
    evaluateCandidate({
      repoRecord: approvedRepos.get("alice/tinkerglass-mod-snow"),
      releases: [{ ...relOldEnough, assets: [{ id: 2, name: "tinkerglass-mod.zip", size: 1001, digest: "sha256:bbb" }] }],
      nowMs,
      failedFingerprint: fp,
    }).action,
    "check",
  );
  assert.equal(
    evaluateCandidate({
      repoRecord: approvedRepos.get("alice/tinkerglass-mod-snow"),
      releases: [relOldEnough],
      nowMs,
      failedFingerprint: fp,
      force: true,
    }).action,
    "check",
  );
});

test("inspectElfNeeded validates AArch64 ELF64 DT_NEEDED and DT_TEXTREL", () => {
  const clean = inspectElfNeeded(makeSyntheticElf64({ needed: ["libc.so", "libdl.so", "libm.so", "liblog.so"] }));
  assert.equal(clean.ok, true);
  assert.deepEqual(clean.needed, ["libc.so", "libdl.so", "liblog.so", "libm.so"]);
  assert.deepEqual(clean.disallowed, []);
  assert.equal(clean.textrel, false);

  const badLib = inspectElfNeeded(makeSyntheticElf64({ needed: ["libc.so", "libfoo.so"] }));
  assert.equal(badLib.ok, false);
  assert.deepEqual(badLib.disallowed, ["libfoo.so"]);

  const textrel = inspectElfNeeded(makeSyntheticElf64({ needed: ["libc.so"], dtTextrel: true }));
  assert.equal(textrel.ok, false);
  assert.equal(textrel.textrel, true);

  const dfTextrel = inspectElfNeeded(makeSyntheticElf64({ needed: ["libc.so"], dtFlags: 4n }));
  assert.equal(dfTextrel.ok, false);
  assert.equal(dfTextrel.textrel, true);

  const wrongArch = inspectElfNeeded(makeSyntheticElf64({ machine: 62 }));
  assert.equal(wrongArch.ok, false);
  assert.match(wrongArch.error, /AArch64/);

  const truncated = inspectElfNeeded(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]));
  assert.equal(truncated.ok, false);
});

test("diffSurfaces and extractAiDeclared capture SDK, radio images, ELF deps, and declared items", () => {
  const prev = makeSurface();
  assert.equal(diffSurfaces(prev, makeSurface()).changed, false);

  const next = makeSurface({
    version: "1.1.0",
    buildSdk: "1.6.0",
    manifestSdk: "^1.6.0",
    platforms: { zv902: "^1.0.1600", zv300: "^1.0.0900" },
    images: ["radio_hook.bin"],
    capabilities: ["overlay", "radio"],
    configKeys: ["enabled", "api_key [secret]"],
    panel: "index.html",
    elf: {
      "mods/example/example.so": { ok: true, needed: ["libc.so", "libdl.so", "libm.so"], disallowed: [], textrel: false },
      "mods/example/bin/example_cli": { ok: true, needed: ["libc.so"], disallowed: [], textrel: false },
    },
  });
  const diff = diffSurfaces(prev, next);
  assert.equal(diff.changed, true);
  const joined = diff.items.join("\n");
  assert.match(joined, /Build SDK.*1\.5\.0 -> 1\.6\.0/);
  assert.match(joined, /Manifest SDK range.*\^1\.5\.0 -> \^1\.6\.0/);
  assert.match(joined, /Platforms.*\+zv300/);
  assert.match(joined, /Radio firmware images \(build\.images\): \+radio_hook\.bin/);
  assert.match(joined, /Web panel: none -> index\.html/);
  assert.match(joined, /ELF DT_NEEDED \(mods\/example\/example\.so\): \+libm\.so/);
  assert.match(joined, /api_key \[secret\]/);

  const aiItems = extractAiDeclared([
    { user: { login: "someone" }, body: "<!-- mod-review:ai -->\n### Declared behaviour\n- spoof" },
    {
      user: { login: "github-actions[bot]" },
      body: "<!-- mod-review:ai -->\n## AI\n### Declared behaviour\n- preload library\n- reads /proc/stat\n\n### Not assessed\n- binary",
    },
  ]);
  assert.deepEqual(aiItems, ["preload library", "reads /proc/stat"]);
});

test("renderReviewIssue and renderChecksComment follow upstream contracts and sanitize untrusted text", () => {
  const sha = "a".repeat(64);
  const commit = "b".repeat(40);
  const surface = makeSurface({
    summary: "Hello @admin <script>evil</script>\n### Release\nhttps://evil.example/fake/repo/releases/tag/v9.9.9",
  });
  const { title, body } = renderReviewIssue({
    owner: "alice",
    repo: "tinkerglass-mod-example",
    tag: "v1.0.1",
    prevApproved: { issueNumber: 12, tag: "v1.0.0", normalized: "1.0.0" },
    review: {
      ok: true,
      checks: [{ id: "build-workflow", status: "warn", detail: "custom workflow" }],
      archives: [{ name: "tinkerglass-mod.zip", size: 1024, sha256: sha, mod: "example", version: "1.0.1", commit }],
    },
    surface,
    surfaceDiff: { changed: false, summary: "No changes", items: [] },
    prevCommit: "c".repeat(40),
    prevAiDeclared: ["preload library @bot"],
    supersededIssues: [{ issueNumber: 20, tag: "v1.0.0-old" }],
  });

  assert.equal(title, "Update: example v1.0.1");
  // Match mod-review.yml & mod-attest.yml section extraction and URL regex verbatim
  const section = (heading) => {
    const lines = body.split("\n");
    let on = false;
    for (const line of lines) {
      if (line === `### ${heading}`) { on = true; continue; }
      if (on && line.startsWith("### ")) return "";
      if (on && line.trim()) return line.trim();
    }
    return "";
  };
  assert.equal(section("Release"), "https://github.com/alice/tinkerglass-mod-example/releases/tag/v1.0.1");
  assert.match(section("Release"), /^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/releases\/tag\/[A-Za-z0-9._+-]+\/?$/);
  assert.equal(section("Tested on"), "Not tested on a device");
  assert.equal(section("Goggles firmware tested"), "_No response_");
  assert.match(body, /### What the mod does/);
  assert.match(body, /### Anything reviewers should look at/);
  assert.ok(body.includes(AUTHOR_CHECKLIST_MARKER));
  assert.ok(body.includes(`- [ ] ${AUTHOR_CHECKLIST_TEXT}`));
  assert.ok(body.includes("@alice"));
  assert.ok(body.includes("`/ready`"));
  assert.ok(body.includes(LABEL_WAITING_AUTHOR));
  assert.match(body, /Supersedes open issue\(s\):.*#20/);
  assert.match(body, /@​admin/);
  assert.match(body, /&lt;script>/);
  assert.match(body, /\\### Release/);
  assert.equal(body.includes("<!-- mod-review:checks -->"), false);
  assert.equal(sanitizeInline("a|b\nc@d<e"), "a\\|b c@​d&lt;e");
  assert.equal(sanitizeBlock("### spoof\n@x"), "\\### spoof\n@​x");

  const checksComment = renderChecksComment({
    checksMd: [
      "**All checks passed** for https://github.com/alice/tinkerglass-mod-example/releases/tag/v1.0.1",
      "",
      "| | Check | Result |",
      "|---|---|---|",
      "| ✅ | Repository topic | has the \"tinkerglass-mod\" topic |",
      "",
      "| Archive | Mod | Size | SHA-256 | Built from |",
      "|---|---|---|---|---|",
      `| tinkerglass-mod.zip | example 1.0.1 | 0.01 MiB | \`${sha}\` | \`${commit}\` |`,
    ].join("\n"),
    owner: "alice",
    repo: "tinkerglass-mod-example",
    approvedList: [{ issueNumber: 12, tag: "v1.0.0" }],
    elfSummary: "1 AArch64 ELF file(s) clean (DT_NEEDED: libc.so, libdl.so; no DT_TEXTREL)",
    ok: true,
  });
  assert.ok(checksComment.startsWith("<!-- mod-review:checks -->\n"));
  assert.match(checksComment, /\| ✅ \| Earlier versions \| alice\/tinkerglass-mod-example: v1\.0\.0 in #12 approved \|/);
  assert.match(checksComment, /\| ✅ \| ELF dependencies \| 1 AArch64 ELF file\(s\) clean/);
  assert.ok(checksComment.includes(`\`${sha}\``));
  assert.match(checksComment, /\/recheck/);
  assert.match(checksComment, /\/ai-review/);
});

test("discoverUpdates uses ETag/304 caching, preserves ETag on defer, and rejects untrusted --only-repo", async () => {
  const calls = [];
  let releasePublishedAt = "2026-12-23T11:55:00Z"; // too new relative to 12:00Z
  let issueEtag = '"issues-v1"';
  let relEtag = '"rel-v1"';
  const fetchImpl = async (url, init) => {
    calls.push({ url, ifNoneMatch: init.headers["If-None-Match"] ?? null });
    if (url.includes("/issues?")) {
      if (init.headers["If-None-Match"] === issueEtag) return makeResponse(304, null, { "x-ratelimit-remaining": "4999" });
      return makeResponse(
        200,
        [
          {
            number: 16,
            state: "closed",
            state_reason: "completed",
            updated_at: "2026-12-20T00:00:00Z",
            type: { name: "Mod Review" },
            body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.0\n",
          },
        ],
        { etag: issueEtag, "x-ratelimit-remaining": "4999" },
      );
    }
    if (url.includes("/alice/tinkerglass-mod-snow/releases?")) {
      if (init.headers["If-None-Match"] === relEtag) return makeResponse(304, null, { "x-ratelimit-remaining": "4998" });
      return makeResponse(
        200,
        [
          {
            id: 201,
            tag_name: "v2.0.1",
            draft: false,
            prerelease: false,
            published_at: releasePublishedAt,
            assets: [{ id: 1, name: "tinkerglass-mod.zip", size: 123, digest: "sha256:abc" }],
          },
        ],
        { etag: relEtag, "x-ratelimit-remaining": "4998" },
      );
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const cache = createEmptyCache();
  const client = createGitHubClient({ fetchImpl, token: "test-token" });
  const nowMs = Date.parse("2026-12-23T12:00:00Z");

  // Run 1: new release too recent -> deferred, MUST NOT persist releasesEtag
  const run1 = await discoverUpdates({ client, repoSlug: "tinkerglass-org/tinkerglass-mods", cache, nowMs });
  assert.equal(run1.candidates.length, 0);
  assert.equal(run1.decisions[0].action, "defer");
  assert.equal(cache.repos["alice/tinkerglass-mod-snow"]?.releasesEtag ?? null, null);

  // Run 2: release settled -> issues hit 304, releases re-fetched (no ETag saved during defer)
  releasePublishedAt = "2026-12-23T11:40:00Z";
  const run2 = await discoverUpdates({ client, repoSlug: "tinkerglass-org/tinkerglass-mods", cache, nowMs });
  assert.equal(run2.issuesFrom304, true);
  assert.equal(run2.candidates.length, 1);
  assert.equal(run2.candidates[0].tag, "v2.0.1");
  assert.equal(cache.repos["alice/tinkerglass-mod-snow"].releasesEtag, '"rel-v1"');

  // Run 3: steady-state -> BOTH issues and releases return 304 Not Modified
  const run3 = await discoverUpdates({ client, repoSlug: "tinkerglass-org/tinkerglass-mods", cache, nowMs });
  assert.equal(run3.issuesFrom304, true);
  assert.equal(run3.stats.notModified - run2.stats.notModified, 2);

  // Untrusted repo filter refused
  await assert.rejects(
    () => discoverUpdates({ client, repoSlug: "tinkerglass-org/tinkerglass-mods", cache, nowMs, onlyRepo: "mallory/evil" }),
    /refusing to poll untrusted repo/,
  );

  // Mutating request blocked in dry-run client
  const dryClient = createGitHubClient({ fetchImpl, dryRun: true });
  await assert.rejects(() => dryClient.request("POST", "/repos/a/b/issues", { body: {} }), /dry-run/);
});

test("superseded open Mod Review issues are selected, closed only after live verification, and skipped on dry-run or check failure", async () => {
  assert.equal(formatSupersededComment(99, "v2.0.2"), "Superseded by #99 (v2.0.2).");
  assert.equal(formatSupersededComment(99, "2.0.2"), "Superseded by #99 (v2.0.2).");

  const { approvedRepos } = buildModIndex([
    {
      number: 16,
      state: "closed",
      state_reason: "completed",
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.0\n",
    },
    {
      number: 34,
      state: "open",
      state_reason: null,
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.1\n",
    },
    {
      number: 35,
      state: "open",
      state_reason: null,
      type: null, // untyped issue must NOT be auto-closed
      body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.1-note\n",
    },
    {
      number: 36,
      state: "open",
      state_reason: null,
      type: { name: "Mod Review" },
      body: "### Release\n\nhttps://github.com/bob/tinkerglass-mod-other/releases/tag/v1.0.0\n",
    },
  ]);

  const snow = approvedRepos.get("alice/tinkerglass-mod-snow");
  const nowMs = Date.parse("2026-12-23T12:00:00Z");
  const evalNew = evaluateCandidate({
    repoRecord: snow,
    releases: [
      { id: 300, tag_name: "v2.0.2", draft: false, prerelease: false, published_at: "2026-12-23T11:00:00Z", assets: [] },
    ],
    nowMs,
  });
  assert.equal(evalNew.action, "check");
  assert.deepEqual(evalNew.supersededIssues.map((s) => s.issueNumber), [34]);

  // Open issue >= candidate tag still blocks
  assert.equal(
    evaluateCandidate({
      repoRecord: {
        ...snow,
        openIssues: [{ issueNumber: 40, tag: "v2.1.0", typeName: "Mod Review", key: snow.key, state: "open" }],
      },
      releases: [
        { id: 301, tag_name: "v2.0.5", draft: false, prerelease: false, published_at: "2026-12-23T11:00:00Z", assets: [] },
      ],
      nowMs,
    }).reason,
    "open-issue-exists",
  );

  // selectSupersededOpenIssues ignores other repos, closed issues, non-Mod Review, and >= tags
  const filtered = selectSupersededOpenIssues(
    {
      key: "alice/tinkerglass-mod-snow",
      openIssues: [
        { issueNumber: 34, tag: "v2.0.1", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" },
        { issueNumber: 36, tag: "v1.0.0", typeName: "Mod Review", key: "bob/tinkerglass-mod-other", state: "open" },
        { issueNumber: 37, tag: "v2.0.0", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "closed" },
        { issueNumber: 38, tag: "v2.0.0", typeName: null, key: "alice/tinkerglass-mod-snow", state: "open" },
        { issueNumber: 39, tag: "v2.0.2", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" },
      ],
    },
    "v2.0.2",
  );
  assert.deepEqual(filtered.map((x) => x.issueNumber), [34]);

  // Dry-run makes zero mutations
  const dryMutations = [];
  const dryClient = createGitHubClient({
    fetchImpl: async (url, init) => {
      if (init.method !== "GET") dryMutations.push({ method: init.method, url });
      return makeResponse(200, {});
    },
    dryRun: true,
  });
  const dryRes = await closeSupersededIssues({
    client: dryClient,
    repoSlug: "tinkerglass-org/tinkerglass-mods",
    candidate: { key: "alice/tinkerglass-mod-snow", supersededIssues: filtered },
    newIssueNumber: null,
    newTag: "v2.0.2",
    dryRun: true,
  });
  assert.equal(dryMutations.length, 0);
  assert.deepEqual(dryRes.wouldSupersede, [{ issueNumber: 34, tag: "v2.0.1", comment: "Superseded by #NEW (v2.0.2)." }]);

  // Live mode re-verifies each issue and refuses closed, foreign-repo, non-Mod Review, and self
  const liveIssues = {
    34: { number: 34, state: "open", type: { name: "Mod Review" }, body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.1\n" },
    50: { number: 50, state: "open", type: { name: "Mod Review" }, body: "### Release\n\nhttps://github.com/bob/tinkerglass-mod-other/releases/tag/v1.0.0\n" },
    51: { number: 51, state: "closed", type: { name: "Mod Review" }, body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.1\n" },
    52: { number: 52, state: "open", type: null, body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.1\n" },
  };
  const mutations = [];
  const liveClient = createGitHubClient({
    fetchImpl: async (url, init) => {
      if (init.method !== "GET") {
        mutations.push({ method: init.method, url, body: init.body ? JSON.parse(init.body) : null });
        return makeResponse(init.method === "POST" ? 201 : 200, { ok: true });
      }
      const m = /\/issues\/(\d+)$/.exec(url);
      if (m && liveIssues[m[1]]) return makeResponse(200, liveIssues[m[1]]);
      return makeResponse(404, {});
    },
    token: "tok",
  });
  const liveRes = await closeSupersededIssues({
    client: liveClient,
    repoSlug: "tinkerglass-org/tinkerglass-mods",
    candidate: {
      key: "alice/tinkerglass-mod-snow",
      supersededIssues: [
        { issueNumber: 34, tag: "v2.0.1", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" },
        { issueNumber: 50, tag: "v1.0.0", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" },
        { issueNumber: 51, tag: "v2.0.1", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" },
        { issueNumber: 52, tag: "v2.0.1", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" },
        { issueNumber: 99, tag: "v2.0.1", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" },
      ],
    },
    newIssueNumber: 99,
    newTag: "v2.0.2",
    dryRun: false,
  });
  assert.deepEqual(liveRes.closed, [{ issueNumber: 34, tag: "v2.0.1", comment: "Superseded by #99 (v2.0.2)." }]);
  assert.deepEqual(liveRes.skipped, [
    { issueNumber: 50, reason: "repo-mismatch" },
    { issueNumber: 51, reason: "already-closed" },
    { issueNumber: 52, reason: "not-mod-review" },
    { issueNumber: 99, reason: "self" },
  ]);
  assert.equal(mutations.length, 2);
  assert.match(mutations[0].url, /\/issues\/34\/comments$/);
  assert.equal(mutations[0].body.body, "Superseded by #99 (v2.0.2).");
  assert.match(mutations[1].url, /\/issues\/34$/);
  assert.deepEqual(mutations[1].body, { state: "closed", state_reason: "not_planned" });

  // Failing pre-checks in processCandidates must NOT close older open issues
  const fakePlatform = mkdtempSync(join(tmpdir(), "tg-fake-cli-"));
  try {
    mkdirSync(join(fakePlatform, "bin"), { recursive: true });
    writeFileSync(
      join(fakePlatform, "bin", "tg.js"),
      `#!/usr/bin/env node\nconsole.log(JSON.stringify({ ok: false, checks: [{ id: "provenance", status: "fail", detail: "bad sig" }], archives: [] }));\nprocess.exit(1);\n`,
    );
    const failMutations = [];
    const failClient = createGitHubClient({
      fetchImpl: async (url, init) => {
        if (init.method !== "GET") failMutations.push({ method: init.method, url });
        return makeResponse(200, {});
      },
      token: "tok",
    });
    const procRes = await processCandidates({
      client: failClient,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      plan: {
        candidates: [
          {
            key: "alice/tinkerglass-mod-snow",
            owner: "alice",
            repo: "tinkerglass-mod-snow",
            tag: "v2.0.2",
            publishedAt: "2026-12-23T11:00:00Z",
            fingerprint: "fp-fail",
            latestApproved: { issueNumber: 16, tag: "v2.0.0", normalized: "2.0.0" },
            approved: [{ issueNumber: 16, tag: "v2.0.0", normalized: "2.0.0" }],
            supersededIssues: [{ issueNumber: 34, tag: "v2.0.1", typeName: "Mod Review", key: "alice/tinkerglass-mod-snow", state: "open" }],
          },
        ],
      },
      cache: createEmptyCache(),
      platformDir: fakePlatform,
      nowMs,
    });
    assert.equal(procRes.createdCount, 0);
    assert.equal(procRes.results[0].outcome, "checks-failed");
    assert.equal(failMutations.length, 0);
  } finally {
    rmSync(fakePlatform, { recursive: true, force: true });
  }
});

test("parseReadyCommand, checklist helpers, authorizeReadyActor, and handleReadyEvent enforce strict authorization", async () => {
  assert.deepEqual(parseReadyCommand("/ready"), { note: "" });
  assert.deepEqual(parseReadyCommand("/ready Goggles 3 01.00.1600\nmore text"), { note: "Goggles 3 01.00.1600" });
  assert.equal(parseReadyCommand("/readyfoo"), null);
  assert.equal(parseReadyCommand("Please mark /ready"), null);

  const uncheckedBody = [
    "### Release",
    "",
    "https://github.com/Alice/tinkerglass-mod-snow/releases/tag/v2.0.2",
    "",
    "### Anything reviewers should look at",
    "",
    AUTHOR_CHECKLIST_MARKER,
    `- [ ] ${AUTHOR_CHECKLIST_TEXT}`,
  ].join("\n");
  assert.equal(isChecklistUnchecked(uncheckedBody), true);
  assert.equal(isChecklistChecked(uncheckedBody), false);
  const checkedBody = tickAuthorChecklist(uncheckedBody);
  assert.equal(isChecklistUnchecked(checkedBody), false);
  assert.equal(isChecklistChecked(checkedBody), true);

  const makeMockClient = ({ body = uncheckedBody, labels = [LABEL_WAITING_AUTHOR], checksOk = true, perm = "none" } = {}) => {
    const calls = [];
    const client = createGitHubClient({
      fetchImpl: async (url, init) => {
        const parsedBody = init.body ? JSON.parse(init.body) : null;
        calls.push({ method: init.method, url, body: parsedBody });
        if (init.method === "GET" && /\/issues\/42$/.test(url)) {
          return makeResponse(200, {
            number: 42,
            state: "open",
            type: { name: "Mod Review" },
            body,
            labels: labels.map((name) => ({ name })),
          });
        }
        if (init.method === "GET" && /\/issues\/42\/comments/.test(url)) {
          return makeResponse(
            200,
            checksOk
              ? [{ id: 1, user: { login: "github-actions[bot]" }, body: "<!-- mod-review:checks -->\n**All checks passed**" }]
              : [],
          );
        }
        if (init.method === "GET" && /\/collaborators\/[^/]+\/permission$/.test(url)) {
          return makeResponse(200, { permission: perm });
        }
        return makeResponse(init.method === "POST" ? 201 : 200, { ok: true });
      },
      token: "tok",
    });
    return { client, calls };
  };

  // Unauthorized outsider on /ready -> -1 reaction, zero label/body mutations
  {
    const { client, calls } = makeMockClient({ perm: "read" });
    const res = await handleReadyEvent({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      eventName: "issue_comment",
      issueNumber: 42,
      actor: "mallory",
      commentId: 777,
      commentBody: "/ready",
    });
    assert.equal(res.action, "denied");
    const writes = calls.filter((c) => c.method !== "GET");
    assert.equal(writes.length, 1);
    assert.match(writes[0].url, /\/comments\/777\/reactions$/);
    assert.deepEqual(writes[0].body, { content: "-1" });
  }

  // Bot and write/triage collaborators denied
  {
    const { client } = makeMockClient({ perm: "write" });
    assert.equal((await authorizeReadyActor({ client, repoSlug: "o/r", actor: "dependabot[bot]", repoOwner: "Alice" })).allowed, false);
    assert.equal((await authorizeReadyActor({ client, repoSlug: "o/r", actor: "helper", repoOwner: "Alice" })).allowed, false);
  }

  // Unauthorized checkbox edit -> zero mutations
  {
    const { client, calls } = makeMockClient({ body: checkedBody, perm: "none" });
    const res = await handleReadyEvent({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      eventName: "issues",
      issueNumber: 42,
      actor: "mallory",
      previousBody: uncheckedBody,
    });
    assert.equal(res.action, "denied");
    assert.equal(calls.filter((c) => c.method !== "GET").length, 0);
  }

  // Repo owner (case-insensitive) via /ready -> eyes, remove waiting, add ready + checks-passed, tick [x], comment
  {
    const { client, calls } = makeMockClient({ perm: "none" });
    const res = await handleReadyEvent({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      eventName: "issue_comment",
      issueNumber: 42,
      actor: "alice",
      commentId: 888,
      commentBody: "/ready Goggles 3 01.00.1600",
    });
    assert.equal(res.action, "ready");
    assert.equal(res.role, "repo-owner");
    assert.deepEqual(res.labelsToAdd, [LABEL_READY, LABEL_CHECKS_PASSED]);
    assert.equal(res.tickedChecklist, true);
    assert.ok(calls.some((c) => c.method === "POST" && /\/comments\/888\/reactions$/.test(c.url) && c.body.content === "eyes"));
    assert.ok(calls.some((c) => c.method === "DELETE" && c.url.endsWith(`/${encodeURIComponent(LABEL_WAITING_AUTHOR)}`)));
    assert.ok(calls.some((c) => c.method === "POST" && /\/issues\/42\/labels$/.test(c.url) && c.body.labels.includes(LABEL_READY)));
    assert.ok(calls.some((c) => c.method === "PATCH" && /\/issues\/42$/.test(c.url) && isChecklistChecked(c.body.body)));
    assert.ok(calls.some((c) => c.method === "POST" && /\/issues\/42\/comments$/.test(c.url) && c.body.body.startsWith("<!-- mod-watch:ready -->")));
  }

  // Maintainer via checkbox edit transition [ ] -> [x]
  {
    const { client, calls } = makeMockClient({ body: checkedBody, perm: "maintain" });
    const res = await handleReadyEvent({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      eventName: "issues",
      issueNumber: 42,
      actor: "zuim",
      previousBody: uncheckedBody,
    });
    assert.equal(res.action, "ready");
    assert.equal(res.role, "maintainer");
    assert.equal(res.tickedChecklist, false);
    assert.ok(calls.some((c) => c.method === "POST" && /\/issues\/42\/labels$/.test(c.url)));
  }

  // Issue with review:checks-failed gets review:ready ONLY (not review:checks-passed)
  {
    const { client } = makeMockClient({ labels: [LABEL_WAITING_AUTHOR, LABEL_CHECKS_FAILED], checksOk: true, perm: "admin" });
    const res = await handleReadyEvent({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      eventName: "issue_comment",
      issueNumber: 42,
      actor: "stv0g",
      commentId: 900,
      commentBody: "/ready",
    });
    assert.equal(res.action, "ready");
    assert.deepEqual(res.labelsToAdd, [LABEL_READY]);
  }

  // Issue without review:waiting-author and edit of already-checked box are no-ops
  {
    const { client, calls } = makeMockClient({ labels: [LABEL_READY] });
    const res = await handleReadyEvent({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      eventName: "issue_comment",
      issueNumber: 42,
      actor: "alice",
      commentId: 901,
      commentBody: "/ready",
    });
    assert.equal(res.reason, "not-waiting-author");
    assert.equal(calls.filter((c) => c.method !== "GET").length, 0);
  }
  {
    const { client, calls } = makeMockClient({ body: checkedBody, perm: "maintain" });
    const res = await handleReadyEvent({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      eventName: "issues",
      issueNumber: 42,
      actor: "zuim",
      previousBody: checkedBody,
    });
    assert.equal(res.reason, "checklist-already-checked");
    assert.equal(calls.filter((c) => c.method !== "GET").length, 0);
  }
});

test("validateDispatchTarget and repository_dispatch discoverUpdates reject invalid or unapproved targets", async () => {
  assert.deepEqual(validateDispatchTarget({ repo: "Alice/tinkerglass-mod-snow" }), {
    ok: true,
    owner: "Alice",
    repoName: "tinkerglass-mod-snow",
    key: "alice/tinkerglass-mod-snow",
    tag: null,
  });
  assert.deepEqual(validateDispatchTarget({ repo: "Alice/tinkerglass-mod-snow", tag: "v2.0.1", requireRepo: true }), {
    ok: true,
    owner: "Alice",
    repoName: "tinkerglass-mod-snow",
    key: "alice/tinkerglass-mod-snow",
    tag: "v2.0.1",
  });
  assert.equal(validateDispatchTarget({ repo: "Alice/mod", tag: "2.0.1" }).ok, true);
  assert.deepEqual(validateDispatchTarget({ repo: "", requireRepo: true }), { ok: false, fatal: true, reason: "missing-repo" });
  assert.deepEqual(validateDispatchTarget({ repo: "", tag: "v1.0.0" }), { ok: false, fatal: true, reason: "tag-without-repo" });
  assert.equal(validateDispatchTarget({ repo: "../etc/passwd" }).reason, "invalid-repo");
  assert.equal(validateDispatchTarget({ repo: "a/b/c" }).reason, "invalid-repo");
  assert.equal(validateDispatchTarget({ repo: "https://github.com/a/b" }).reason, "invalid-repo");
  assert.equal(validateDispatchTarget({ repo: "a/b c" }).reason, "invalid-repo");
  assert.equal(validateDispatchTarget({ repo: `owner/${"x".repeat(130)}` }).reason, "invalid-repo");
  assert.equal(validateDispatchTarget({ repo: "alice/mod", tag: "v1.0.0;rm" }).reason, "invalid-tag");
  assert.deepEqual(validateDispatchTarget({ repo: "tinkerglass-org/tinkerglass-mod-sounds", tag: "v1.3.1" }), {
    ok: false,
    fatal: false,
    reason: "excluded-org-repo",
    key: "tinkerglass-org/tinkerglass-mod-sounds",
    tag: "v1.3.1",
  });
  assert.deepEqual(validateDispatchTarget({ repo: "alice/mod", tag: "v1.2.3-rc.1" }), {
    ok: false,
    fatal: false,
    reason: "non-stable-tag",
    key: "alice/mod",
    tag: "v1.2.3-rc.1",
  });

  const requestedUrls = [];
  const fetchImpl = async (url, init) => {
    requestedUrls.push(url);
    if (url.includes("/issues?")) {
      return makeResponse(
        200,
        [
          {
            number: 16,
            state: "closed",
            state_reason: "completed",
            updated_at: "2026-12-20T00:00:00Z",
            type: { name: "Mod Review" },
            body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.0\n",
          },
          {
            number: 34,
            state: "open",
            state_reason: null,
            updated_at: "2026-12-21T00:00:00Z",
            type: { name: "Mod Review" },
            body: "### Release\n\nhttps://github.com/alice/tinkerglass-mod-snow/releases/tag/v2.0.1\n",
          },
        ],
        { etag: '"issues-disp-1"', "x-ratelimit-remaining": "4999" },
      );
    }
    if (url.includes("/alice/tinkerglass-mod-snow/releases?per_page=10")) {
      if (init.headers["If-None-Match"] === '"rel-disp-1"') {
        return makeResponse(304, null, { "x-ratelimit-remaining": "4998" });
      }
      return makeResponse(
        200,
        [
          {
            id: 201,
            tag_name: "v2.0.1",
            draft: false,
            prerelease: false,
            published_at: "2026-12-22T00:00:00Z",
            assets: [{ id: 1, name: "tinkerglass-mod.zip", size: 123, digest: "sha256:abc" }],
          },
        ],
        { etag: '"rel-disp-1"', "x-ratelimit-remaining": "4998" },
      );
    }
    if (url.includes("/alice/tinkerglass-mod-snow/releases/tags/v2.0.2")) {
      return makeResponse(200, {
        id: 202,
        tag_name: "v2.0.2",
        draft: false,
        prerelease: false,
        published_at: "2026-12-23T12:00:00Z",
        assets: [{ id: 2, name: "tinkerglass-mod.zip", size: 456, digest: "sha256:def" }],
      });
    }
    if (url.includes("/alice/tinkerglass-mod-snow/releases/tags/v2.0.0")) {
      return makeResponse(200, {
        id: 200,
        tag_name: "v2.0.0",
        draft: false,
        prerelease: false,
        published_at: "2026-12-20T00:00:00Z",
        assets: [{ id: 1, name: "tinkerglass-mod.zip", size: 100, digest: "sha256:old" }],
      });
    }
    if (url.includes("/alice/tinkerglass-mod-snow/releases/tags/v9.9.9")) {
      return makeResponse(404, { message: "Not Found" });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const nowMs = Date.parse("2026-12-23T12:00:00Z");

  // Excluded org repo skips with 0 GitHub API calls
  {
    requestedUrls.length = 0;
    const client = createGitHubClient({ fetchImpl, token: "tok" });
    const res = await discoverUpdates({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      cache: createEmptyCache(),
      nowMs,
      onlyRepo: "tinkerglass-org/tinkerglass-mod-sounds",
      onlyTag: "v1.3.1",
      requireRepo: true,
      skipUnapproved: true,
    });
    assert.equal(requestedUrls.length, 0);
    assert.equal(res.candidates.length, 0);
    assert.equal(res.decisions[0].reason, "excluded-org-repo");
  }

  // Malformed or missing repo always throws even with skipUnapproved: true
  {
    const client = createGitHubClient({ fetchImpl, token: "tok" });
    await assert.rejects(
      () => discoverUpdates({
        client,
        repoSlug: "tinkerglass-org/tinkerglass-mods",
        cache: createEmptyCache(),
        nowMs,
        onlyRepo: "",
        requireRepo: true,
        skipUnapproved: true,
      }),
      /missing-repo/,
    );
    await assert.rejects(
      () => discoverUpdates({
        client,
        repoSlug: "tinkerglass-org/tinkerglass-mods",
        cache: createEmptyCache(),
        nowMs,
        onlyRepo: "bad/repo/extra",
        requireRepo: true,
        skipUnapproved: true,
      }),
      /invalid-repo/,
    );
  }

  // Unapproved external repo makes ZERO requests to that repo's /releases
  {
    requestedUrls.length = 0;
    const client = createGitHubClient({ fetchImpl, token: "tok" });
    const res = await discoverUpdates({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      cache: createEmptyCache(),
      nowMs,
      onlyRepo: "mallory/unapproved-mod",
      onlyTag: "v1.0.0",
      requireRepo: true,
      skipUnapproved: true,
    });
    assert.equal(requestedUrls.some((u) => u.includes("mallory/unapproved-mod")), false);
    assert.equal(res.candidates.length, 0);
    assert.equal(res.decisions[0].reason, "unapproved-repo");
  }

  // Approved repo with explicit onlyTag: fallback to /releases/tags/:tag preserves cached /releases,
  // computes supersededIssues, handles 404 release-not-found, and skips downgrade tag
  {
    const cache = createEmptyCache();
    const client = createGitHubClient({ fetchImpl, token: "tok" });
    const found = await discoverUpdates({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      cache,
      nowMs,
      minAgeMs: 0,
      onlyRepo: "alice/tinkerglass-mod-snow",
      onlyTag: "v2.0.2",
      requireRepo: true,
      skipUnapproved: true,
    });
    assert.equal(found.candidates.length, 1);
    assert.equal(found.candidates[0].tag, "v2.0.2");
    assert.deepEqual(found.candidates[0].supersededIssues.map((s) => s.issueNumber), [34]);
    // Cache keeps the full /releases?per_page=10 response (v2.0.1), never overwritten by single-tag v2.0.2
    assert.deepEqual(cache.repos["alice/tinkerglass-mod-snow"].releases.map((r) => r.tag_name), ["v2.0.1"]);

    const missing = await discoverUpdates({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      cache,
      nowMs,
      minAgeMs: 0,
      onlyRepo: "alice/tinkerglass-mod-snow",
      onlyTag: "v9.9.9",
      requireRepo: true,
      skipUnapproved: true,
    });
    assert.equal(missing.candidates.length, 0);
    assert.equal(missing.decisions[0].reason, "release-not-found");

    const downgrade = await discoverUpdates({
      client,
      repoSlug: "tinkerglass-org/tinkerglass-mods",
      cache,
      nowMs,
      minAgeMs: 0,
      onlyRepo: "alice/tinkerglass-mod-snow",
      onlyTag: "v2.0.0",
      requireRepo: true,
      skipUnapproved: true,
    });
    assert.equal(downgrade.candidates.length, 0);
    assert.equal(downgrade.decisions[0].reason, "up-to-date");
  }
});

test("mod-watch.yml and mod-ready.yml follow upstream pinning, permissions, and safety invariants", () => {
  const review = readFileSync(join(ROOT, ".github/workflows/mod-review.yml"), "utf8");
  const reviewRef = /^  TINKERGLASS_REF:\s*([0-9a-f]{40})$/m.exec(review)?.[1];
  const watch = readFileSync(join(ROOT, ".github/workflows/mod-watch.yml"), "utf8");
  assert.equal(/^\s*schedule:/m.test(watch), false, "mod-watch.yml must not use cron schedule");
  assert.equal(/^\s*-\s*cron:/m.test(watch), false, "mod-watch.yml must not define cron entries");
  assert.match(watch, /^\s*repository_dispatch:/m);
  assert.match(watch, /types:\s*\[mod-release\]/);
  assert.match(watch, /^\s*workflow_dispatch:/m);
  assert.match(watch, /--require-repo/);
  assert.match(watch, /--skip-unapproved/);

  for (const [name, minActions, requireRef] of [
    ["mod-watch.yml", 6, true],
    ["mod-ready.yml", 2, false],
  ]) {
    const content = readFileSync(join(ROOT, ".github/workflows", name), "utf8");
    assert.equal(content.includes("\t"), false, `${name} must not contain tabs`);
    assert.match(content, /^permissions: \{\}$/m, `${name} must declare permissions: {}`);
    assert.equal(/id-token:\s*write/.test(content), false, `${name} must never hold Sigstore id-token: write`);
    assert.equal(/\/attest\b/.test(content.replace(/#.*$/gm, "")), false, `${name} must never run /attest`);
    assert.equal(/TG_PROXY_ADMIN_KEY/.test(content), false, `${name} must never touch proxy admin key`);

    if (requireRef) {
      const watchRef = /^  TINKERGLASS_REF:\s*([0-9a-f]{40})$/m.exec(content)?.[1];
      assert.ok(watchRef, `${name} must pin TINKERGLASS_REF`);
      assert.equal(watchRef, reviewRef, `${name} TINKERGLASS_REF must match mod-review.yml`);
    }

    const usesMatches = [...content.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
    assert.ok(usesMatches.length >= minActions, `${name} expected at least ${minActions} actions`);
    for (const ref of usesMatches) {
      assert.match(ref, /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*@[0-9a-f]{40}$/, `${name} unpinned action: ${ref}`);
    }

    const runBlocks = [...content.matchAll(/run:\s*\|\n((?:[ \t]+.*\n?)+)/g)].map((m) => m[1]);
    for (const block of runBlocks) {
      assert.equal(/\$\{\{\s*(inputs|github\.event)\./.test(block), false, `${name} unsafe interpolation in run block:\n${block}`);
    }
  }
});
