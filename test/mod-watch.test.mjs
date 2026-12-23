import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildModIndex,
  compareStableTags,
  createEmptyCache,
  createGitHubClient,
  DEFAULT_MIN_AGE_MS,
  diffSurfaces,
  discoverUpdates,
  evaluateCandidate,
  extractAiDeclared,
  inspectElfNeeded,
  isStableTag,
  parseIssueReleaseRef,
  parseStableTag,
  pickNewestStableRelease,
  releaseFingerprint,
  renderChecksComment,
  renderReviewIssue,
  sanitizeBlock,
  sanitizeInline,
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

  // Open issue (even type: null) blocks duplicate
  assert.equal(
    evaluateCandidate({
      repoRecord: approvedRepos.get("carol/tinkerglass-mod-lookup"),
      releases: [{ ...relOldEnough, tag_name: "v1.0.2" }],
      nowMs,
    }).reason,
    "open-issue-exists",
  );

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

test("mod-watch.yml workflow follows upstream pinning, permissions, and safety invariants", () => {
  const watch = readFileSync(join(ROOT, ".github/workflows/mod-watch.yml"), "utf8");
  const review = readFileSync(join(ROOT, ".github/workflows/mod-review.yml"), "utf8");

  assert.equal(watch.includes("\t"), false, "workflow YAML must not contain tabs");
  assert.match(watch, /^permissions: \{\}$/m);
  assert.equal(/id-token:\s*write/.test(watch), false, "watcher must never hold Sigstore id-token: write");
  assert.equal(/\/attest\b/.test(watch.replace(/#.*$/gm, "")), false, "watcher must never run /attest");
  assert.equal(/TG_PROXY_ADMIN_KEY/.test(watch), false, "watcher must never touch proxy admin key");

  const watchRef = /^  TINKERGLASS_REF:\s*([0-9a-f]{40})$/m.exec(watch)?.[1];
  const reviewRef = /^  TINKERGLASS_REF:\s*([0-9a-f]{40})$/m.exec(review)?.[1];
  assert.ok(watchRef, "mod-watch.yml must pin TINKERGLASS_REF");
  assert.equal(watchRef, reviewRef, "TINKERGLASS_REF must match mod-review.yml");

  const usesMatches = [...watch.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.ok(usesMatches.length >= 6);
  for (const ref of usesMatches) {
    assert.match(ref, /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*@[0-9a-f]{40}$/, `unpinned action: ${ref}`);
  }

  // Ensure no ${{ inputs.* }} or ${{ github.event.* }} inside shell run blocks
  const runBlocks = [...watch.matchAll(/run:\s*\|\n((?:[ \t]+.*\n?)+)/g)].map((m) => m[1]);
  for (const block of runBlocks) {
    assert.equal(/\$\{\{\s*(inputs|github\.event)\./.test(block), false, `unsafe interpolation in run block:\n${block}`);
  }
});
