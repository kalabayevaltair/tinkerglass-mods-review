# tinkerglass-mods

Mod review for [tinkerglass](https://github.com/tinkerglass-org/tinkerglass). Mods run on the
goggles, which have no recovery mode, so a maintainer reviews a mod's source before the
marketplace trusts it.

Writing a mod? Start from the [mod template](https://github.com/tinkerglass-org/tinkerglass-mod-template),
tag a release, then submit it here.

1. **Submit:** open a [Mod review](../../issues/new?template=mod-review.yml) issue with the link to the
   release to review.
2. **Review:** a workflow first checks the release with `tg mod review`: the repository has the
   `tinkerglass-mod` topic, a stable release exists with `tinkerglass-mod[-variant].zip` archives
   of at most 32 MiB that are valid mod releases, and each has a build provenance attestation
   from the mod's own repository at that tag. The result is commented on the issue.
   Edit the issue, or comment `/recheck` (issue author or maintainer), to check again after the release changed.
   Only when a maintainer (maintain or admin permission) comments `/ai-review` on the issue, and the
   checks pass, an AI-assisted review runs on the source at the built commit (the [mod-review skill](.github/skills/mod-review/SKILL.md): malicious
   behaviour, anything that could brick the goggles). It is advisory; maintainers read the code
   and discuss findings in the issue.
3. **Attest:** if the review passes, a maintainer (maintain or admin permission) comments `/attest`.
   The `mod-attest` workflow checks the release again, requires it to be the one the checks comment
   showed, and signs a vouch statement for each archive with `tg mod attest` through Sigstore, as the
   workflow itself (the certificate names this repository's `mod-attest.yml` on `main`, which
   tinkerglass lists in `trusted_maintainers`). `/attest dry-run` does everything but the signing.
   The issue is labelled `review:attested` and closed as completed. Changed code is a new version
   and needs a new review.

## Slash commands

Comment them on a Mod Review issue; the command must start the comment. The workflow reacts with 👀
when it accepts a command and 👎 when the commenter may not use it.

| Command | Who | What |
|---|---|---|
| `/recheck` | the issue's author, or a maintainer | run the pre-checks again, for example after the release changed |
| `/ready` | the mod repo's owner, or a maintainer | confirm hardware testing on a `mod-watch` issue (`review:waiting-author` → `review:ready`) |
| `/ai-review` | maintainers | run the AI-assisted review; needs passing checks |
| `/attest` | maintainers | sign a vouch statement for each archive; closes the issue as completed |
| `/attest dry-run` | maintainers | everything `/attest` does except signing and closing |

Maintainers are people with maintain or admin permission on this repository, which includes the
organization's owners.

## Workflows

| Workflow | Runs on | What |
|---|---|---|
| [mod-review-fields.yml](.github/workflows/mod-review-fields.yml) | issue opened or edited | sets the Mod Owner, Mod Repo and Mod Version issue fields from the release link |
| [mod-review.yml](.github/workflows/mod-review.yml) | issue opened or edited; `/recheck`, `/ai-review`; manual | pre-checks with `tg mod review`, the AI review, the comments and `review:*` labels |
| [mod-attest.yml](.github/workflows/mod-attest.yml) | `/attest` | signs the vouch statements and records the result |
| [mod-watch.yml](.github/workflows/mod-watch.yml) | `repository_dispatch` (`mod-release`); manual | validates approved external repo notifications (e.g. from `tg mod proxy`), opens `review:waiting-author` `Mod Review` issues, and supersedes older open ones |
| [mod-ready.yml](.github/workflows/mod-ready.yml) | `/ready` comment; checklist edit | verifies repo owner or maintainer and transitions `review:waiting-author` → `review:ready` |

**mod-review.yml** has three jobs. `authorize` decides whether the commenter may run the command.
`checks` runs `tg mod review` and posts the checks comment: topic, release, archives, size,
contents, build provenance, and whether earlier versions of the mod were approved (an earlier
review issue for the same owner and repository, closed as completed). `ai` runs only on
`/ai-review` and with passing checks: the Copilot CLI with the
[mod-review skill](.github/skills/mod-review/SKILL.md), read-only and without a write token, on the
source at the commit the provenance names. `report` validates and escapes the result, then updates
one checks comment and one AI comment and sets the labels. Run it by hand with
`gh workflow run mod-review.yml -f issue=<number> -f ai=false`.

**mod-attest.yml** checks the release again and signs only archives whose SHA-256 the latest checks
comment showed, so a release that changed after a maintainer read the checks is never attested
unseen. It signs as the workflow through Sigstore (`id-token: write`); the certificate names this
repository, `mod-attest.yml` and `main`. tinkerglass trusts those bundles because this repository
is in `trusted_maintainers`, so keep `main` protected. The result is the attestation comment with the
Rekor log index, the `review:attested` label, and the closed issue.

**mod-watch.yml** is triggered by `repository_dispatch` (`event_type: "mod-release"`) — for example
from `tg mod proxy` — or manually via `workflow_dispatch`. Expected dispatch payload:

```json
{
  "event_type": "mod-release",
  "client_payload": {
    "repo": "owner/tinkerglass-mod-example",
    "tag": "v1.2.3"
  }
}
```

`client_payload.repo` is required for `repository_dispatch`; `client_payload.tag` is optional
(when omitted, the newest stable release is checked). The script strictly validates `repo`/`tag`
and processes **only** external repositories that already have a `Mod Review` issue closed as
`completed` (unapproved or `tinkerglass-org` repos are skipped with zero upstream release requests).
ETag/`If-None-Match` caching keeps repeat lookups cheap (`304 Not Modified`). When a newer stable
release has no open issue at or above that tag and no prior review issue for that tag, it runs
`tg mod review`, verifies AArch64 ELF `DT_NEEDED`/`DT_TEXTREL`, compares SDK and declared surface
metadata with the previous approved release, and opens a `Mod Review` issue with the
`<!-- mod-review:checks -->` comment, issue fields, a hardware-test checklist, and the
`review:waiting-author` label. Only after the new issue is created, any strictly older open
`Mod Review` issues for the same repository are commented (`Superseded by #<new> (v<ver>).`) and
closed as `not_planned`.

**mod-ready.yml** listens for `/ready` comments (or ticking the checklist box by a collaborator) on
open `review:waiting-author` `Mod Review` issues. It allows only the mod repository's owner or a
maintainer (`admin`/`maintain`) to clear `review:waiting-author` and apply `review:ready` (plus
`review:checks-passed` when pre-checks passed). Neither workflow ever runs `/ai-review`, approves,
or attests releases — a maintainer still reviews the diff and comments `/attest`.

| Label | Set by | Meaning |
|---|---|---|
| `review:waiting-author` | mod-watch | automated update awaiting author hardware-test confirmation (`/ready` or checklist) |
| `review:ready` | mod-ready | author or maintainer confirmed hardware testing; ready for review |
| `review:checks-passed`, `review:checks-failed` | mod-review, mod-ready | result of the pre-checks |
| `review:ai-approve`, `review:ai-changes`, `review:ai-reject` | mod-review | verdict of the AI review; removed when the checks run again |
| `review:attested` | mod-attest | a maintainer attested the release |

Setup: the secret `COPILOT_GITHUB_TOKEN` (a fine-grained personal access token with the "Copilot
Requests" permission) for the AI review, the secret `TG_PROXY_ADMIN_KEY` (Ed25519 private key PEM whose
public half is the mod proxy's `adminPublicKey`) to upload attestations to the proxy, and the `review:*` labels (from the organization's
`labels.yml`). Both workflows pin the tinkerglass revision they use in `TINKERGLASS_REF`.

## In the marketplace

- **Attested** mods are shown by default.
- **Unattested** mods are not trusted. They are listed only if untrusted mods are enabled in the
  development settings.
