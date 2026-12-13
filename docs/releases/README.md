# Release notes

One file per tagged release, holding the published GitHub Release body **verbatim** — no front matter, and no title heading, because the Releases page renders the tag as the page `<h1>` and a `# vX.Y.Z` would duplicate it.

Publish, or republish after an edit, with:

```bash
gh release edit vX.Y.Z --notes-file docs/releases/vX.Y.Z.md
```

Authoring here rather than in the web form is what makes each fix a diff and each published body reproducible from a commit.
The invariant is that this file matches the published body — so an edit to the notes lands as a PR and is then republished, never typed into the Release.

`release-notes` is the gate that re-reads the pair, and it binds on `main` rather than on a pull request: while the edit is open the divergence *is* the proposal, and no pull request can run the command above.
So an edit merges green and reddens `main` until somebody republishes.

These files target GitHub's comment-flavour renderer, where a single newline becomes a `<br>`.
Do not hard-wrap paragraphs or list items; keep each on one line however long it gets.
In-page anchors do not work in a release body, since headings there carry no `id` — refer to a section by name in bold instead.

## Where the contents come from

The `release-note` block in `.github/pull_request_template.md`, filled in when the PR is opened.
Collect the blocks since the previous tag and the change list is already written; what is left is ordering it by what a reader needs first, and writing the danger banner and the upgrade steps, which no per-PR note can supply.

Reconstructing that list at tag time instead — from commit subjects, PR titles, and diffs — is the expensive half of cutting a release.
It also under-reports: commit subjects name what was changed, not what it does to someone on the previous version.

The `release-note` workflow fails a pull request whose body has no such block, or an empty one, and re-runs when the body is edited.
`NONE` passes.
So does a pull request Dependabot opened, with no block at all: it writes its own body, and [`dependabot.yml`](../../.github/dependabot.yml) points it only at `tools/` and the workflows, so its answer is always `NONE`.
The check exists because the field was skipped more often than filled: 1 of the 17 pull requests merged between v0.6.0 and v0.6.1 carried a block, and that one said `NONE`.
The likely cause is `gh pr create --body-file`, which never shows the template.
[`check-release-note.py`](../../scripts/check-release-note.py) runs it locally against a body saved to a file.

## A file here can precede its tag

The workflow refuses to run without `docs/releases/<tag>.md`, so the notes are merged before the tag is pushed.
A file in this directory therefore says the notes are written, not that the tag exists — `gh release list` is the only thing that answers the second question, and `release-claims` is the gate that reads it.

The one exception is the digests, which cannot exist before the artifacts are built from the tag.
Those land as an amendment after the publish goes green, so the tagged copy of a notes file stays one section behind the published body.
The invariant is that this file matches the published body, not that it is frozen at the tag.
