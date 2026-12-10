# Changelog fragments

Each change that is not released yet has its own file here instead of a line in `CHANGELOG.md`, so two branches never edit the same lines of one file and merging one pull request does not leave the others in conflict.

- Add a new file named after your branch, for example `changelog.d/14-add-ssh-discovery-as-default.md`. Never edit another change's file to add yours.
- The file holds the changelog line exactly as it should stand in `CHANGELOG.md`: `- `, then one paragraph in the style that `AGENTS.md` describes (fixes start with "Fix:", breaking changes with **Breaking**). A long line may be wrapped over indented continuation lines. A change with more than one line has one `- ` line each.
- To change or withdraw a line before the release, edit or delete its file.

`go run ./scripts/changelog` prints what the next release will get, newest first; `go test ./scripts/changelog` checks the files and fails when a line was added to `CHANGELOG.md` under `## Unreleased`.

Before `dev` goes to `main` for a release, the owner runs `go run ./scripts/changelog -release X.Y.Z` on `dev`. It writes every fragment into `CHANGELOG.md` under `## X.Y.Z - <today>`, newest first by the time of the commit that added it, and removes the files. The release workflow puts that section on the GitHub release and fails when the tag has no section.
