# dist-public: files for the public CFN-Fast-RS repository (cfn-fast-rs)

Copied to the root of the public repository when it is created (the owner creates it; nothing here publishes anything).
- `.pre-commit-hooks.yaml`: `repo: <public repo>` + `id: cfnrs` in a project's `.pre-commit-config.yaml` (built from source by
  pre-commit's Rust support: no Python virtualenv, no 166 MB of dependencies).
- `action.yml`: GitHub Action that downloads the release binary for the runner (Linux, macOS, Windows) and runs it.
- `.github/workflows/release.yml`: on a `v*` tag, builds static binaries for 5 targets and attaches them to the release.
- `Dockerfile`: a scratch image holding only the static binary (a few MB).
