# Contributing to gapwatch

Thanks for your interest in gapwatch. This is an early-stage project and a learning project, so small, focused contributions are the easiest to review and merge.

## Before you start

- For anything bigger than a typo or a single check, open an issue first so we can agree on the approach.
- New checks are the best place to start. Any check in the README's catalog that isn't built yet is fair game: comment on its issue (or open one) so two people don't build the same thing.

## Ground rules

These come from the project's design principles and aren't negotiable:

1. **Read-only.** A check must never change a setting, write to the registry, delete a file or install anything.
2. **No network during scans.** Only `gapwatch update-data` may use the network.
3. **Never print secrets.** Anything the secrets scanner finds must be hidden in all output (`AKIA****WXYZ`).
4. **Checks talk to the machine only through `sysinfo.System`.** No direct registry, WMI or Win32 calls inside a check.

## Adding a check

1. Pick a category folder under `internal/checks/` and an unused ID (`CATEGORY-AREA-NNN`).
2. Create a type that implements `check.Check`.
3. If you need data that `sysinfo.System` doesn't provide yet, add a method to the interface and to all three implementations: Windows, unsupported and fake.
4. Write a table-driven test using the fake. Cover the safe value, the unsafe value and the **missing** value. A missing registry value is safe for some settings and unsafe for others, so test it on purpose.
5. Register the check in `internal/check/all.go` and add it to the catalog in `README.md`.
6. Every finding needs a plain-language `Detail` (why it matters) and a concrete `Remediation` (how to fix it).

## Code style

- Run `gofmt` (or `go fmt ./...`) before committing.
- `go vet ./...` and `go test ./...` must pass.
- Optional but appreciated: `staticcheck ./...`.
- Wrap errors with context: `fmt.Errorf("reading WDigest setting: %w", err)`.
- Keep dependencies to a minimum. Ask in an issue before adding a new module.

## Pull requests

- Keep each PR to one change: one check, one fix or one feature.
- Explain what the change does and how you tested it. If you tested on a real Windows machine, say which version and whether you ran it as admin.
- Make sure CI passes.

## Reporting security issues

Please don't open a public issue for a security problem in gapwatch itself. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
