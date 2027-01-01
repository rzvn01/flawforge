# Contributing

Thank you for your interest in FlawForge. Bug reports, documentation fixes, tested integrations and pull requests are all welcome.

## Bug reports

Please use the [bug report](https://github.com/rzvn01/flawforge/issues/new?template=bug_report.yml) form, or [false detection](https://github.com/rzvn01/flawforge/issues/new?template=false_detection.yml) if a vulnerability has the wrong status. Include the steps to reproduce the problem, and leave out data from real systems.

## Feature requests

Please use the [feature request](https://github.com/rzvn01/flawforge/issues/new?template=feature_request.yml) form. For larger changes, open an issue before you start to work on the code.

## Security vulnerabilities

Please do not create a public issue. See the [security policy](SECURITY.md).

## Testing integrations

Several integrations have only been tested against simulated servers: Nessus, Tenable, Microsoft Defender, InsightVM, Qualys, GitHub Dependabot, AWS Inspector, Fleet, CrowdStrike and Dependency-Track 5. Feedback from real installations is very welcome.

## Code contributions

### Development setup

You need [Go](https://go.dev/dl/) 1.27 or later. This starts the demo with sample data at http://127.0.0.1:4317:

```sh
go run ./cmd/flawforge
```

For the web interface you also need [Node.js](https://nodejs.org) 24 or later. Keep the demo running and start the development server in a second terminal:

```sh
cd ui
npm ci
npm run dev
```

### Pull requests

```sh
gofmt -l cmd internal web
go vet ./...
go test ./...
```

`gofmt` should print nothing. The server tests take a few minutes. Tests with several replicas need an empty PostgreSQL database in `TEST_DATABASE_URL`; without it they are skipped locally and run in CI.

For changes in `ui`:

```sh
cd ui
npm run check
npm test
npm run build
```

Commit the output of `npm run build` in `web/public` as well, because it is embedded in the binary.

For changes in `go.mod`, run `go test ./web/`. It reports when `web/licenses/go.txt` needs an update.

Browser tests and all other checks are described in the [technical documentation](docs/technical.md#verification).

### Translations

Each language is one file, `ui/src/lang/<code>.json`. The English text is the key, and `{name}` and `<link>words</link>` must stay in the translation:

```json
"Hosts of {name}": "Hosts von {name}",
"{n} hosts": { "one": "{n} Host", "other": "{n} Hosts" }
```

A text with a number needs every plural form of the language. A word after `#` in the key only tells which meaning is meant: `Open#verb` is the button. To correct a text, edit the file and open a pull request, or [report it](https://github.com/rzvn01/flawforge/issues/new/choose). `npm test` in `ui` checks that a file is complete.

### Code guidelines

- Findings are only marked as fixed when there is evidence. Changes to this logic need a test.
- FlawForge has read-only access to scanners and must not change anything there.
- Keep texts in the interface and the documentation short and clear.
- Avoid new dependencies where possible, and check that their license is compatible.
- In the interface, put texts through `tr`, `many` or `rich` as whole sentences, and add them to the files in `ui/src/lang`.
- Add user-visible changes to [CHANGELOG.md](CHANGELOG.md).

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
