# R2REA

R2REA is a fork of [REA](https://github.com/morluto/rea) for local analysis
with radare2. You can use it from the `r2rea` command line or through MCP.

## Why fork REA?

We wanted to build REA around radare2. After the upstream maintainers
[declined to merge our radare2 prototype as submitted](https://github.com/morluto/rea/pull/4148#issuecomment-6778683748),
we started R2REA so we could develop and try out those ideas independently.

Here’s what we’re changing.

- **One analysis engine.** We’re moving workflows to radare2 and its plugins.
  The goal is to remove support for other analysis tools once their workflows
  have radare2 equivalents. Some inherited integrations are still present.
- **Less maintenance.** No mandatory Git hooks or exact Node.js version.
  Upstream automation is opt-in, and `npm test` runs a smaller radare2 suite.
- **Room to experiment.** Try the same file and question in R2REA and REA.
  Compare the results, the evidence behind them and the time each took.
  If something radare2 does here could help the original project, feel free
  to [contribute it to REA](https://github.com/morluto/rea/blob/main/CONTRIBUTING.md).

## Run from source

Use Node.js 22.15 or later. The version in `.nvmrc` is a build reference.
Install radare2 separately. Run these commands from this directory.

```sh
npm ci
npm run build:cached
node scripts/rea.mjs doctor --provider radare2
```

Set `REA_R2_COMMAND` to the absolute path of your radare2 executable if it is
outside PATH. Run `node scripts/rea.mjs --help` for CLI help or
`node scripts/rea.mjs mcp` to start the local server. A local `npm link`
makes the `r2rea` command available on PATH.

The upstream distribution still uses `npx rea-agents setup` and
`npx rea-agents@latest setup`. Those commands install upstream REA.
Use the checkout commands above for this fork.

## What r2rea does

See a feature in an app that you want in your own product? Ask your agent to
investigate it with r2rea. It can inspect the app without its source code,
explain how the feature works, show the evidence, and build a version for your
project.

r2rea connects your agent to tools for inspecting native binaries, JavaScript and
Electron apps, .NET assemblies, and websites. You can also use the same tools
from your terminal. Analysis runs on your computer, and results include the
evidence and limitations behind each conclusion.

## Testing

Run `npm test` for the radare2 checks, including the CLI, MCP sessions and
cleanup. The installed-engine tests run when a compatible radare2 is on PATH.
Set `REA_R2_REQUIRED=1` to require them. Use `npm run test:focused -- PATH`
for a specific test file or `npm run test:all` for the full suite.

## Documentation

The [development guide](CONTRIBUTING.md) covers builds and checks.
The [inherited guides](docs/README.md) describe the original distribution.
Package names, installation instructions and supported tools can differ here.

## Disclaimer

See [DISCLAIMER.md](DISCLAIMER.md) for responsible-use guidance.

The project's position on illegal or unauthorized use covers all REA versions,
distribution channels, and platforms; each copy retains its applicable licenses.

REA is for lawful research, education, interoperability, software preservation,
and analysis of software you own or are authorized to examine.

## License

[MIT](LICENSE)

REA-authored code is licensed under MIT. Third-party material retains its own
licenses and copyright notices; see
[Third-party notices](THIRD_PARTY_NOTICES.md) for the dependency inventory,
preserved license texts, and external-tool terms.

**You must legally obtain and be authorized to use commercial tools**, including
IDA Pro / Hex-Rays decompilers, Hopper, and JEB, under their applicable
licenses. REA grants no tool license, key, or activation entitlement. Trials and
demos remain subject to vendor terms, including user, feature, automation, and
output sharing restrictions. Cracked copies, stolen keys, unauthorized key
sharing, and bypassing license restrictions are not authorized. This guidance
does not amend MIT or third-party licenses.
