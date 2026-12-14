---
layout: home
hero:
  name: R2REA
  text: Inspect local files with radare2
  tagline: Use the same analysis tools from your terminal and your MCP client.
  actions:
    - theme: brand
      text: Supported targets
      link: /supported-targets
    - theme: alt
      text: View on GitHub
      link: https://github.com/trufae/r2rea
features:
  - title: Inspect a binary
    details: Read headers, sections, symbols and source lines.
    link: /binary-diagnostics
  - title: Read a saved ELF core
    details: Compare saved segments, mapping names and recorded signal metadata.
    link: /recorded-crashes
  - title: Check plugin support
    details: Find plugins for Flutter, Hermes, Unity and other file formats.
    link: https://github.com/trufae/r2rea#files-and-radare2-plugins
---

## Run from source

Install radare2 and Node.js 22.15 or later. From the R2REA checkout, run

```sh
npm ci
npm run build:cached
node scripts/rea.mjs doctor --provider radare2
```

You can ask your agent to run these steps. See the [README](../README.md#run-from-source)
for command examples and MCP setup. The [documentation directory](README.md)
also contains inherited REA reference material.
