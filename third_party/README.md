# Upstream source references

A normal clone contains everything needed from this repository to build
R2REA. The links below identify external source revisions used for review
and attribution. R2REA builds do not fetch or compile these projects.

| Project | Reviewed version | License |
| --- | --- | --- |
| [ghidra-nativeaot](https://github.com/Washi1337/ghidra-nativeaot/tree/effeb734fc570c32650f88b159608979dc7b423e) | `effeb734fc57` | MIT |
| [jadx-headless-mcp](https://github.com/1013503897/jadx-headless-mcp/tree/2b2a560e8035169f75e3c4f1695e773f9c0eebd0) | 0.8.0 | Apache-2.0 |
| [Unblob](https://github.com/onekey-sec/unblob/tree/1fcc7a0a584a70a96c31f5a276c20944d199a089) | 26.6.4 | MIT |
| [Wakaru](https://github.com/pionxzh/wakaru/tree/8219bf5016a063d7fb215101a8c45d5959ec733f) | 1.14.0 | Apache-2.0 |

See [third-party notices](../THIRD_PARTY_NOTICES.md) for attribution.
A version string alone cannot establish the source revision of a
separately supplied executable.

## Android fixture

The optional `npm run fixtures:android` command downloads the audited
JAR and Appium ApiDemos into the ignored `_reference/apk-integration/`
directory. The fixture script checks both downloads against the digests
in [JadxRelease.ts](../src/android/JadxRelease.ts) and
[apidemos.json](../scripts/fixtures/android/apidemos.json).
