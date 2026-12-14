import { defineConfig } from "vitepress";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  documentationRewrites,
  documentationSections,
} from "./documentation.js";

const documentationRoot = fileURLToPath(new URL("..", import.meta.url));
const rewrites: Record<string, string> = {
  ...documentationRewrites,
  "README.md": "documentation.md",
};

export default defineConfig({
  title: "R2REA",
  description: "Inspect files with radare2 through a local CLI and MCP server.",
  lang: "en-US",
  base: "/r2rea/",
  rewrites,
  markdown: {
    config(md) {
      // Repository links resolve from their physical source. Render them from
      // the stable public route instead, including links across categories.
      md.core.ruler.after("inline", "documentation-source-links", (state) => {
        const physicalPath =
          state.env.realPath ??
          (state.env.relativePath
            ? resolve(documentationRoot, state.env.relativePath)
            : null);
        if (physicalPath === null) return;
        const renderedPath =
          state.env.path ??
          resolve(
            documentationRoot,
            rewrites[state.env.relativePath] ?? state.env.relativePath,
          );
        for (const block of state.tokens) {
          for (const token of block.children ?? []) {
            const attribute =
              token.type === "link_open"
                ? "href"
                : token.type === "image"
                  ? "src"
                  : null;
            if (attribute === null) continue;
            const destination = token.attrGet(attribute);
            if (
              !destination ||
              /^(?:[a-z][a-z\d+.-]*:|[/#])/iu.test(destination)
            )
              continue;
            const separator = destination.search(/[?#]/u);
            const path =
              separator === -1 ? destination : destination.slice(0, separator);
            const suffix = separator === -1 ? "" : destination.slice(separator);
            const source = relative(
              documentationRoot,
              resolve(dirname(physicalPath), path),
            )
              .split(sep)
              .join("/");
            // Repository files outside docs are reachable from the site via GitHub.
            if (source.startsWith("../") && !source.startsWith("../../")) {
              token.attrSet(
                attribute,
                "https://github.com/trufae/r2rea/blob/main/" +
                  source.slice(3) +
                  suffix,
              );
              continue;
            }
            const rendered = relative(
              dirname(renderedPath),
              resolve(
                documentationRoot,
                source.startsWith("public/")
                  ? source.slice("public/".length)
                  : (rewrites[source] ?? source),
              ),
            )
              .split(sep)
              .join("/");
            token.attrSet(attribute, rendered + suffix);
          }
        }
      });
    },
  },
  srcExclude: ["readme/**"],
  themeConfig: {
    nav: [
      { text: "Get started", link: "/supported-targets" },
      { text: "Documentation", link: "/documentation" },
      { text: "Reference", link: "/mcp-contracts" },
      { text: "Issues", link: "https://github.com/trufae/r2rea/issues" },
    ],
    sidebar: [
      {
        text: "Documentation directory",
        items: [{ text: "All guides", link: "/documentation" }],
      },
      ...documentationSections.map((section) => ({
        text: section.text,
        collapsed: section.text !== "Getting started",
        items: section.items.map((item) => ({
          text: item.text,
          link: item.route,
        })),
      })),
    ],
    search: { provider: "local" },
    socialLinks: [{ icon: "github", link: "https://github.com/trufae/r2rea" }],
    editLink: {
      pattern: "https://github.com/trufae/r2rea/edit/main/docs/:path",
    },
    footer: {
      message: "Released under the MIT License.",
    },
  },
});
