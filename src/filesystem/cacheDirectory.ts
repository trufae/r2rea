import { isAbsolute, posix, win32 } from "node:path";
import { homeDirectoryFromEnvironment } from "../config/homeDirectory.js";
import { absoluteCallerPath, appendCallerPath } from "./callerPath.js";

const selectedXdgCacheRoot = (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
): string | undefined => {
  if (platform === "darwin") return undefined;
  const xdg = environment.XDG_CACHE_HOME;
  return xdg !== undefined && isAbsolute(xdg) ? xdg : undefined;
};

/** A per-user cache directory REA owns on this host: `r2rea/<name>` under the platform's cache root. */
export const reaCacheDirectory = (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
  name: string,
  home?: string,
): string => {
  const root =
    selectedXdgCacheRoot(environment, platform) ??
    appendCallerPath(
      home ?? homeDirectoryFromEnvironment(environment, platform),
      platform === "darwin" ? "Library/Caches" : ".cache",
      platform,
    );
  return appendCallerPath(root, `r2rea/${name}`, platform);
};

/**
 * True when `child` is `parent` or is spelled below it. Parent traversal is
 * never collapsed, because after a symbolic link it leads somewhere else:
 * callers resolve such spellings through the filesystem instead.
 */
export const withinLexicalDirectory = (
  child: string,
  parent: string,
  platform: NodeJS.Platform,
): boolean => {
  const base = lexicalDirectory(parent, platform);
  const inner = lexicalDirectory(child, platform);
  const separator = (platform === "win32" ? win32 : posix).sep;
  return (
    inner === base ||
    inner.startsWith(base.endsWith(separator) ? base : base + separator)
  );
};

const lexicalDirectory = (value: string, platform: NodeJS.Platform): string => {
  const pathApi = platform === "win32" ? win32 : posix;
  const normalized = absoluteCallerPath(value, { platform });
  const root = pathApi.parse(normalized).root;
  let end = normalized.length;
  while (
    end > root.length &&
    normalized.charCodeAt(end - 1) === pathApi.sep.charCodeAt(0)
  )
    end -= 1;
  return normalized.slice(0, end);
};
