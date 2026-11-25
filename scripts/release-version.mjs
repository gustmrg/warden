// Resolves and validates a release version against the tags already published.
// Reads `git ls-remote --tags origin` on stdin.
//
//   resolve <requested>  accepts patch, minor, major, beta, or an exact version
//                        (e.g. 0.2.0 or 0.2.0-beta.1), checks ordering against
//                        existing tags, and prints:
//                          version=<resolved>
//                          previous=<previous-tag-or-empty>
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const PATTERN = /^(\d+)\.(\d+)\.(\d+)(?:-beta\.(\d+))?$/;

export function parseVersion(version) {
  const match = PATTERN.exec(version);
  if (!match) return null;
  // A stable release sorts above every beta of the same base version.
  return [
    Number(match[1]),
    Number(match[2]),
    Number(match[3]),
    match[4] === undefined ? Infinity : Number(match[4]),
  ];
}

export function compareVersions(a, b) {
  const [x, y] = [parseVersion(a), parseVersion(b)];
  for (let i = 0; i < 4; i++) {
    if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}

const isBeta = (version) => version.includes("-");
const baseVersion = (version) => version.split("-")[0];

export function parsePublishedTags(lsRemoteOutput) {
  const seen = new Set();
  for (const rawLine of lsRemoteOutput.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.endsWith("^{}")) continue;
    const match = /refs\/tags\/v(\S+)$/.exec(line);
    if (!match) continue;
    const version = match[1];
    if (parseVersion(version)) seen.add(version);
  }
  return [...seen].sort(compareVersions);
}

export function resolveRelease(requestedInput, published) {
  const requested = (requestedInput ?? "").trim().replace(/^v/, "");
  if (!requested) {
    throw new Error("Version input is empty. Use patch, minor, major, beta, or an exact version.");
  }

  const latestStable = published.filter((v) => !isBeta(v)).at(-1) ?? "0.0.0";
  const [major, minor, patch] = parseVersion(latestStable);

  let version;
  switch (requested) {
    case "patch":
      version = `${major}.${minor}.${patch + 1}`;
      break;
    case "minor":
      version = `${major}.${minor + 1}.0`;
      break;
    case "major":
      version = `${major + 1}.0.0`;
      break;
    case "beta": {
      const nextMinor = `${major}.${minor + 1}.0`;
      const lastBeta = Math.max(
        0,
        ...published
          .filter((tag) => baseVersion(tag) === nextMinor && isBeta(tag))
          .map((tag) => parseVersion(tag)[3]),
      );
      version = `${nextMinor}-beta.${lastBeta + 1}`;
      break;
    }
    default:
      version = requested;
      break;
  }

  if (!parseVersion(version)) {
    throw new Error(
      `${requestedInput} is neither patch/minor/major/beta nor a valid version (e.g. 0.2.0 or 0.2.0-beta.1).`,
    );
  }

  if (published.includes(version)) {
    throw new Error(`Tag v${version} already exists.`);
  }

  const newest = published.at(-1);
  if (newest && compareVersions(version, newest) < 0) {
    throw new Error(
      isBeta(newest)
        ? `Beta v${newest} is already published, which sorts above v${version}. Release ${baseVersion(newest)} or higher (version: minor) to supersede it.`
        : `v${newest} is already published; release a version higher than v${newest} instead of v${version}.`,
    );
  }

  // A beta's notes list changes since the previous tag (beta or stable);
  // a stable release's notes list everything since the previous stable release.
  const previous = published.filter((tag) => isBeta(version) || !isBeta(tag)).at(-1);
  return {
    version,
    previous: previous ? `v${previous}` : "",
  };
}

function main() {
  const [command, requested] = process.argv.slice(2);
  if (command !== "resolve") {
    console.error(`::error::Unknown command ${command ?? "(none)"}. Use: resolve <version>`);
    process.exit(1);
  }

  try {
    const published = parsePublishedTags(readFileSync(0, "utf8"));
    const { version, previous } = resolveRelease(requested, published);
    console.log(`version=${version}`);
    console.log(`previous=${previous}`);
  } catch (err) {
    console.error(`::error::${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
