import assert from "node:assert/strict";
import test from "node:test";
import { parsePublishedTags, resolveRelease } from "./release-version.mjs";

test("parsePublishedTags ignores dereferenced annotated tags and non-semver tags", () => {
  const input = [
    "aaaa refs/tags/v0.1.0",
    "bbbb refs/tags/v0.1.0^{}",
    "cccc refs/tags/v0.2.0-beta.1",
    "dddd refs/tags/v0.2.0-beta.1^{}",
    "eeee refs/tags/experimental",
    "ffff refs/tags/v0.1.1",
  ].join("\n");

  assert.deepEqual(parsePublishedTags(input), ["0.1.0", "0.1.1", "0.2.0-beta.1"]);
});

test("resolves patch, minor, major, and beta from latest stable tag", () => {
  const tags = ["0.1.0"];
  assert.deepEqual(resolveRelease("patch", tags), { version: "0.1.1", previous: "v0.1.0" });
  assert.deepEqual(resolveRelease("minor", tags), { version: "0.2.0", previous: "v0.1.0" });
  assert.deepEqual(resolveRelease("major", tags), { version: "1.0.0", previous: "v0.1.0" });
  assert.deepEqual(resolveRelease("beta", tags), { version: "0.2.0-beta.1", previous: "v0.1.0" });
});

test("resolves subsequent betas and promotes to minor release with notes since last stable", () => {
  const tags = ["0.1.0", "0.2.0-beta.1"];
  assert.deepEqual(resolveRelease("beta", tags), {
    version: "0.2.0-beta.2",
    previous: "v0.2.0-beta.1",
  });
  assert.deepEqual(resolveRelease("minor", tags), {
    version: "0.2.0",
    previous: "v0.1.0",
  });
});

test("rejects patch when a higher beta is already published", () => {
  assert.throws(
    () => resolveRelease("patch", ["0.1.0", "0.2.0-beta.1"]),
    /Beta v0\.2\.0-beta\.1 is already published/,
  );
});

test("accepts exact version with or without leading v and rejects duplicates", () => {
  assert.deepEqual(resolveRelease("v0.1.5", ["0.1.0"]), { version: "0.1.5", previous: "v0.1.0" });
  assert.deepEqual(resolveRelease("0.2.0-beta.3", ["0.1.0", "0.2.0-beta.1"]), {
    version: "0.2.0-beta.3",
    previous: "v0.2.0-beta.1",
  });
  assert.throws(() => resolveRelease("0.1.0", ["0.1.0"]), /Tag v0\.1\.0 already exists/);
  assert.throws(() => resolveRelease("0.0.9", ["0.1.0"]), /already published/);
});

test("handles repository with no prior tags", () => {
  assert.deepEqual(resolveRelease("minor", []), { version: "0.1.0", previous: "" });
  assert.deepEqual(resolveRelease("0.1.0", []), { version: "0.1.0", previous: "" });
});
