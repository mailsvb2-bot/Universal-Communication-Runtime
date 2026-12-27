// Run after editing a deferred call-page script. Rust tests verify all pins.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
const entry = new URL("../crates/ucr-realtime-web/static/client.html", import.meta.url);
const html = readFileSync(entry, "utf8").replace(
  /(src="\.\/([\w-]+\.js)" defer integrity=")sha256-[^"]*/g,
  (_, prefix, name) => prefix + "sha256-" +
    createHash("sha256").update(readFileSync(new URL(name, entry))).digest("base64"),
);
writeFileSync(entry, html);
