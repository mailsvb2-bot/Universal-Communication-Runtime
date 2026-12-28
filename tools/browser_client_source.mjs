// Source for VM contract tests. Follow the actual deferred scripts in document
// order. Keep the optional single-file fixture used by regression bisects.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export function browserClientSource(file = process.env.UCR_CLIENT_HTML ||
  fileURLToPath(new URL("../crates/ucr-realtime-web/static/client.html", import.meta.url))) {
  const html = readFileSync(file, "utf8");
  const sources = [html];
  for (const [, name] of html.matchAll(/<script src="\.\/([\w-]+\.js)" defer/g)) {
    sources.push(readFileSync(join(dirname(file), name), "utf8"));
  }
  return sources.join("\n").replace(/\r\n/g, "\n");
}
