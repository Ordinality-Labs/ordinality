import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const actionRoot = path.resolve(__dirname, "..");

const DEV_CONNECTION_STRING_RE =
  /([`"'])DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=[^`"']+?\1/g;

const BINARY_IN_STRING_RE =
  /(var\s+binaryInString\s*=\s*)\[([\s\S]*?)\](\.join\((["'])\4\)\s*;)/;

function encodeWasmAsByteArray(contents) {
  const match = BINARY_IN_STRING_RE.exec(contents);
  if (!match) {
    throw new Error("Expected binaryInString base64 array in @azure/storage-common crc64.js");
  }
  const [fullMatch, prefix, arrayBody] = match;
  const chunks = [];
  const stringRe = /"([^"]*)"/g;
  let token;
  while ((token = stringRe.exec(arrayBody)) !== null) {
    chunks.push(token[1]);
  }
  const bytes = Buffer.from(chunks.join(""), "base64");
  return contents.replace(
    fullMatch,
    `${prefix}Buffer.from([${Array.from(bytes).join(",")}]).toString("base64");`,
  );
}

const sanitizeBundledAzureLiterals = {
  name: "sanitize-bundled-azure-literals",
  setup(pluginBuild) {
    pluginBuild.onLoad(
      { filter: /[/\\]@azure[/\\]storage-(blob|common)[/\\].*[/\\]utils[/\\]constants\.js$/ },
      async (args) => {
        const source = await fs.promises.readFile(args.path, "utf8");
        const sanitized = source.replace(DEV_CONNECTION_STRING_RE, '""');
        return { contents: sanitized, loader: "js" };
      },
    );

    pluginBuild.onLoad(
      { filter: /[/\\]@azure[/\\]storage-common[/\\].*[/\\]crc64\.js$/ },
      async (args) => {
        const source = await fs.promises.readFile(args.path, "utf8");
        return { contents: encodeWasmAsByteArray(source), loader: "js" };
      },
    );
  },
};

await build({
  absWorkingDir: actionRoot,
  entryPoints: ["src/index.mjs"],
  bundle: true,
  platform: "node",
  target: "node24",
  format: "cjs",
  minify: true,
  legalComments: "none",
  outfile: "dist/index.cjs",
  plugins: [sanitizeBundledAzureLiterals],
});
