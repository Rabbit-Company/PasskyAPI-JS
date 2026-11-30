import dts from "bun-plugin-dts";
import { Logger } from "@rabbit-company/logger";
import fs from "fs/promises";

const logger = new Logger();

await fs.rm("./module", { recursive: true, force: true });
await fs.rm("./dist", { recursive: true, force: true });

logger.info("Start building module...");
const { dependencies } = await Bun.file("./package.json").json();

const moduleBuild = await Bun.build({
	entrypoints: ["./src/passky.ts"],
	external: Object.keys(dependencies),
	outdir: "./module",
	target: "browser",
	format: "esm",
	minify: true,
	banner: `/**
*
*	PasskyAPI-JS 10.0.0
* https://github.com/Rabbit-Company/PasskyAPI-JS
*
*/`,
	plugins: [dts({ output: { noBanner: true }, compilationOptions: { preferredConfigPath: "./tsconfig.build.json" } })],
});

if (!moduleBuild.success) throw new AggregateError(moduleBuild.logs, "Building the module failed");
logger.info("Building module complete");

await fs.cp("./src/demo/index.html", "./dist/index.html", {
	recursive: true,
	force: true,
});

logger.info("Start bundling dist...");
const distBuild = await Bun.build({
	entrypoints: ["./src/demo/index.ts"],
	outdir: "./dist",
	target: "browser",
	format: "esm",
	minify: true,
	sourcemap: "none",
	plugins: [],
});

if (!distBuild.success) throw new AggregateError(distBuild.logs, "Bundling dist failed");

await fs.cp("./node_modules/@rabbit-company/argon2id/module/argon2id_worker.js", "./dist/argon2id_worker.js");
logger.info("Bundling dist complete");
