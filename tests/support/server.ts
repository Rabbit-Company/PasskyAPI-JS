import type { Subprocess } from "bun";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";

export const serverDirectory = resolve(Bun.env.PASSKY_SERVER_DIR ?? join(import.meta.dir, "..", "..", "..", "Passky-Server"));
export const serverMissing = !existsSync(join(serverDirectory, "src", "index.ts"));

export interface RunningServer {
	url: string;
	stop(): Promise<void>;
}

function freePort(): number {
	const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
	const port = probe.port ?? 0;
	probe.stop(true);

	return port;
}

export async function startServer(env: Record<string, string> = {}): Promise<RunningServer> {
	if (!existsSync(join(serverDirectory, "src", "index.ts")))
		throw new Error(`Passky Server not found in ${serverDirectory}. Clone Passky-Server next to this repository or set PASSKY_SERVER_DIR.`);

	const port = freePort();
	const url = `http://127.0.0.1:${port}`;
	const process: Subprocess<"ignore", "ignore", "pipe"> = Bun.spawn({
		cmd: [globalThis.process.execPath, join(serverDirectory, "src", "index.ts")],
		stdin: "ignore",
		cwd: serverDirectory,
		env: {
			PATH: Bun.env.PATH ?? "",
			SERVER_HOST: "127.0.0.1",
			SERVER_PORT: String(port),
			DATABASE_URL: "sqlite://:memory:",
			LIMITER_ENABLED: "false",
			ACCOUNT_MAX: "1000",
			LOG_PRESET: "minimal",
			ADMIN_PASSWORD: "",
			YUBI_CLOUD: "http://127.0.0.1:9/verify",
			...env,
		},
		stdout: "ignore",
		stderr: "pipe",
	});

	for (let attempt = 0; attempt < 100; attempt += 1) {
		const ready = await fetch(`${url}/health`).then(
			(response) => response.ok,
			() => false,
		);
		if (ready) return { url, stop: async () => void (process.kill("SIGTERM"), await process.exited) };
		await Bun.sleep(50);
	}

	process.kill();
	throw new Error(`Passky Server did not start: ${await new Response(process.stderr).text()}`);
}
