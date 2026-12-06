import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const frontendDir = resolve(scriptDir, "..");
const distDir = resolve(frontendDir, "dist");
const targetDir = resolve(frontendDir, "..", "backend", "internal", "webui", "static");

rmSync(targetDir, { recursive: true, force: true });
mkdirSync(targetDir, { recursive: true });
cpSync(distDir, targetDir, { recursive: true });
writeFileSync(resolve(targetDir, ".gitkeep"), "");
