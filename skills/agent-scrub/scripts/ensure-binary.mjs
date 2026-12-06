#!/usr/bin/env node
/**
 * Zero-dependency helper for AI agents and CI pipelines.
 * Ensures the native Rust `agent-scrub` binary is available locally,
 * downloading the prebuilt ~1 MB executable from GitHub Releases if needed.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";

const REPO = "rm-rf-enjoyer163/agent-scrub";
const IS_WIN = process.platform === "win32";
const BIN_NAME = IS_WIN ? "agent-scrub.exe" : "agent-scrub";

function tryWhich(cmd) {
  try {
    execFileSync(cmd, ["--version"], { stdio: "ignore" });
    return cmd;
  } catch {
    return null;
  }
}

function getAssetName() {
  if (process.platform === "win32" && process.arch === "x64") {
    return "agent-scrub-windows-x86_64.exe";
  }
  if (process.platform === "darwin" && process.arch === "arm64") {
    return "agent-scrub-macos-aarch64.tar.gz";
  }
  if (process.platform === "linux" && process.arch === "x64") {
    return "agent-scrub-linux-x86_64.tar.gz";
  }
  throw new Error(
    `No prebuilt binary for ${process.platform}/${process.arch}. Install from source with: cargo install --git https://github.com/${REPO}`
  );
}

async function main() {
  const existing = tryWhich(BIN_NAME);
  if (existing) {
    console.log(existing);
    return;
  }

  const cacheDir = path.join(os.homedir(), ".agent-scrub", "bin");
  const localBin = path.join(cacheDir, BIN_NAME);
  if (fs.existsSync(localBin) && tryWhich(localBin)) {
    console.log(localBin);
    return;
  }

  fs.mkdirSync(cacheDir, { recursive: true });
  const asset = getAssetName();
  const url = `https://github.com/${REPO}/releases/latest/download/${asset}`;
  console.error(`[agent-scrub] Downloading ${asset} from GitHub Releases...`);

  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`Failed to download ${url}: HTTP ${res.status}`);
  }
  const buf = Buffer.from(await res.arrayBuffer());

  if (IS_WIN) {
    fs.writeFileSync(localBin, buf);
  } else {
    const tgzPath = path.join(cacheDir, asset);
    fs.writeFileSync(tgzPath, buf);
    execFileSync("tar", ["-xzf", tgzPath, "-C", cacheDir], { stdio: "inherit" });
    fs.unlinkSync(tgzPath);
    fs.chmodSync(localBin, 0o755);
  }

  execFileSync(localBin, ["--version"], { stdio: "ignore" });
  console.log(localBin);
}

main().catch((err) => {
  console.error(`[agent-scrub] ${err.message}`);
  process.exit(1);
});
