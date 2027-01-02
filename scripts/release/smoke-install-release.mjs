#!/usr/bin/env node
/**
 * End-to-end smoke verifier for real signed @hivra/cli release artifacts.
 *
 * Serves the exact built `release.signed` and `hivra-cli-<version>.tgz` over a
 * local TLS 1.2+ HTTPS server and executes the UNMODIFIED `scripts/install.sh`
 * against it (both `--version <ver>` and rolling `cli-latest`), verifying:
 *   - real `release_keys()` pin parity & ECDSA P-256 verification (OpenSSL/LibreSSL)
 *   - real `HIVRA_RELEASE_MIN_VERSION` floor acceptance
 *   - real tarball entry validation and BSD/GNU `tar` extraction
 *   - installed `~/.local/bin/hivra --version` execution & clean `--uninstall`
 */

import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_REPO_URL } from "./sign-cli-release.mjs";

const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;

function requireArg(argv, idx, flag) {
  if (idx + 1 >= argv.length) {
    throw new Error(`Flag ${flag} requires a value.`);
  }
  const value = argv[idx + 1];
  if (!value || value.startsWith("-")) {
    throw new Error(`Flag ${flag} requires a non-empty non-flag value.`);
  }
  return value;
}

function parseArgs(argv) {
  const opts = {
    installScript: path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../install.sh",
    ),
    repoUrl: DEFAULT_REPO_URL,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--manifest") opts.manifest = requireArg(argv, i++, token);
    else if (token === "--tarball") opts.tarball = requireArg(argv, i++, token);
    else if (token === "--version") opts.version = requireArg(argv, i++, token);
    else if (token === "--install-script") opts.installScript = requireArg(argv, i++, token);
    else if (token === "--repo-url") opts.repoUrl = requireArg(argv, i++, token);
    else throw new Error(`Unknown flag: ${token}`);
  }
  if (!opts.manifest || !opts.tarball || !opts.version) {
    throw new Error(
      "Usage: smoke-install-release.mjs --manifest <release.signed> --tarball <hivra-cli-x.y.z.tgz> --version <x.y.z> [--install-script <scripts/install.sh>]",
    );
  }
  if (!SEMVER_RE.test(opts.version)) {
    throw new Error(`Invalid --version: ${opts.version}`);
  }
  return opts;
}

function resolveCommand(cmd) {
  const res = spawnSync("sh", ["-c", 'command -v "$1"', "sh", cmd], { encoding: "utf8" });
  return res.status === 0 ? res.stdout.trim() : null;
}

function generateLocalTlsCert(dir) {
  const key = path.join(dir, "server.key");
  const cert = path.join(dir, "server.crt");
  const cfg = path.join(dir, "openssl.cnf");
  fs.writeFileSync(
    cfg,
    [
      "[req]",
      "distinguished_name = dn",
      "x509_extensions = v3_req",
      "prompt = no",
      "[dn]",
      "CN = 127.0.0.1",
      "[v3_req]",
      "subjectAltName = IP:127.0.0.1",
      "basicConstraints = CA:TRUE",
    ].join("\n") + "\n",
    "utf8",
  );
  execFileSync("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key], {
    stdio: "ignore",
  });
  execFileSync(
    "openssl",
    ["req", "-x509", "-key", key, "-out", cert, "-days", "1", "-config", cfg],
    { stdio: "ignore" },
  );
  return { key, cert };
}

function buildCurlShim(shimDir, { port, caCertPath, repoUrl }) {
  const realCurl = resolveCommand("curl");
  assert.ok(realCurl, "curl must be installed");
  let normalizedRepo = repoUrl;
  while (normalizedRepo.endsWith("/")) {
    normalizedRepo = normalizedRepo.slice(0, -1);
  }
  const shimPath = path.join(shimDir, "curl");
  const script = `#!/bin/sh
set -eu
case " $* " in
  *" --proto =https "*|*" --proto '=https' "*) ;;
  *) echo "smoke-curl-shim: missing --proto =https" >&2; exit 91 ;;
esac
case " $* " in
  *" --proto-redir =https "*|*" --proto-redir '=https' "*) ;;
  *) echo "smoke-curl-shim: missing --proto-redir =https" >&2; exit 92 ;;
esac
case " $* " in
  *" --tlsv1.2 "*) ;;
  *) echo "smoke-curl-shim: missing --tlsv1.2" >&2; exit 93 ;;
esac
case " $* " in
  *" --max-redirs "*) ;;
  *) echo "smoke-curl-shim: missing --max-redirs" >&2; exit 94 ;;
esac
case " $* " in
  *" --max-filesize "*) ;;
  *) echo "smoke-curl-shim: missing --max-filesize" >&2; exit 95 ;;
esac
case " $* " in
  *" --max-time "*) ;;
  *) echo "smoke-curl-shim: missing --max-time" >&2; exit 96 ;;
esac
i=0
for arg in "$@"; do
  case "$arg" in
    ${normalizedRepo}/releases/download/*)
      rel="\${arg#${normalizedRepo}}"
      set -- "$@" "https://127.0.0.1:${port}\${rel}"
      ;;
    *)
      set -- "$@" "$arg"
      ;;
  esac
  i=$((i + 1))
done
shift "$i"
exec "${realCurl}" --cacert "${caCertPath}" "$@"
`;
  fs.writeFileSync(shimPath, script, { encoding: "utf8", mode: 0o755 });
  return shimPath;
}

function runAsyncCommand(cmd, args, env, timeoutMs = 30_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`Command timed out: ${cmd} ${args.join(" ")}\nstdout=${stdout}\nstderr=${stderr}`));
    }, timeoutMs);
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr });
    });
  });
}

export async function runSmokeInstall({
  manifest,
  tarball,
  version,
  installScript,
  repoUrl = DEFAULT_REPO_URL,
}) {
  const manifestBuf = fs.readFileSync(manifest);
  const tarballBuf = fs.readFileSync(tarball);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-release-smoke-"));
  let server;
  try {
    const tlsCert = generateLocalTlsCert(tmp);
    const routes = new Map([
      ["/releases/download/cli-latest/release.signed", { body: manifestBuf, type: "text/plain" }],
      [
        `/releases/download/hivra-cli-v${version}/release.signed`,
        { body: manifestBuf, type: "text/plain" },
      ],
      [
        `/releases/download/hivra-cli-v${version}/hivra-cli-${version}.tgz`,
        { body: tarballBuf, type: "application/octet-stream" },
      ],
    ]);

    server = https.createServer(
      {
        key: fs.readFileSync(tlsCert.key),
        cert: fs.readFileSync(tlsCert.cert),
        minVersion: "TLSv1.2",
      },
      (req, res) => {
        const entry = routes.get(req.url);
        if (!entry) {
          res.writeHead(404, { "Content-Type": "text/plain" });
          res.end("not found");
          return;
        }
        res.writeHead(200, { "Content-Type": entry.type });
        res.end(entry.body);
      },
    );
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();

    const shimDir = path.join(tmp, "shims");
    fs.mkdirSync(shimDir, { recursive: true, mode: 0o700 });
    buildCurlShim(shimDir, { port, caCertPath: tlsCert.cert, repoUrl });

    for (const [label, args] of [
      ["pinned-version", ["--version", version, "--no-init"]],
      ["cli-latest", ["--no-init"]],
    ]) {
      const home = path.join(tmp, `home-${label}`);
      fs.mkdirSync(home, { recursive: true, mode: 0o700 });
      const env = {
        ...process.env,
        HOME: home,
        PATH: `${shimDir}:${process.env.PATH}`,
        POSIXLY_CORRECT: "1",
      };
      delete env.SUDO_USER;

      const installRes = await runAsyncCommand("sh", [installScript, ...args], env);
      assert.equal(
        installRes.status,
        0,
        `Smoke install (${label}) failed:\nstdout=${installRes.stdout}\nstderr=${installRes.stderr}`,
      );
      assert.match(installRes.stdout, new RegExp(`Installed Hivra CLI v${version.replace(/\./g, "\\.")}\\b`));

      const binPath = path.join(home, ".local", "bin", "hivra");
      assert.equal(fs.lstatSync(binPath).isSymbolicLink(), true);
      assert.equal(fs.readlinkSync(binPath), path.join(home, ".hivra", "cli", "bin", "hivra.mjs"));

      const verRes = await runAsyncCommand(binPath, ["--version"], env);
      assert.equal(verRes.status, 0, `Installed hivra --version failed:\n${verRes.stderr}`);
      assert.ok(
        verRes.stdout.includes(version),
        `Expected installed hivra --version to include ${version}, got: ${verRes.stdout.trim()}`,
      );

      const uninstallRes = await runAsyncCommand("sh", [installScript, "--uninstall"], env);
      assert.equal(
        uninstallRes.status,
        0,
        `Smoke uninstall (${label}) failed:\n${uninstallRes.stderr}`,
      );
      assert.equal(fs.existsSync(binPath), false);
      assert.equal(fs.existsSync(path.join(home, ".hivra", "cli")), false);
    }

    return { ok: true, version, modes: ["pinned-version", "cli-latest"] };
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const opts = parseArgs(process.argv.slice(2));
  const result = await runSmokeInstall(opts);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}
