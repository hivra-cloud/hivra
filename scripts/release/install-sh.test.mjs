import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import {
  DEFAULT_REPO_URL,
  RELEASE_HEADER,
  extractPinnedKeysFromInstallScript,
  signReleaseManifest,
  verifyReleaseManifest,
  verifyReleaseManifestWithInstallScript,
} from "./sign-cli-release.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const INSTALL_SH_PATH = path.join(REPO_ROOT, "scripts", "install.sh");
const SIGN_SCRIPT_PATH = path.join(REPO_ROOT, "scripts", "release", "sign-cli-release.mjs");
const SMOKE_SCRIPT_PATH = path.join(REPO_ROOT, "scripts", "release", "smoke-install-release.mjs");
const RELEASE_WORKFLOW_PATH = path.join(REPO_ROOT, ".github", "workflows", "release-hivra-cli.yml");
const RAW_INSTALL_SH = fs.readFileSync(INSTALL_SH_PATH, "utf8");
const RAW_RELEASE_WORKFLOW = fs.readFileSync(RELEASE_WORKFLOW_PATH, "utf8");

function resolveCommand(cmd) {
  const res = spawnSync("sh", ["-c", 'command -v "$1"', "sh", cmd], { encoding: "utf8" });
  return res.status === 0 ? res.stdout.trim() : null;
}

function availablePosixShells() {
  const shells = [{ name: "sh", bin: "sh", prefixArgs: [] }];
  if (resolveCommand("dash")) shells.push({ name: "dash", bin: "dash", prefixArgs: [] });
  if (resolveCommand("busybox")) shells.push({ name: "busybox-ash", bin: "busybox", prefixArgs: ["ash"] });
  if (resolveCommand("bash")) shells.push({ name: "bash-posix", bin: "bash", prefixArgs: ["--posix"] });
  return shells;
}

function generateEcKeypair(dir, name) {
  const priv = path.join(dir, `${name}.key`);
  const pub = path.join(dir, `${name}.pub`);
  execFileSync("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", priv], {
    stdio: "ignore",
  });
  execFileSync("openssl", ["pkey", "-in", priv, "-pubout", "-out", pub], {
    stdio: "ignore",
  });
  return { priv, pub, pubPem: fs.readFileSync(pub, "utf8").trim() };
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
  // Two-step ecparam + req -key works cleanly on both OpenSSL 3.x and macOS LibreSSL 3.x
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

function patchTarEntryMode(tgzPath, entryNameMatcher, octalMode) {
  const tarBuf = zlib.gunzipSync(fs.readFileSync(tgzPath));
  let offset = 0;
  let patched = 0;
  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const name = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const sizeOct = header.subarray(124, 136).toString("utf8").replace(/\0.*$/, "").trim();
    const size = sizeOct ? parseInt(sizeOct, 8) : 0;
    if (entryNameMatcher(name)) {
      const modeStr = octalMode.toString(8).padStart(7, "0") + "\0";
      header.write(modeStr, 100, 8, "ascii");
      header.fill(0x20, 148, 156);
      let sum = 0;
      for (let i = 0; i < 512; i += 1) sum += header[i];
      header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
      patched += 1;
    }
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  assert.ok(patched > 0, "Expected to patch at least one tar entry mode");
  fs.writeFileSync(tgzPath, zlib.gzipSync(tarBuf));
}

function buildCliTarball(dir, version, opts = {}) {
  const work = path.join(dir, `tar-work-${version}-${Math.random().toString(16).slice(2, 8)}`);
  const pkgDir = path.join(work, "package");
  fs.mkdirSync(path.join(pkgDir, "bin"), { recursive: true });
  fs.writeFileSync(
    path.join(pkgDir, "package.json"),
    JSON.stringify({ name: "@hivra/cli", version, type: "module" }, null, 2) + "\n",
    "utf8",
  );
  fs.writeFileSync(
    path.join(pkgDir, "bin", "hivra.mjs"),
    `#!/usr/bin/env node\nif (process.argv.includes("--version")) { console.log("hivra v${version}"); process.exit(0); }\nconsole.log("hivra ok ${version}");\n`,
    { encoding: "utf8", mode: 0o755 },
  );

  if (opts.includeSymlink) {
    fs.symlinkSync("/etc/passwd", path.join(pkgDir, "evil-link"));
  }
  if (opts.includeHardlink) {
    fs.linkSync(path.join(pkgDir, "package.json"), path.join(pkgDir, "hardlink-copy.json"));
  }
  if (opts.includeZeroModeDirWithSymlink) {
    const locked = path.join(pkgDir, "locked-dir");
    fs.mkdirSync(locked, { recursive: true });
    fs.symlinkSync("/etc/passwd", path.join(locked, "hidden-link"));
  }
  if (opts.includeZeroModeDirClean) {
    const locked = path.join(pkgDir, "locked-clean");
    fs.mkdirSync(locked, { recursive: true });
    fs.writeFileSync(path.join(locked, "data.txt"), "ok\n", "utf8");
  }

  const tgzPath = path.join(dir, `hivra-cli-${version}-${Math.random().toString(16).slice(2, 8)}.tgz`);
  if (opts.outsidePackageEntry) {
    fs.writeFileSync(path.join(work, "escape.txt"), "nope\n", "utf8");
    execFileSync("tar", ["-czf", tgzPath, "-C", work, "package", "escape.txt"]);
  } else if (opts.whitespaceOnlyEntry) {
    fs.writeFileSync(path.join(work, "   "), "space-escape\n", "utf8");
    execFileSync("tar", ["-czf", tgzPath, "-C", work, "package", "   "]);
  } else {
    execFileSync("tar", ["-czf", tgzPath, "-C", work, "package"]);
  }
  if (opts.includeZeroModeDirWithSymlink) {
    patchTarEntryMode(tgzPath, (n) => n === "package/locked-dir/" || n === "package/locked-dir", 0o000);
  }
  if (opts.includeZeroModeDirClean) {
    patchTarEntryMode(tgzPath, (n) => n === "package/locked-clean/" || n === "package/locked-clean", 0o000);
  }
  const buf = fs.readFileSync(tgzPath);
  const sha256 = createHash("sha256").update(buf).digest("hex");
  return { tgzPath, buf, sha256 };
}

function patchInstallScriptRaw(rawKeyBlock, minVersion = "0.1.0") {
  let script = RAW_INSTALL_SH.replace(
    /HIVRA_RELEASE_MIN_VERSION="[^"]+"/,
    `HIVRA_RELEASE_MIN_VERSION="${minVersion}"`,
  );
  script = script.replace(
    /cat <<'EOF_HIVRA_RELEASE_KEYS'[\s\S]*?EOF_HIVRA_RELEASE_KEYS/,
    `cat <<'EOF_HIVRA_RELEASE_KEYS'\n${rawKeyBlock}\nEOF_HIVRA_RELEASE_KEYS`,
  );
  assert.notEqual(script, RAW_INSTALL_SH, "Failed to inject test release_keys into install.sh copy");
  return script;
}

function patchInstallScript({ keys, minVersion = "0.1.0" }) {
  const keyBlock = keys
    .map(({ kid, pubPem }) => `# kid:${kid}\n${pubPem}`)
    .join("\n");
  return patchInstallScriptRaw(keyBlock, minVersion);
}

function buildCurlShim(shimDir, { port, caCertPath, curlLogPath }) {
  const realCurl = resolveCommand("curl");
  assert.ok(realCurl, "curl must be installed");
  const shimPath = path.join(shimDir, "curl");
  const script = `#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "${curlLogPath}"
case " $* " in
  *" --proto =https "*|*" --proto '=https' "*) ;;
  *) echo "curl-shim: missing --proto =https" >&2; exit 91 ;;
esac
case " $* " in
  *" --proto-redir =https "*|*" --proto-redir '=https' "*) ;;
  *) echo "curl-shim: missing --proto-redir =https" >&2; exit 92 ;;
esac
case " $* " in
  *" --tlsv1.2 "*) ;;
  *) echo "curl-shim: missing --tlsv1.2" >&2; exit 93 ;;
esac
case " $* " in
  *" --max-redirs "*) ;;
  *) echo "curl-shim: missing --max-redirs" >&2; exit 94 ;;
esac
case " $* " in
  *" --max-filesize "*) ;;
  *) echo "curl-shim: missing --max-filesize" >&2; exit 95 ;;
esac
case " $* " in
  *" --max-time "*) ;;
  *) echo "curl-shim: missing --max-time" >&2; exit 96 ;;
esac

i=0
for arg in "$@"; do
  case "$arg" in
    ${DEFAULT_REPO_URL}/releases/download/*)
      rel="\${arg#${DEFAULT_REPO_URL}}"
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

function makeFakeHome(root, label) {
  const home = path.join(root, `home-${label}-${Math.random().toString(16).slice(2, 8)}`);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(home, ".bashrc"), "# original bashrc\n", "utf8");
  fs.writeFileSync(path.join(home, ".zshrc"), "# original zshrc\n", "utf8");
  fs.writeFileSync(path.join(home, ".profile"), "# original profile\n", "utf8");
  return home;
}

function runInstaller({ shell, scriptText, args = [], home, shimDir, extraEnv = {}, stdinText = null, rawHome = null }) {
  const env = {
    ...process.env,
    HOME: rawHome ?? home,
    PATH: `${shimDir}:${process.env.PATH}`,
    ...extraEnv,
  };
  delete env.SUDO_USER;
  if ("SUDO_USER" in extraEnv) env.SUDO_USER = extraEnv.SUDO_USER;

  return new Promise((resolve, reject) => {
    let tmpScript = null;
    let spawnArgs;
    if (stdinText !== null) {
      spawnArgs = [...shell.prefixArgs, "-s", "--", ...args];
    } else {
      tmpScript = path.join(home, ".run-install.sh");
      fs.writeFileSync(tmpScript, scriptText, { encoding: "utf8", mode: 0o700 });
      spawnArgs = [...shell.prefixArgs, tmpScript, ...args];
    }

    const child = spawn(shell.bin, spawnArgs, {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`Installer timed out under ${shell.name}\nstdout=${stdout}\nstderr=${stderr}`));
    }, 20_000);
    child.on("error", (err) => {
      clearTimeout(timer);
      if (tmpScript) fs.rmSync(tmpScript, { force: true });
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (tmpScript) fs.rmSync(tmpScript, { force: true });
      resolve({ status: code, stdout, stderr });
    });

    if (stdinText !== null) {
      child.stdin.end(`${scriptText}\n${stdinText}`);
    } else {
      child.stdin.end();
    }
  });
}

test("scripts/install.sh adheres to strict POSIX sh hygiene and static guards", () => {
  assert.ok(RAW_INSTALL_SH.startsWith("#!/bin/sh\n"), "Must use #!/bin/sh");
  assert.ok(RAW_INSTALL_SH.includes("set -eu\n"), "Must enable set -eu");
  assert.ok(RAW_INSTALL_SH.trimEnd().endsWith('main "$@"'), 'Final line must be main "$@"');
  assert.doesNotMatch(RAW_INSTALL_SH, /^\s*local\s+/m, "Must not use non-POSIX local keyword");
  assert.doesNotMatch(RAW_INSTALL_SH, /--strip-components/, "Must not depend on non-POSIX --strip-components");
  assert.doesNotMatch(RAW_INSTALL_SH, /api\.github\.com/, "Must never call rate-limited api.github.com");
  assert.doesNotMatch(RAW_INSTALL_SH, /[\u2013\u2014]/, "Must not contain em/en dashes");
  const nonCommentLines = RAW_INSTALL_SH.split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");
  assert.doesNotMatch(nonCommentLines, /\beval\b/, "Must never use eval");
  assert.doesNotMatch(nonCommentLines, /chmod\s+0[0-7]{3}\s+--/, "BSD chmod rejects -- after mode");
  assert.doesNotMatch(nonCommentLines, /sed\s+-n\s+'2p'\s+--/, "BSD sed rejects -- after script operand");
  assert.doesNotMatch(nonCommentLines, /openssl\s+dgst\s+-sha256\s+--/, "LibreSSL rejects -- in openssl dgst");
  assert.doesNotMatch(RAW_INSTALL_SH, /\bApache[- ]2\.0\b|\bMIT\b|\bGPL\b|\bpublic domain\b/i, "No license names in installer copy");
  assert.doesNotMatch(RAW_INSTALL_SH, /gVisor|runsc|canary\.hermesos\.cloud/i, "No internal host/engine terms");

  for (const shell of availablePosixShells()) {
    const res = spawnSync(shell.bin, [...shell.prefixArgs, "-n", INSTALL_SH_PATH], { encoding: "utf8" });
    assert.equal(res.status, 0, `${shell.name} -n syntax check failed: ${res.stderr}`);
  }
});

test("sign-cli-release.mjs round-trips atomic ECDSA P-256 release.signed, enforces CLI arg bounds & release_keys() pin parity", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-sign-test-"));
  try {
    const kp1 = generateEcKeypair(tmp, "kid-1");
    const kp2 = generateEcKeypair(tmp, "kid-2");
    const { tgzPath, sha256 } = buildCliTarball(tmp, "0.2.0");

    const manifest = signReleaseManifest({
      version: "0.2.0",
      cliSha256: sha256,
      kid: "kid-1",
      privateKeyPath: kp1.priv,
      publicKeyPath: kp1.pub,
      publishedAt: "2027-01-02T05:00:00Z",
    });

    const fields = verifyReleaseManifest(manifest, kp1.pub, {
      tarballPath: tgzPath,
      expectedVersion: "0.2.0",
      expectedKid: "kid-1",
    });
    assert.equal(fields.version, "0.2.0");
    assert.equal(fields.kid, "kid-1");
    assert.equal(fields.cli_sha256, sha256);

    assert.throws(() => verifyReleaseManifest(manifest, kp2.pub));
    assert.throws(() => verifyReleaseManifest(manifest.replace("hivra release v1", "hivra release v2"), kp1.pub));
    assert.throws(() => verifyReleaseManifest(manifest.replace("0.2.0", "0.2.1"), kp1.pub));
    assert.throws(() => verifyReleaseManifest(manifest.replace(/\n/g, "\r\n"), kp1.pub));
    assert.throws(
      () => verifyReleaseManifest(manifest, kp1.pub, { expectedVersion: "0.2.1" }),
      /Manifest version mismatch/,
    );
    assert.throws(
      () => verifyReleaseManifest(manifest, kp1.pub, { expectedKid: "kid-2" }),
      /Manifest kid mismatch/,
    );
    assert.throws(
      () =>
        signReleaseManifest({
          version: "0.2.0",
          cliSha256: sha256,
          kid: ".hidden-kid",
          privateKeyPath: kp1.priv,
        }),
      /Invalid kid/,
    );

    const manifestPath = path.join(tmp, "release.signed");
    fs.writeFileSync(manifestPath, manifest, "utf8");

    // CLI subprocess: trailing --tarball without value MUST fail closed (never skip SHA-256)
    const missingTarballVal = spawnSync(
      process.execPath,
      [SIGN_SCRIPT_PATH, "--verify", manifestPath, "--public-key", kp1.pub, "--tarball"],
      { encoding: "utf8" },
    );
    assert.notEqual(missingTarballVal.status, 0, "trailing --tarball without value must fail");
    assert.match(missingTarballVal.stderr, /requires a value/);

    // CLI subprocess: flag-as-value (--tarball --public-key) MUST fail closed
    const flagAsVal = spawnSync(
      process.execPath,
      [SIGN_SCRIPT_PATH, "--verify", manifestPath, "--tarball", "--public-key", kp1.pub],
      { encoding: "utf8" },
    );
    assert.notEqual(flagAsVal.status, 0, "--tarball followed by another flag must fail");
    assert.match(flagAsVal.stderr, /non-empty non-flag value/);

    // CLI subprocess: --expected-version and --expected-kid mismatch MUST fail closed
    const badExpectedVer = spawnSync(
      process.execPath,
      [
        SIGN_SCRIPT_PATH,
        "--verify",
        manifestPath,
        "--public-key",
        kp1.pub,
        "--tarball",
        tgzPath,
        "--expected-version",
        "0.2.1",
      ],
      { encoding: "utf8" },
    );
    assert.notEqual(badExpectedVer.status, 0);
    assert.match(badExpectedVer.stderr, /Manifest version mismatch/);

    const badExpectedKid = spawnSync(
      process.execPath,
      [
        SIGN_SCRIPT_PATH,
        "--verify",
        manifestPath,
        "--public-key",
        kp1.pub,
        "--tarball",
        tgzPath,
        "--expected-kid",
        "kid-2",
      ],
      { encoding: "utf8" },
    );
    assert.notEqual(badExpectedKid.status, 0);
    assert.match(badExpectedKid.stderr, /Manifest kid mismatch/);

    // --install-script extracts keys strictly from release_keys() and binds kid == verifiedKid
    const goodInstallPath = path.join(tmp, "good-install.sh");
    fs.writeFileSync(
      goodInstallPath,
      patchInstallScript({ keys: [{ kid: "kid-1", pubPem: kp1.pubPem }], minVersion: "0.2.0" }),
      "utf8",
    );
    const verifiedPinned = verifyReleaseManifestWithInstallScript(manifest, goodInstallPath, {
      tarballPath: tgzPath,
      expectedVersion: "0.2.0",
      expectedKid: "kid-1",
    });
    assert.equal(verifiedPinned.verified_kid, "kid-1");

    const cliPinnedOk = spawnSync(
      process.execPath,
      [
        SIGN_SCRIPT_PATH,
        "--verify",
        manifestPath,
        "--install-script",
        goodInstallPath,
        "--tarball",
        tgzPath,
        "--expected-version",
        "0.2.0",
      ],
      { encoding: "utf8" },
    );
    assert.equal(cliPinnedOk.status, 0, cliPinnedOk.stderr);
    assert.equal(JSON.parse(cliPinnedOk.stdout).fields.verified_kid, "kid-1");

    // Key placed under WRONG # kid: inside release_keys() MUST fail closed
    const wrongKidInstallPath = path.join(tmp, "wrong-kid-install.sh");
    fs.writeFileSync(
      wrongKidInstallPath,
      patchInstallScript({ keys: [{ kid: "WRONG-KID", pubPem: kp1.pubPem }] }),
      "utf8",
    );
    assert.throws(
      () => verifyReleaseManifestWithInstallScript(manifest, wrongKidInstallPath, { tarballPath: tgzPath }),
      /does not match verifying pinned key/,
    );

    // Key placed in a comment OUTSIDE release_keys() MUST fail closed
    const outsideBlockInstallPath = path.join(tmp, "outside-install.sh");
    const outsideScript = `${patchInstallScript({ keys: [{ kid: "kid-2", pubPem: kp2.pubPem }] })}\n# # kid:kid-1\n# ${kp1.pubPem.replace(/\n/g, "\n# ")}\n`;
    fs.writeFileSync(outsideBlockInstallPath, outsideScript, "utf8");
    assert.throws(
      () => verifyReleaseManifestWithInstallScript(manifest, outsideBlockInstallPath, { tarballPath: tgzPath }),
      /failed verification against all/,
    );

    // Reject dot-prefixed kid, duplicate kid, and # kid: inside PEM in release_keys()
    assert.throws(
      () => extractPinnedKeysFromInstallScript(patchInstallScriptRaw(`# kid:.hidden\n${kp1.pubPem}`)),
      /Invalid kid/,
    );
    assert.throws(
      () =>
        extractPinnedKeysFromInstallScript(
          patchInstallScriptRaw(`# kid:kid-1\n${kp1.pubPem}\n# kid:kid-1\n${kp2.pubPem}`),
        ),
      /Duplicate/,
    );
    const pemLines = kp1.pubPem.split("\n");
    const injectedPem = [pemLines[0], "# kid:kid-2", ...pemLines.slice(1)].join("\n");
    assert.throws(
      () => extractPinnedKeysFromInstallScript(patchInstallScriptRaw(`# kid:kid-1\n${injectedPem}`)),
      /inside an active PEM block/,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("release-hivra-cli.yml enforces job-isolated custody, flat artifacts (no .pub), install.sh pin verification, smoke run, and fail-closed cli-latest", () => {
  // Job-isolated build-and-test vs sign-release custody boundary
  const buildJobMatch = RAW_RELEASE_WORKFLOW.match(/\n  build-and-test:\n([\s\S]*?)\n  sign-release:\n/);
  assert.ok(buildJobMatch, "workflow must define isolated build-and-test job before sign-release");
  assert.doesNotMatch(buildJobMatch[1], /\benvironment:\s*cli-release\b/, "build-and-test must not bind cli-release environment");
  assert.doesNotMatch(buildJobMatch[1], /\bsecrets\./, "build-and-test must not reference secrets");

  const signJobMatch = RAW_RELEASE_WORKFLOW.match(/\n  sign-release:\n([\s\S]*?)\n  verify-cross-os:\n/);
  assert.ok(signJobMatch, "workflow must define sign-release job");
  assert.match(signJobMatch[1], /needs:\s*build-and-test/);
  assert.match(signJobMatch[1], /environment:\s*cli-release/);
  assert.doesNotMatch(signJobMatch[1], /npm test|pack-npm\.mjs|install-sh\.test\.mjs/, "sign-release must not run build/test/pack code");
  assert.match(signJobMatch[1], /if-no-files-found:\s*error/);
  // Must NOT upload hivra-cli-signing.pub in artifact
  const uploadSection = signJobMatch[1].slice(signJobMatch[1].indexOf("Upload signed release artifacts"));
  assert.doesNotMatch(uploadSection, /hivra-cli-signing\.pub/, "must not upload untrusted .pub artifact");

  // verify-cross-os & publish-github-release must verify strictly against scripts/install.sh + --expected-version
  const verifyJobMatch = RAW_RELEASE_WORKFLOW.match(/\n  verify-cross-os:\n([\s\S]*?)\n  publish-github-release:\n/);
  assert.ok(verifyJobMatch, "workflow must define verify-cross-os job");
  assert.match(verifyJobMatch[1], /--install-script scripts\/install\.sh/);
  assert.match(verifyJobMatch[1], /--expected-version "\$\{VERSION\}"/);
  assert.match(verifyJobMatch[1], /smoke-install-release\.mjs/);

  const publishJobMatch = RAW_RELEASE_WORKFLOW.match(/\n  publish-github-release:\n([\s\S]*)$/);
  assert.ok(publishJobMatch, "workflow must define publish-github-release job");
  assert.match(publishJobMatch[1], /--install-script scripts\/install\.sh/);
  assert.match(publishJobMatch[1], /--expected-version "\$\{VERSION\}"/);
  assert.match(publishJobMatch[1], /SHOULD_UPDATE_LATEST=0/);
  assert.match(publishJobMatch[1], /HTTP 404/);
  assert.doesNotMatch(publishJobMatch[1], /hivra-cli-signing\.pub/);
});

test("adversarial multi-shell HTTPS mock harness verifies install.sh end-to-end", async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-install-harness-"));
  const routes = new Map();
  let server;

  t.after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const tlsCert = generateLocalTlsCert(tmp);
  const kp1 = generateEcKeypair(tmp, "kid-2027-01");
  const kp2 = generateEcKeypair(tmp, "kid-2027-02");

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
      res.writeHead(entry.status ?? 200, { "Content-Type": entry.contentType ?? "application/octet-stream" });
      res.end(entry.body);
    },
  );
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const shimDir = path.join(tmp, "shims");
  fs.mkdirSync(shimDir, { recursive: true });
  const curlLogPath = path.join(tmp, "curl.log");
  buildCurlShim(shimDir, { port, caCertPath: tlsCert.cert, curlLogPath });

  const tar010 = buildCliTarball(tmp, "0.10.0");
  const manifest010 = signReleaseManifest({
    version: "0.10.0",
    cliSha256: tar010.sha256,
    kid: "kid-2027-01",
    privateKeyPath: kp1.priv,
    publicKeyPath: kp1.pub,
    publishedAt: "2027-01-02T05:00:00Z",
  });
  routes.set("/releases/download/cli-latest/release.signed", { body: manifest010, contentType: "text/plain" });
  routes.set("/releases/download/hivra-cli-v0.10.0/release.signed", { body: manifest010, contentType: "text/plain" });
  routes.set("/releases/download/hivra-cli-v0.10.0/hivra-cli-0.10.0.tgz", { body: tar010.buf });

  const installWithKp1 = patchInstallScript({
    keys: [{ kid: "kid-2027-01", pubPem: kp1.pubPem }],
    minVersion: "0.10.0",
  });

  // Pad >16 KiB of comments before FD0_INTACT so dash / busybox ash 8 KiB
  // stdin buffers cannot mask a command accidentally draining FD 0.
  const paddedFd0Tail = `${"# fd0-buffer-padding-line-0123456789abcdef0123456789abcdef\n".repeat(320)}printf "FD0_INTACT\\n"\n`;

  // 1. Valid install + PATH hint + zero dotfile edits + --uninstall preserving ~/.hivra/self-host across EVERY POSIX shell (with POSIXLY_CORRECT=1!)
  for (const shell of availablePosixShells()) {
    await t.test(`valid install, POSIXLY_CORRECT=1, >16 KiB FD 0 intact, PATH hint, and safe --uninstall under ${shell.name}`, async () => {
      const home = makeFakeHome(tmp, `ok-${shell.name}`);
      fs.mkdirSync(path.join(home, ".hivra", "self-host"), { recursive: true });
      fs.writeFileSync(path.join(home, ".hivra", "self-host", "config.json"), '{"keep":true}\n', "utf8");

      const res = await runInstaller({
        shell,
        scriptText: installWithKp1,
        args: ["--no-init"],
        home,
        rawHome: `${home}/`,
        shimDir,
        extraEnv: { POSIXLY_CORRECT: "1" },
        stdinText: paddedFd0Tail,
      });
      assert.equal(res.status, 0, `${shell.name} failed:\nstdout=${res.stdout}\nstderr=${res.stderr}`);
      assert.match(res.stdout, /Installed Hivra CLI v0\.10\.0 \(verified key kid-2027-01/);
      assert.match(res.stdout, /FD0_INTACT/, "installer must not consume trailing FD 0 bytes");
      assert.match(res.stdout, /export PATH="\$HOME\/\.local\/bin:\$PATH"/);

      const binPath = path.join(home, ".local", "bin", "hivra");
      assert.equal(fs.lstatSync(binPath).isSymbolicLink(), true);
      assert.equal(fs.readlinkSync(binPath), path.join(home, ".hivra", "cli", "bin", "hivra.mjs"));
      const verOut = execFileSync(binPath, ["--version"], { encoding: "utf8" }).trim();
      assert.equal(verOut, "hivra v0.10.0");

      // Zero dotfile edits
      assert.equal(fs.readFileSync(path.join(home, ".bashrc"), "utf8"), "# original bashrc\n");
      assert.equal(fs.readFileSync(path.join(home, ".zshrc"), "utf8"), "# original zshrc\n");
      assert.equal(fs.readFileSync(path.join(home, ".profile"), "utf8"), "# original profile\n");

      // --uninstall removes only cli + symlink, keeps self-host state
      const uninst = await runInstaller({
        shell,
        scriptText: installWithKp1,
        args: ["--uninstall"],
        home,
        shimDir,
        extraEnv: { POSIXLY_CORRECT: "1" },
      });
      assert.equal(uninst.status, 0, uninst.stderr);
      assert.equal(fs.existsSync(binPath), false);
      assert.equal(fs.existsSync(path.join(home, ".hivra", "cli")), false);
      assert.equal(
        fs.readFileSync(path.join(home, ".hivra", "self-host", "config.json"), "utf8"),
        '{"keep":true}\n',
      );
    });
  }

  const sh = availablePosixShells()[0];

  // 2. mawk / busybox awk + openssl dgst SHA-256 fallback + HOME with spaces
  await t.test("works with mawk/busybox awk, openssl dgst SHA-256 fallback, and spaces in HOME", async () => {
    const mawkBin = resolveCommand("mawk");
    const busyboxBin = resolveCommand("busybox");
    const awkVariants = [];
    if (mawkBin) awkVariants.push({ name: "mawk", cmd: `exec "${mawkBin}" "$@"` });
    if (busyboxBin) awkVariants.push({ name: "busybox-awk", cmd: `exec "${busyboxBin}" awk "$@"` });

    const spacedHome = path.join(tmp, "home with spaces");
    fs.mkdirSync(spacedHome, { recursive: true, mode: 0o700 });

    // Force openssl dgst fallback by putting failing shims? Better: construct a minimal PATH without sha256sum/shasum
    const fallbackBinDir = path.join(tmp, "openssl-fallback-bin");
    fs.mkdirSync(fallbackBinDir, { recursive: true });
    for (const tool of [
      "sh", "gzip", "openssl", "tar", "sed", "head", "tail", "tr", "wc", "mktemp",
      "mkdir", "rmdir", "mv", "rm", "ln", "chmod", "find", "readlink",
      "basename", "cat", "id", "uname", "node",
    ]) {
      const resolved = resolveCommand(tool);
      if (resolved) {
        const dest = path.join(fallbackBinDir, tool);
        if (!fs.existsSync(dest)) fs.symlinkSync(resolved, dest);
      }
    }
    fs.symlinkSync(path.join(shimDir, "curl"), path.join(fallbackBinDir, "curl"));

    for (const variant of awkVariants.length ? awkVariants : [{ name: "default-awk", cmd: `exec "${resolveCommand("awk")}" "$@"` }]) {
      const awkShim = path.join(fallbackBinDir, "awk");
      fs.rmSync(awkShim, { force: true });
      fs.writeFileSync(awkShim, `#!/bin/sh\n${variant.cmd}\n`, { mode: 0o755 });

      const res = await runInstaller({
        shell: sh,
        scriptText: installWithKp1,
        args: ["--version=0.10.0"],
        home: spacedHome,
        shimDir: fallbackBinDir,
        extraEnv: { PATH: fallbackBinDir, POSIXLY_CORRECT: "1" },
      });
      assert.equal(res.status, 0, `${variant.name} + openssl fallback failed:\nstdout=${res.stdout}\nstderr=${res.stderr}`);
      assert.match(res.stdout, /Installed Hivra CLI v0\.10\.0/);
    }
  });

  // 3. Dual-key rotation (kid-1 + kid-2 in release_keys(), signed with kid-2) + kid-mismatch rejection
  await t.test("dual-key rotation passes with kid-2 and rejects kid confusion", async () => {
    const tar011 = buildCliTarball(tmp, "0.11.0");
    const manifest011 = signReleaseManifest({
      version: "0.11.0",
      cliSha256: tar011.sha256,
      kid: "kid-2027-02",
      privateKeyPath: kp2.priv,
      publicKeyPath: kp2.pub,
      publishedAt: "2027-01-02T05:05:00Z",
    });
    routes.set("/releases/download/hivra-cli-v0.11.0/release.signed", { body: manifest011, contentType: "text/plain" });
    routes.set("/releases/download/hivra-cli-v0.11.0/hivra-cli-0.11.0.tgz", { body: tar011.buf });

    const dualKeyInstall = patchInstallScript({
      keys: [
        { kid: "kid-2027-01", pubPem: kp1.pubPem },
        { kid: "kid-2027-02", pubPem: kp2.pubPem },
      ],
      minVersion: "0.10.0",
    });

    const home = makeFakeHome(tmp, "dual-key");
    const ok = await runInstaller({
      shell: sh,
      scriptText: dualKeyInstall,
      args: ["--version", "0.11.0"],
      home,
      shimDir,
    });
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /verified key kid-2027-02/);

    const confusedManifest = signReleaseManifest({
      version: "0.11.0",
      cliSha256: tar011.sha256,
      kid: "kid-2027-01",
      privateKeyPath: kp2.priv,
      publicKeyPath: kp2.pub,
      publishedAt: "2027-01-02T05:05:00Z",
    });
    routes.set("/releases/download/hivra-cli-v0.11.0/release.signed", { body: confusedManifest, contentType: "text/plain" });
    const home2 = makeFakeHome(tmp, "kid-mismatch");
    const fail = await runInstaller({
      shell: sh,
      scriptText: dualKeyInstall,
      args: ["--version", "0.11.0"],
      home: home2,
      shimDir,
    });
    assert.notEqual(fail.status, 0);
    assert.match(fail.stderr, /does not match verifying key/);
    assert.match(fail.stderr, /Nothing was changed/);
    assert.equal(fs.existsSync(path.join(home2, ".hivra")), false, "failed install must not leave empty ~/.hivra");
  });

  // 4. Truncated script mid-download executes zero commands
  await t.test("truncated script mid-download has zero side effects", async () => {
    const home = makeFakeHome(tmp, "truncated");
    const cutIdx = installWithKp1.lastIndexOf('main "$@"');
    const truncated = installWithKp1.slice(0, cutIdx);
    const res = await runInstaller({ shell: sh, scriptText: truncated, home, shimDir });
    assert.equal(res.status, 0);
    assert.equal(fs.existsSync(path.join(home, ".hivra")), false);
    assert.equal(fs.existsSync(path.join(home, ".local")), false);
  });

  // 5. Tampered header, tampered payload, and CRLF injection fail closed before parsing
  await t.test("tampered header, tampered payload, and CRLF manifest fail closed", async () => {
    const variants = [
      ["bad-header", manifest010.replace(RELEASE_HEADER, "hivra release v2")],
      ["bad-payload", manifest010.replace("0.10.0", "0.10.1")],
      ["crlf", manifest010.replace(/\n/g, "\r\n")],
    ];
    for (const [label, body] of variants) {
      routes.set("/releases/download/cli-latest/release.signed", { body, contentType: "text/plain" });
      const home = makeFakeHome(tmp, label);
      const res = await runInstaller({ shell: sh, scriptText: installWithKp1, home, shimDir });
      assert.notEqual(res.status, 0, `${label} should fail`);
      assert.match(res.stderr, /Nothing was changed/);
      assert.equal(fs.existsSync(path.join(home, ".hivra")), false);
    }
    routes.set("/releases/download/cli-latest/release.signed", { body: manifest010, contentType: "text/plain" });
  });

  // 6. Tampered tarball SHA-256 fails closed and preserves previous install
  await t.test("tampered tarball SHA-256 fails closed and leaves existing install intact", async () => {
    const home = makeFakeHome(tmp, "bad-sha");
    const init = await runInstaller({ shell: sh, scriptText: installWithKp1, home, shimDir });
    assert.equal(init.status, 0);

    routes.set("/releases/download/hivra-cli-v0.10.0/hivra-cli-0.10.0.tgz", {
      body: Buffer.concat([tar010.buf, Buffer.from("tamper")]),
    });
    const res = await runInstaller({ shell: sh, scriptText: installWithKp1, home, shimDir });
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /SHA-256 mismatch/);
    assert.match(res.stderr, /Nothing was changed/);
    assert.equal(
      execFileSync(path.join(home, ".local", "bin", "hivra"), ["--version"], { encoding: "utf8" }).trim(),
      "hivra v0.10.0",
    );
    routes.set("/releases/download/hivra-cli-v0.10.0/hivra-cli-0.10.0.tgz", { body: tar010.buf });
  });

  // 7. Numeric semver anti-downgrade, newline-injected --version, prerelease --version, and version mismatch
  await t.test("rejects numeric semver downgrade, newline-injected --version, prerelease, and version mismatch", async () => {
    const tar099 = buildCliTarball(tmp, "0.9.9");
    const manifest099 = signReleaseManifest({
      version: "0.9.9",
      cliSha256: tar099.sha256,
      kid: "kid-2027-01",
      privateKeyPath: kp1.priv,
      publicKeyPath: kp1.pub,
      publishedAt: "2027-01-02T05:00:00Z",
    });
    routes.set("/releases/download/hivra-cli-v0.9.9/release.signed", { body: manifest099, contentType: "text/plain" });
    routes.set("/releases/download/hivra-cli-v0.9.9/hivra-cli-0.9.9.tgz", { body: tar099.buf });

    const home = makeFakeHome(tmp, "downgrade");
    const down = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.9.9"],
      home,
      shimDir,
    });
    assert.notEqual(down.status, 0);
    assert.match(down.stderr, /Refusing downgrade/);

    const badVer = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.10.0-beta.1"],
      home,
      shimDir,
    });
    assert.equal(badVer.status, 2);

    // Multi-line injection in --version must be rejected
    const newlineVer = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.10.0\n../../evil"],
      home,
      shimDir,
    });
    assert.equal(newlineVer.status, 2);

    // Server returns 0.10.0 manifest when client asked for 0.12.0
    routes.set("/releases/download/hivra-cli-v0.12.0/release.signed", { body: manifest010, contentType: "text/plain" });
    const mismatch = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.12.0"],
      home,
      shimDir,
    });
    assert.notEqual(mismatch.status, 0);
    assert.match(mismatch.stderr, /does not match signed manifest version/);
  });

  // 8. Tarball path traversal, symlink, and hardlink entries rejected BEFORE extraction
  await t.test("rejects tarball traversal, symlink, and hardlink entries before extraction", async () => {
    for (const [label, opts, ver] of [
      ["outside-pkg", { outsidePackageEntry: true }, "0.13.0"],
      ["tar-symlink", { includeSymlink: true }, "0.14.0"],
      ["tar-hardlink", { includeHardlink: true }, "0.15.0"],
    ]) {
      const evilTar = buildCliTarball(tmp, ver, opts);
      const evilManifest = signReleaseManifest({
        version: ver,
        cliSha256: evilTar.sha256,
        kid: "kid-2027-01",
        privateKeyPath: kp1.priv,
        publicKeyPath: kp1.pub,
        publishedAt: "2027-01-02T05:00:00Z",
      });
      routes.set(`/releases/download/hivra-cli-v${ver}/release.signed`, { body: evilManifest, contentType: "text/plain" });
      routes.set(`/releases/download/hivra-cli-v${ver}/hivra-cli-${ver}.tgz`, { body: evilTar.buf });

      const home = makeFakeHome(tmp, label);
      const res = await runInstaller({
        shell: sh,
        scriptText: installWithKp1,
        args: ["--version", ver],
        home,
        shimDir,
      });
      assert.notEqual(res.status, 0, `${label} should fail`);
      assert.match(res.stderr, /Nothing was changed/);
      assert.equal(fs.existsSync(path.join(home, ".hivra", "cli")), false);
    }
  });

  // 9. Environment guards: hostile symlinks, unmanaged binary, sudo root guard, old Node < 20, --desktop, --help, --uninstall refusal
  await t.test("enforces hostile symlink, unmanaged bin, sudo root, Node <20, --desktop, --help, and --uninstall guards", async () => {
    const homeSym = makeFakeHome(tmp, "hostile-sym");
    fs.mkdirSync(path.join(homeSym, ".hivra"), { recursive: true });
    fs.symlinkSync("/tmp", path.join(homeSym, ".hivra", "cli"));
    const symRes = await runInstaller({ shell: sh, scriptText: installWithKp1, home: homeSym, shimDir });
    assert.notEqual(symRes.status, 0);
    assert.match(symRes.stderr, /Refusing to follow symlink/);

    const homeBin = makeFakeHome(tmp, "unmanaged-bin");
    fs.mkdirSync(path.join(homeBin, ".local", "bin"), { recursive: true });
    fs.writeFileSync(path.join(homeBin, ".local", "bin", "hivra"), "#!/bin/sh\necho custom\n", { mode: 0o755 });
    const binRes = await runInstaller({ shell: sh, scriptText: installWithKp1, home: homeBin, shimDir });
    assert.notEqual(binRes.status, 0);
    assert.match(binRes.stderr, /unmanaged file/);

    // --uninstall also refuses to delete unmanaged binary
    const uninstBin = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--uninstall"],
      home: homeBin,
      shimDir,
    });
    assert.notEqual(uninstBin.status, 0);
    assert.equal(fs.existsSync(path.join(homeBin, ".local", "bin", "hivra")), true);

    // Simulated sudo root footgun
    const sudoShimDir = path.join(tmp, "sudo-shims");
    fs.mkdirSync(sudoShimDir, { recursive: true });
    fs.writeFileSync(path.join(sudoShimDir, "id"), "#!/bin/sh\necho 0\n", { mode: 0o755 });
    const homeSudo = makeFakeHome(tmp, "sudo");
    const sudoRes = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      home: homeSudo,
      shimDir: `${sudoShimDir}:${shimDir}`,
      extraEnv: { SUDO_USER: "alice" },
    });
    assert.notEqual(sudoRes.status, 0);
    assert.match(sudoRes.stderr, /Do not run this installer with sudo/);

    // Simulated old Node 18
    const oldNodeShimDir = path.join(tmp, "old-node-shims");
    fs.mkdirSync(oldNodeShimDir, { recursive: true });
    fs.writeFileSync(path.join(oldNodeShimDir, "node"), "#!/bin/sh\necho 18\n", { mode: 0o755 });
    const homeOldNode = makeFakeHome(tmp, "old-node");
    const oldNodeRes = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      home: homeOldNode,
      shimDir: `${oldNodeShimDir}:${shimDir}`,
    });
    assert.notEqual(oldNodeRes.status, 0);
    assert.match(oldNodeRes.stderr, /Node\.js 20\+ is required/);
    assert.match(oldNodeRes.stderr, /https:\/\/hivra\.cloud\/download/);

    // --desktop and --help exit 0 cleanly; unknown flag exits 2
    const deskRes = await runInstaller({ shell: sh, scriptText: installWithKp1, args: ["--desktop"], home: homeOldNode, shimDir });
    assert.equal(deskRes.status, 0);
    assert.match(deskRes.stdout, /https:\/\/hivra\.cloud\/download/);

    const helpRes = await runInstaller({ shell: sh, scriptText: installWithKp1, args: ["--help"], home: homeOldNode, shimDir });
    assert.equal(helpRes.status, 0);
    assert.match(helpRes.stdout, /Inspect first/);

    const badFlag = await runInstaller({ shell: sh, scriptText: installWithKp1, args: ["--nope"], home: homeOldNode, shimDir });
    assert.equal(badFlag.status, 2);
  });

  // 10. Swap failure rollback restores previous ~/.hivra/cli intact
  await t.test("swap failure rollback restores previous ~/.hivra/cli intact", async () => {
    const home = makeFakeHome(tmp, "rollback");
    const init = await runInstaller({ shell: sh, scriptText: installWithKp1, home, shimDir });
    assert.equal(init.status, 0);

    const realMv = resolveCommand("mv");
    const mvShimDir = path.join(tmp, "mv-fail-shims");
    fs.mkdirSync(mvShimDir, { recursive: true });
    fs.writeFileSync(
      path.join(mvShimDir, "mv"),
      `#!/bin/sh
case "$*" in
  *".cli-stage."*"/cli "*"/.hivra/cli")
    echo "simulated swap mv failure" >&2
    exit 1
    ;;
esac
exec "${realMv}" "$@"
`,
      { encoding: "utf8", mode: 0o755 },
    );

    const failSwap = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      home,
      shimDir: `${mvShimDir}:${shimDir}`,
    });
    assert.notEqual(failSwap.status, 0);
    assert.match(failSwap.stderr, /Failed to install staged CLI/);
    assert.equal(
      execFileSync(path.join(home, ".local", "bin", "hivra"), ["--version"], { encoding: "utf8" }).trim(),
      "hivra v0.10.0",
    );
  });

  // 11. Unprovisioned default scripts/install.sh fails closed cleanly
  await t.test("unprovisioned default scripts/install.sh fails closed with plain recovery", async () => {
    const home = makeFakeHome(tmp, "unprovisioned");
    const res = await runInstaller({ shell: sh, scriptText: RAW_INSTALL_SH, home, shimDir });
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /No pinned release signing keys/);
    assert.match(res.stderr, /Nothing was changed/);
    assert.equal(fs.existsSync(path.join(home, ".hivra")), false);
  });

  // 12. P1-3: 0000-mode dir with symlink fails closed, clean 0000-mode dir normalizes before find, find error fails closed, whitespace-only tar entry rejected
  await t.test("rejects 0000-mode hidden symlink, whitespace-only tar entry, and fail-closed find error", async () => {
    // 12a. Whitespace-only tar entry outside package/ must fail validate_tarball_entries
    const wsTar = buildCliTarball(tmp, "0.16.0", { whitespaceOnlyEntry: true });
    const wsManifest = signReleaseManifest({
      version: "0.16.0",
      cliSha256: wsTar.sha256,
      kid: "kid-2027-01",
      privateKeyPath: kp1.priv,
      publicKeyPath: kp1.pub,
      publishedAt: "2027-01-02T05:10:00Z",
    });
    routes.set("/releases/download/hivra-cli-v0.16.0/release.signed", { body: wsManifest, contentType: "text/plain" });
    routes.set("/releases/download/hivra-cli-v0.16.0/hivra-cli-0.16.0.tgz", { body: wsTar.buf });
    const homeWs = makeFakeHome(tmp, "ws-tar");
    const wsRes = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.16.0"],
      home: homeWs,
      shimDir,
    });
    assert.notEqual(wsRes.status, 0, "whitespace-only tar entry must be rejected");
    assert.match(wsRes.stderr, /disallowed paths outside package/);
    assert.match(wsRes.stderr, /Nothing was changed/);

    // 12b. 0000-mode directory containing a symlink inside package/ (also test post-extract find path directly by bypassing tar -tvzf with a benign tar? No, tar -tvzf catches symlink too, AND we test clean 0000-mode dir + failing find shim!)
    const zeroSymTar = buildCliTarball(tmp, "0.17.0", { includeZeroModeDirWithSymlink: true });
    const zeroSymManifest = signReleaseManifest({
      version: "0.17.0",
      cliSha256: zeroSymTar.sha256,
      kid: "kid-2027-01",
      privateKeyPath: kp1.priv,
      publicKeyPath: kp1.pub,
      publishedAt: "2027-01-02T05:11:00Z",
    });
    routes.set("/releases/download/hivra-cli-v0.17.0/release.signed", { body: zeroSymManifest, contentType: "text/plain" });
    routes.set("/releases/download/hivra-cli-v0.17.0/hivra-cli-0.17.0.tgz", { body: zeroSymTar.buf });
    const homeZeroSym = makeFakeHome(tmp, "zero-sym");
    const zeroSymRes = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.17.0"],
      home: homeZeroSym,
      shimDir,
    });
    assert.notEqual(zeroSymRes.status, 0);
    assert.match(zeroSymRes.stderr, /Nothing was changed/);

    // 12c. 0000-mode directory containing only regular files succeeds because chmod -R u+rwX,go-w runs BEFORE find
    const zeroCleanTar = buildCliTarball(tmp, "0.18.0", { includeZeroModeDirClean: true });
    const zeroCleanManifest = signReleaseManifest({
      version: "0.18.0",
      cliSha256: zeroCleanTar.sha256,
      kid: "kid-2027-01",
      privateKeyPath: kp1.priv,
      publicKeyPath: kp1.pub,
      publishedAt: "2027-01-02T05:12:00Z",
    });
    routes.set("/releases/download/hivra-cli-v0.18.0/release.signed", { body: zeroCleanManifest, contentType: "text/plain" });
    routes.set("/releases/download/hivra-cli-v0.18.0/hivra-cli-0.18.0.tgz", { body: zeroCleanTar.buf });
    const homeZeroClean = makeFakeHome(tmp, "zero-clean");
    const zeroCleanRes = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.18.0"],
      home: homeZeroClean,
      shimDir,
    });
    assert.equal(zeroCleanRes.status, 0, zeroCleanRes.stderr);
    assert.equal(
      fs.readFileSync(path.join(homeZeroClean, ".hivra", "cli", "locked-clean", "data.txt"), "utf8"),
      "ok\n",
    );

    // 12d. Non-zero find exit MUST fail closed (never treated as empty output)
    const findFailShimDir = path.join(tmp, "find-fail-shims");
    fs.mkdirSync(findFailShimDir, { recursive: true });
    fs.writeFileSync(path.join(findFailShimDir, "find"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    const homeFindFail = makeFakeHome(tmp, "find-fail");
    const findFailRes = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.10.0"],
      home: homeFindFail,
      shimDir: `${findFailShimDir}:${shimDir}`,
    });
    assert.notEqual(findFailRes.status, 0, "non-zero find exit must fail closed");
    assert.match(findFailRes.stderr, /Post-extract security scan failed/);
    assert.match(findFailRes.stderr, /Nothing was changed/);
    assert.equal(fs.existsSync(path.join(homeFindFail, ".hivra", "cli")), false);
  });

  // 13. P1-4: Read-only ~/.local pre-check, post-swap symlink failure rollback, and read-only ~/.hivra --uninstall guard
  await t.test("guards read-only ~/.local and ~/.hivra, and rolls back ~/.hivra/cli if symlink swap fails", async () => {
    // 13a. Read-only ~/.local (0500, no bin/) fails upfront without touching existing v0.10.0
    const homeRoLocal = makeFakeHome(tmp, "ro-local");
    fs.mkdirSync(path.join(homeRoLocal, ".hivra", "cli", "bin"), { recursive: true });
    fs.writeFileSync(
      path.join(homeRoLocal, ".hivra", "cli", "bin", "hivra.mjs"),
      '#!/usr/bin/env node\nconsole.log("hivra v0.10.0");\n',
      { mode: 0o755 },
    );
    fs.mkdirSync(path.join(homeRoLocal, ".local"), { mode: 0o500 });
    try {
      const res = await runInstaller({
        shell: sh,
        scriptText: installWithKp1,
        args: ["--version", "0.10.0"],
        home: homeRoLocal,
        shimDir,
      });
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /is not writable/);
      assert.match(res.stderr, /Nothing was changed/);
      assert.equal(
        execFileSync(path.join(homeRoLocal, ".hivra", "cli", "bin", "hivra.mjs"), ["--version"], {
          encoding: "utf8",
        }).trim(),
        "hivra v0.10.0",
      );
    } finally {
      fs.chmodSync(path.join(homeRoLocal, ".local"), 0o700);
    }

    // 13b. Read-only ~/.hivra (0500) on --uninstall fails upfront leaving BOTH symlink and cli dir intact
    const homeRoHivra = makeFakeHome(tmp, "ro-hivra");
    const initRo = await runInstaller({ shell: sh, scriptText: installWithKp1, home: homeRoHivra, shimDir });
    assert.equal(initRo.status, 0);
    fs.chmodSync(path.join(homeRoHivra, ".hivra"), 0o500);
    try {
      const uninstRes = await runInstaller({
        shell: sh,
        scriptText: installWithKp1,
        args: ["--uninstall"],
        home: homeRoHivra,
        shimDir,
      });
      assert.notEqual(uninstRes.status, 0);
      assert.match(uninstRes.stderr, /is not writable/);
      assert.match(uninstRes.stderr, /Nothing was changed/);
      assert.equal(fs.lstatSync(path.join(homeRoHivra, ".local", "bin", "hivra")).isSymbolicLink(), true);
      assert.equal(fs.existsSync(path.join(homeRoHivra, ".hivra", "cli")), true);
    } finally {
      fs.chmodSync(path.join(homeRoHivra, ".hivra"), 0o700);
    }

    // 13c. Post-swap symlink mv failure rolls back ~/.hivra/cli to v0.10.0 AND cleans .hivra.tmp.*
    const homePostSwap = makeFakeHome(tmp, "post-swap-rollback");
    const initPost = await runInstaller({ shell: sh, scriptText: installWithKp1, home: homePostSwap, shimDir });
    assert.equal(initPost.status, 0);

    const tar019 = buildCliTarball(tmp, "0.19.0");
    const manifest019 = signReleaseManifest({
      version: "0.19.0",
      cliSha256: tar019.sha256,
      kid: "kid-2027-01",
      privateKeyPath: kp1.priv,
      publicKeyPath: kp1.pub,
      publishedAt: "2027-01-02T05:13:00Z",
    });
    routes.set("/releases/download/hivra-cli-v0.19.0/release.signed", { body: manifest019, contentType: "text/plain" });
    routes.set("/releases/download/hivra-cli-v0.19.0/hivra-cli-0.19.0.tgz", { body: tar019.buf });

    const realMv = resolveCommand("mv");
    const mvLinkFailDir = path.join(tmp, "mv-link-fail-shims");
    fs.mkdirSync(mvLinkFailDir, { recursive: true });
    fs.writeFileSync(
      path.join(mvLinkFailDir, "mv"),
      `#!/bin/sh
case "$*" in
  *".hivra.tmp."*"/.local/bin/hivra")
    echo "simulated symlink mv failure" >&2
    exit 1
    ;;
esac
exec "${realMv}" "$@"
`,
      { encoding: "utf8", mode: 0o755 },
    );

    const failPostSwap = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.19.0"],
      home: homePostSwap,
      shimDir: `${mvLinkFailDir}:${shimDir}`,
    });
    assert.notEqual(failPostSwap.status, 0);
    assert.match(failPostSwap.stderr, /Failed to activate/);
    assert.match(failPostSwap.stderr, /Nothing was changed/);
    assert.equal(
      execFileSync(path.join(homePostSwap, ".local", "bin", "hivra"), ["--version"], {
        encoding: "utf8",
      }).trim(),
      "hivra v0.10.0",
      "v0.10.0 must be restored when symlink activation fails",
    );
    const binEntries = fs.readdirSync(path.join(homePostSwap, ".local", "bin"));
    assert.deepEqual(binEntries, ["hivra"], "temporary .hivra.tmp.* file must be cleaned up");
  });

  // 14. P2: Backslash in $HOME (GNU sha256sum stdin redirection), malformed release_keys() rejection, curl.log audit, and smoke-install-release.mjs E2E
  await t.test("handles backslash in HOME, rejects malformed release_keys(), audits curl.log, and passes smoke-install-release.mjs", async () => {
    // 14a. Backslash in $HOME works with sha256sum < file
    const backslashHome = path.join(tmp, "home\\backslash");
    fs.mkdirSync(backslashHome, { recursive: true, mode: 0o700 });
    const bsRes = await runInstaller({
      shell: sh,
      scriptText: installWithKp1,
      args: ["--version", "0.10.0"],
      home: backslashHome,
      shimDir,
    });
    assert.equal(bsRes.status, 0, `backslash HOME failed:\nstdout=${bsRes.stdout}\nstderr=${bsRes.stderr}`);
    assert.match(bsRes.stdout, /Installed Hivra CLI v0\.10\.0/);

    // 14b. Malformed release_keys() (dot-prefixed kid, duplicate kid, # kid: inside PEM) fail closed in install.sh
    const pemLines = kp1.pubPem.split("\n");
    const badKeyBlocks = [
      ["dot-kid", `# kid:.hidden\n${kp1.pubPem}`],
      ["dup-kid", `# kid:kid-2027-01\n${kp1.pubPem}\n# kid:kid-2027-01\n${kp2.pubPem}`],
      ["in-pem-kid", `# kid:kid-2027-01\n${pemLines[0]}\n# kid:kid-2027-02\n${pemLines.slice(1).join("\n")}`],
    ];
    for (const [label, block] of badKeyBlocks) {
      const badScript = patchInstallScriptRaw(block, "0.10.0");
      const homeBadKey = makeFakeHome(tmp, `bad-key-${label}`);
      const res = await runInstaller({ shell: sh, scriptText: badScript, home: homeBadKey, shimDir });
      assert.notEqual(res.status, 0, `${label} must fail closed`);
      assert.match(res.stderr, /Nothing was changed/);
    }

    // 14c. Verify curl.log recorded HTTPS-only invocations with --max-time and zero api.github.com calls
    const curlLog = fs.readFileSync(curlLogPath, "utf8");
    assert.ok(curlLog.length > 0, "curl.log must contain recorded curl calls");
    assert.doesNotMatch(curlLog, /api\.github\.com/, "curl must never call api.github.com");
    assert.match(curlLog, /--max-time 60/, "manifest download must pass --max-time 60");
    assert.match(curlLog, /--max-time 300/, "tarball download must pass --max-time 300");

    // 14d. End-to-end smoke-install-release.mjs subprocess against real signed manifest + tarball + pinned install.sh
    const smokeInstallPath = path.join(tmp, "smoke-install.sh");
    const smokeManifestPath = path.join(tmp, "smoke-release.signed");
    fs.writeFileSync(smokeInstallPath, installWithKp1, { encoding: "utf8", mode: 0o755 });
    fs.writeFileSync(smokeManifestPath, manifest010, "utf8");
    const smokeRes = spawnSync(
      process.execPath,
      [
        SMOKE_SCRIPT_PATH,
        "--install-script",
        smokeInstallPath,
        "--manifest",
        smokeManifestPath,
        "--tarball",
        tar010.tgzPath,
        "--version",
        "0.10.0",
      ],
      { encoding: "utf8" },
    );
    assert.equal(smokeRes.status, 0, `smoke-install-release.mjs failed:\nstdout=${smokeRes.stdout}\nstderr=${smokeRes.stderr}`);
    const smokeJson = JSON.parse(smokeRes.stdout);
    assert.equal(smokeJson.ok, true);
    assert.equal(smokeJson.version, "0.10.0");
  });
});
