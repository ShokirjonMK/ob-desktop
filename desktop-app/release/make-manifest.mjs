#!/usr/bin/env node
// Signed release manifest (dk-release-manifest-1) from the build outputs (windows/dist, linux/dist, macos/dist).
// Node >= 20, no dependencies. Normative format: release/MANIFEST-FORMAT.md; procedure: release/RELEASE.md.
//
//   node release/make-manifest.mjs keygen  --kid dk-rel-dev-1 --out <dir outside the repo>
//   node release/make-manifest.mjs build   --env dev|prod --seq N [--channel pilot] [--flavors prod,lan] [--key <secret>] --out <file>
//   node release/make-manifest.mjs sign    --in <unsigned> --key <secret> [--rel2-key <v2 secret> --rel2-kcert <kcert>] --out <file>
//   node release/make-manifest.mjs message --in <unsigned> --kid <kid> --out <msg.bin>          (HSM / offline signer input)
//   node release/make-manifest.mjs attach  --in <unsigned> --kid <kid> --sig <b64u|file> --pub <pub.json> --out <file>
//
// Without --key, `build` writes an UNSIGNED manifest (sig = 86 x "A") that `sign` / `message` + `attach` finish on the
// offline machine. Secret key files never go into the repository (prod: offline / HSM, RELEASE.md section 4).
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync, mkdirSync, chmodSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { generate, loadSecret, loadPublics, kidEnv, unb64u } from './lib/keys.mjs';
import { authenticodeSigner } from './lib/authenticode.mjs';
import { primaryFingerprint } from './lib/pgp.mjs';
import { TYP, LABEL, allErrors, signManifest, attachSignature, verifyManifestBytes, loadRelV2, signReleaseV2, message, withoutSig, parseStrict, canonicalBytes, cmpSemver } from './lib/manifest.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const APP = resolve(HERE, '..');
const PLACEHOLDER_SIG = 'A'.repeat(86);

// ---------------------------------------------------------------- args
function parseArgs(argv) {
  const out = { _: [] };
  const multi = new Set(['min', 'block', 'pub']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { out._.push(a); continue; }
    const [k, inline] = a.slice(2).split('=', 2);
    const v = inline !== undefined ? inline : argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true;
    if (multi.has(k)) (out[k] ||= []).push(v); else out[k] = v;
  }
  return out;
}
const die = (msg) => { console.error(`XATO: ${msg}`); process.exit(1); };
const warn = (msg) => console.error(`ogohlantirish: ${msg}`);
const sha256File = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');

// ---------------------------------------------------------------- build metadata helpers
function readSums(dir) {
  const map = new Map();
  for (const f of readdirSync(dir).filter((n) => /^SHA256SUMS(-[a-z]+)?$/.test(n))) {
    for (const line of readFileSync(join(dir, f), 'utf8').split(/\r?\n/)) {
      const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(line.trim());
      if (m) map.set(m[2], { sha256: m[1], from: f });
    }
  }
  return map;
}
function checkAgainstSums(sums, dir, name, sha, problems) {
  const s = sums.get(name);
  if (s && s.sha256 !== sha) problems.push(`${dir}/${name}: SHA-256 differs from ${s.from} (stale or mixed build output)`);
}
function isoToMs(s) { const t = Date.parse(s); return Number.isFinite(t) ? t : null; }

// Windows: SIZES[-flavor].txt says which version each flavor was last built as; ObOvoz-<ver>[-flavor].msi + ObOvoz[-flavor].exe
function collectWindows(dir, o, problems) {
  const out = [];
  if (!existsSync(dir)) return out;
  const sums = readSums(dir);
  for (const f of readdirSync(dir).filter((n) => /^SIZES(-[a-z]+)?\.txt$/.test(n))) {
    const flavor = (/^SIZES-([a-z]+)\.txt$/.exec(f) || [])[1] || 'prod';
    if (!o.flavors.includes(flavor)) continue;
    const lines = readFileSync(join(dir, f), 'utf8').split(/\r?\n/).filter(Boolean);
    const meta = Object.fromEntries([...lines[0].matchAll(/([a-z]+)=(\S+)/g)].map((m) => [m[1], m[2]]));
    const sizes = new Map(lines.slice(1).map((l) => l.split(/\s+/)).map(([n, s]) => [n, Number(s)]));
    const ver = meta.version;
    if (!/^\d+\.\d+\.\d+$/.test(ver || '')) { problems.push(`${dir}/${f}: no version=`); continue; }
    const suffix = flavor === 'prod' ? '' : `-${flavor}`;
    const msi = `ObOvoz-${ver}${suffix}.msi`, exe = `ObOvoz${suffix}.exe`;
    if (!existsSync(join(dir, msi)) || !existsSync(join(dir, exe))) { problems.push(`${dir}: ${msi} or ${exe} missing (${f} says version ${ver})`); continue; }
    const stale = readdirSync(dir).filter((n) => new RegExp(`^ObOvoz-\\d+\\.\\d+\\.\\d+${suffix.replace('-', '\\-')}\\.msi$`).test(n) && n !== msi);
    if (stale.length) warn(`${dir}: ignored older ${flavor} installers ${stale.join(', ')} (their ObOvoz${suffix}.exe was overwritten; rebuild to release them)`);
    const msiBuf = readFileSync(join(dir, msi)), exeBuf = readFileSync(join(dir, exe));
    const e = {
      platform: 'windows', arch: o.arch, os_family: 'windows', distros: ['*'], flavor, version: ver, kind: 'msi', file: msi,
      size: msiBuf.length, sha256: createHash('sha256').update(msiBuf).digest('hex'),
      bin_name: 'ObOvoz.exe', bin_sha256: createHash('sha256').update(exeBuf).digest('hex'), bin_size: exeBuf.length,
      built_at: isoToMs(meta.built || ''),
    };
    for (const [n, sz] of [[msi, e.size], [exe, e.bin_size]]) if (sizes.has(n) && sizes.get(n) !== sz) problems.push(`${dir}/${n}: size ${sz} != ${f} (${sizes.get(n)}): mixed build output`);
    checkAgainstSums(sums, dir, msi, e.sha256, problems);
    checkAgainstSums(sums, dir, exe, e.bin_sha256, problems);
    const sm = authenticodeSigner(msiBuf, 'msi'), se = authenticodeSigner(exeBuf, 'exe');
    if (sm.type !== se.type || sm.value !== se.value) problems.push(`${dir}: ${msi} signer ${sm.value || 'none'} != ${exe} signer ${se.value || 'none'} (the MSI must carry the exe of the same signing run)`);
    if (meta.sign && meta.sign !== 'ev' && o.env === 'prod') problems.push(`${dir}/${f}: sign=${meta.sign} (prod needs OB_SIGN_MODE=ev)`);
    e.signer = sm.type === 'none' ? { type: 'none', value: null } : { type: 'authenticode', value: sm.value };
    e._signer_info = sm.info ? `${sm.info.subject} (self_signed=${sm.info.self_signed})` : 'unsigned';
    out.push(e);
  }
  return out;
}

// Linux: deb/rpm (prefer dist/signed: rpmsign changes the rpm bytes), installed binary = ob-companion-linux-<arch>[-flavor]
function collectLinux(dir, o, problems) {
  const out = [];
  if (!existsSync(dir)) return out;
  const signedDir = join(dir, 'signed');
  const hasSigned = existsSync(signedDir);
  if (o.env === 'prod' && !hasSigned) problems.push(`${dir}/signed missing: run linux/scripts/sign-release.sh (prod needs GPG-signed packages)`);
  let fpr = o['gpg-fpr'] || null;
  const asc = join(signedDir, 'ob-companion-release.asc');
  if (!fpr && existsSync(asc)) { try { fpr = primaryFingerprint(readFileSync(asc, 'utf8')); } catch (err) { problems.push(`${asc}: ${err.message}`); } }
  if (fpr && !/^[0-9a-f]{40}$/.test(fpr)) problems.push(`--gpg-fpr must be 40 lower-case hex`);
  const sums = readSums(dir);
  const pkgDir = hasSigned ? signedDir : dir;
  const archOf = (a) => ({ amd64: 'x64', x86_64: 'x64', arm64: 'arm64', aarch64: 'arm64' })[a];
  for (const n of readdirSync(pkgDir).sort()) {
    let m, kind, ver, arch, flavor;
    if ((m = /^ob-companion_(\d+\.\d+\.\d+)-\d+_(amd64|arm64)(-([a-z]+))?\.deb$/.exec(n))) { kind = 'deb'; ver = m[1]; arch = archOf(m[2]); flavor = m[4] || 'prod'; }
    else if ((m = /^ob-companion-(\d+\.\d+\.\d+)-\d+\.(x86_64|aarch64)(-([a-z]+))?\.rpm$/.exec(n))) { kind = 'rpm'; ver = m[1]; arch = archOf(m[2]); flavor = m[4] || 'prod'; }
    else continue;
    if (!o.flavors.includes(flavor)) continue;
    const binName = `ob-companion-linux-${arch === 'x64' ? 'x86_64' : 'aarch64'}${flavor === 'prod' ? '' : `-${flavor}`}`;
    if (!existsSync(join(dir, binName))) { problems.push(`${dir}/${binName} missing (installed binary of ${n})`); continue; }
    const p = join(pkgDir, n), st = statSync(p);
    const e = {
      platform: 'linux', arch, os_family: kind === 'deb' ? 'debian' : 'rhel', distros: kind === 'deb' ? ['*', 'debian', 'kali', 'ubuntu'] : ['rhel'],
      flavor, version: ver, kind, file: n, size: st.size, sha256: sha256File(p),
      bin_name: '/usr/bin/ob-companion', bin_sha256: sha256File(join(dir, binName)), bin_size: statSync(join(dir, binName)).size,
      built_at: Math.floor(statSync(join(dir, binName)).mtimeMs),
      signer: fpr ? { type: 'gpg', value: fpr } : { type: 'none', value: null },
      _signer_info: fpr ? `GPG ${fpr}${hasSigned ? '' : ' (packages from dist/, NOT the signed copies)'}` : 'unsigned',
    };
    if (!hasSigned) checkAgainstSums(sums, dir, n, e.sha256, problems);
    checkAgainstSums(sums, dir, binName, e.bin_sha256, problems);
    out.push(e);
  }
  return out;
}

// macOS: <file>.pkg|.dmg + <file>.meta.json {version, bin_name, bin_sha256, bin_size, team_id, built_at?} written on the Mac
function collectMacos(dir, o, problems) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const n of readdirSync(dir).filter((x) => /\.(pkg|dmg)$/.test(x)).sort()) {
    const metaP = join(dir, `${n}.meta.json`);
    if (!existsSync(metaP)) { problems.push(`${dir}/${n}: ${n}.meta.json missing (macos/scripts/build-mac.sh output; RELEASE.md 3.3)`); continue; }
    const meta = JSON.parse(readFileSync(metaP, 'utf8'));
    const team = o['team-id'] || meta.team_id;
    const p = join(dir, n);
    out.push({
      platform: 'macos', arch: 'arm64', os_family: 'macos', distros: ['*'], flavor: meta.flavor || 'prod', version: meta.version,
      kind: n.endsWith('.pkg') ? 'pkg' : 'dmg', file: n, size: statSync(p).size, sha256: sha256File(p),
      bin_name: meta.bin_name, bin_sha256: meta.bin_sha256, bin_size: meta.bin_size, built_at: meta.built_at ?? null,
      signer: team ? { type: 'apple_team', value: team } : { type: 'none', value: null }, _signer_info: team ? `Team ID ${team}` : 'unsigned',
    });
  }
  return out;
}

function gitInfo(o) {
  const commit = o['git-commit'] || (() => { try { return execFileSync('git', ['-C', APP, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(); } catch { return null; } })();
  if (!/^[0-9a-f]{40}$/.test(commit || '')) die('git commit unknown: run inside the repository or pass --git-commit <40 hex>');
  let dirty = o['git-dirty'] !== undefined ? o['git-dirty'] === true || o['git-dirty'] === 'true' : null;
  if (dirty === null) {
    try { dirty = execFileSync('git', ['-C', APP, 'status', '--porcelain', '--', '.'], { encoding: 'utf8' }).trim().length > 0; } catch { dirty = true; }
  }
  const ref = o['git-ref'] || process.env.CI_COMMIT_REF_NAME || process.env.GITHUB_REF_NAME || (() => { try { return execFileSync('git', ['-C', APP, 'rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).trim(); } catch { return null; } })();
  const g = { commit, dirty };
  if (ref && /^[A-Za-z0-9._/-]{1,100}$/.test(ref)) g.ref = ref;
  return g;
}

function minFor(o, platform) {
  for (const s of o.min || []) {
    const m = /^(?:(windows|linux|macos)=)?(\d+\.\d+\.\d+)$/.exec(s);
    if (!m) die(`--min ${s}: use <version> or <platform>=<version>`);
    if (!m[1] || m[1] === platform) return m[2];
  }
  return null;
}

// ---------------------------------------------------------------- commands
function cmdKeygen(o) {
  if (!o.kid || !o.out) die('keygen --kid <dk-rel-dev-NAME | dk-rel-YYYY> --out <dir>');
  if (kidEnv(o.kid) === 'prod' && !o['i-am-offline']) die('a PROD release key is generated only on the offline machine (RELEASE.md 4.2); add --i-am-offline there');
  const outDir = resolve(o.out);
  if (outDir.startsWith(resolve(APP, '..')) && !o['allow-in-repo']) die(`refusing to write a secret key inside the repository (${outDir}); choose a directory outside it`);
  mkdirSync(outDir, { recursive: true });
  const { secret, pub } = generate(o.kid);
  const sp = join(outDir, `${o.kid}.secret.json`), pp = join(outDir, `${o.kid}.pub.json`);
  if (existsSync(sp)) die(`${sp} exists (never overwrite a key)`);
  writeFileSync(sp, JSON.stringify(secret, null, 1) + '\n', { mode: 0o600 });
  try { chmodSync(sp, 0o600); } catch { /* Windows: ACLs */ }
  writeFileSync(pp, JSON.stringify(pub, null, 1) + '\n');
  console.log(`secret: ${sp}\npublic: ${pp}\npublic_raw_b64u: ${pub.public_raw_b64u}`);
}

function cmdBuild(o) {
  if (!['dev', 'prod'].includes(o.env)) die('--env dev|prod');
  o.flavors = String(o.flavors || (o.env === 'prod' ? 'prod' : 'prod,lan,local,demo')).split(',');
  o.arch = o.arch || 'x64';
  const channel = o.channel || 'pilot';
  const seq = o.seq !== undefined ? Number(o.seq) : Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(seq) || seq < 1) die('--seq <positive integer> (monotonic per env; default = unix seconds)');
  const now = Date.now();
  const problems = [];
  const dirs = { windows: o['windows-dir'] || join(APP, 'windows', 'dist'), linux: o['linux-dir'] || join(APP, 'linux', 'dist'), macos: o['macos-dir'] || join(APP, 'macos', 'dist') };
  const platforms = String(o.platforms || 'windows,linux,macos').split(',');
  let entries = [];
  if (platforms.includes('windows')) entries.push(...collectWindows(dirs.windows, o, problems));
  if (platforms.includes('linux')) entries.push(...collectLinux(dirs.linux, o, problems));
  if (platforms.includes('macos')) entries.push(...collectMacos(dirs.macos, o, problems));
  if (!entries.length) problems.push('no release files found (flavors: ' + o.flavors.join(',') + ')');
  entries = entries.map((e) => {
    const { _signer_info, ...rest } = e;
    const min = minFor(o, e.platform);
    if (min && cmpSemver(min, e.version) > 0) problems.push(`--min ${min} > ${e.file} version ${e.version}`);
    return { ...rest, channel, min_version: min, recommended_version: o.recommended || e.version };
  });
  if (problems.length) {
    console.error('Reliz fayllari bilan muammolar:\n  ' + problems.join('\n  '));
    if (!o.force || o.env === 'prod') die('manifest not written (fix the build output; --force is allowed only for env dev)');
    warn('--force: writing a DEV manifest despite the problems above');
  }
  const m = {
    typ: TYP, kid: o.kid || (o.env === 'prod' ? 'dk-rel-2026' : 'dk-rel-dev-1'), env: o.env, seq,
    release_id: o['release-id'] || new Date(now).toISOString().slice(0, 16).replace(/[-:]/g, '').replace('T', '-'),
    created_at: now, git: gitInfo(o),
    build_id: o['build-id'] || process.env.CI_PIPELINE_ID || process.env.GITHUB_RUN_ID || `local-${now}`,
    entries,
  };
  for (const b of o.block || []) {
    const [platform, version, ...r] = String(b).split(':');
    (m.blocked ||= []).push({ platform, version, reason: r.join(':') || 'rollback' });
  }
  if (o['notes-file']) m.notes = JSON.parse(readFileSync(o['notes-file'], 'utf8'));
  if (o.env === 'prod' && m.git.dirty) die('env prod: the working tree has uncommitted changes under desktop-app/ (git.dirty); commit or build from a clean checkout');
  const errs = allErrors({ ...m, sig: PLACEHOLDER_SIG });
  if (errs.length) die('manifest invalid:\n  ' + errs.join('\n  '));
  printTable(m);
  if (o.key) {
    const key = loadSecret(o.key, { kid: o.kid });
    m.kid = key.kid;
    if (o['rel2-key']) addV2(m, o);
    write(o.out, signManifest(m, key));
    console.log(`imzolandi (${key.kid}, ${LABEL}): ${o.out}`);
  } else {
    write(o.out, canonicalBytes({ ...m, sig: PLACEHOLDER_SIG }));
    console.log(`IMZOSIZ manifest: ${o.out}\n  keyingi qadam (oflayn kompyuterda): node release/make-manifest.mjs sign --in ${basename(o.out)} --key <secret> --out release-manifest.v1.json`);
  }
}

function addV2(m, o) {
  const rel = loadRelV2(o['rel2-key'], o['rel2-kcert']);
  if (rel.env !== m.env) die(`v2 key ${rel.kid} (${rel.env}) does not fit env ${m.env}`);
  const days = Number(o['v2-days'] || 365);
  const nb = m.created_at, na = Math.min(nb + days * 86400000, rel.kcert.na);
  for (const e of m.entries) {
    if (e.signer.type === 'none') die(`${e.file}: dk-release-2 needs a signed installer (signers[])`);
    e.docs_v2 = e.distros.map((distro) => signReleaseV2({
      seq: m.seq, platform: e.platform, arch: e.arch, channel: e.channel, distro, version: e.version,
      min_version: e.min_version ?? '0.0.0', file: e.file, sha256: e.sha256, size: e.size, signers: [e.signer.value], nb, na, allow_downgrade: false,
    }, rel));
  }
  m.kc_v2 = rel.kcert;
  console.log(`dk-release-2: ${m.entries.reduce((n, e) => n + e.docs_v2.length, 0)} ta hujjat (${rel.kid}, na=${new Date(na).toISOString()})`);
}

function readUnsigned(o) {
  if (!o.in) die('--in <unsigned manifest>');
  const m = parseStrict(readFileSync(o.in));
  if (m.typ !== TYP) die(`${o.in}: typ ${m.typ}`);
  return m;
}

function cmdSign(o) {
  const m = readUnsigned(o);
  const key = loadSecret(o.key || die('--key <secret key file>'), { kid: o.kid });
  m.kid = key.kid;
  if (o['rel2-key']) addV2(m, o);
  write(o.out || die('--out'), signManifest(m, key));
  printTable(m);
  console.log(`imzolandi (${key.kid}): ${o.out}`);
}

function cmdMessage(o) {
  const m = readUnsigned(o);
  if (o.kid) m.kid = o.kid;
  const errs = allErrors({ ...m, sig: PLACEHOLDER_SIG });
  if (errs.length) die('manifest invalid:\n  ' + errs.join('\n  '));
  const msg = message(LABEL, withoutSig(m));
  write(o.out || die('--out <msg.bin>'), msg);
  console.log(`imzolanadigan xabar M("${LABEL}", manifest): ${msg.length} bayt, SHA-256 ${createHash('sha256').update(msg).digest('hex')}\n  HSM/oflayn: Ed25519(dk-rel) shu baytlar ustida (pure Ed25519, prehash yo'q), natija 64 bayt -> base64url -> attach --sig`);
}

function cmdAttach(o) {
  const m = readUnsigned(o);
  if (o.kid) m.kid = o.kid;
  let sig = String(o.sig || die('--sig <b64u | file>'));
  if (existsSync(sig)) { const raw = readFileSync(sig); sig = raw.length === 64 ? raw.toString('base64url') : raw.toString('utf8').trim(); }
  unb64u(sig);
  const bytes = attachSignature(m, sig);
  const pubs = loadPublics(o.pub || die('--pub <public key file> (the signature is verified before writing)'));
  const r = verifyManifestBytes(bytes, pubs);
  if (!r.ok) die('attached signature does not verify:\n  ' + r.errors.join('\n  '));
  write(o.out || die('--out'), bytes);
  console.log(`imzo biriktirildi va tekshirildi: ${o.out} (sha256 ${r.sha256})`);
}

function write(p, bytes) { mkdirSync(dirname(resolve(p)), { recursive: true }); writeFileSync(p, bytes); }

function printTable(m) {
  console.log(`manifest ${m.release_id}  env=${m.env}  seq=${m.seq}  kid=${m.kid}  git=${m.git.commit.slice(0, 12)}${m.git.dirty ? ' (dirty)' : ''}  build=${m.build_id}`);
  for (const e of m.entries) {
    console.log(`  ${e.platform}/${e.arch}/${e.channel}/${e.flavor}  ${e.kind}  ${e.version}  ${e.file}  ${e.size} B  sha256=${e.sha256.slice(0, 16)}..  bin=${e.bin_sha256.slice(0, 16)}..  signer=${e.signer.type}:${(e.signer.value || '-').slice(0, 16)}`);
  }
}

const o = parseArgs(process.argv.slice(2));
const cmd = o._[0];
try {
  if (cmd === 'keygen') cmdKeygen(o);
  else if (cmd === 'build') cmdBuild(o);
  else if (cmd === 'sign') cmdSign(o);
  else if (cmd === 'message') cmdMessage(o);
  else if (cmd === 'attach') cmdAttach(o);
  else { console.log(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 13).map((l) => l.replace(/^\/\/ ?/, '')).join('\n')); process.exit(cmd ? 1 : 0); }
} catch (err) { die(err.message); }
