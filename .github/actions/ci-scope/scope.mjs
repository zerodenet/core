import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const fullScope = () => ({ code: true, compatibility: true, tun: true, exhaustive: true });
const selectedScope = (code, compatibility, tun) => ({
  code,
  compatibility,
  tun,
  exhaustive: false,
});
const startsWithAny = (path, prefixes) => prefixes.some(prefix => path.startsWith(prefix));

export function selectScope(paths) {
  // Only known documentation is cheap. Examples and proto files can be compiled
  // or consumed by tests, so they must not bypass the ordinary Rust checks.
  const relevant = paths.filter(path => !(
    path.endsWith('.md') || path === 'LICENSE' || path.startsWith('docs/')
  ));
  if (relevant.length === 0) {
    return selectedScope(false, false, false);
  }

  const buildChanged = relevant.some(path =>
    /(^|\/)(Cargo\.(toml|lock)|build\.rs|Cross\.toml|rust-toolchain(\.toml)?)$/.test(path)
    || path.startsWith('.cargo/')
  );
  const qualificationPolicyChanged = relevant.some(path =>
    path === '.github/workflows/ci.yml'
    || path === '.github/workflows/tun-e2e.yml'
    || path.startsWith('.github/scripts/tun-')
    || path.startsWith('.github/scripts/collect-tun-')
    || path.startsWith('.github/actions/ci-scope/'));
  // Keep native/crypto/transport changes on the compatibility gate. Ordinary
  // domain logic is tested on Linux; scheduled/manual runs check every surface.
  const compatibility = buildChanged || relevant.some(path => startsWithAny(path, [
    'vendor/', 'protocols/', 'crates/platform/', 'crates/tun/',
    'crates/transport/', 'crates/runtime/', 'crates/ztls/',
    'crates/ffi/', 'bindings/',
    'src/application/inspect.rs', 'crates/proxy/src/validation.rs',
    'crates/proxy/src/adapters/wireguard',
    'crates/proxy/src/adapters/tailscale',
    'crates/proxy/src/adapters/transparent',
    'crates/proxy/src/component/direct_bridge/controlled',
    'crates/proxy/src/runtime/inbound_operation/raw_ip',
    'crates/proxy/src/runtime/raw_ip',
    'crates/proxy/src/runtime/tcp_ingress',
    'crates/proxy/src/transport/tcp_relay.rs',
    'tests/validate_isolation.rs',
  ])) || relevant.includes('scripts/prepare-wintun.ps1') || qualificationPolicyChanged;
  // TUN qualification is intentionally narrower than the ordinary Linux gate.
  // It still covers every layer that participates in capture, routing, protocol
  // dispatch, packet handling, or native socket setup.
  const tun = buildChanged || relevant.some(path => startsWithAny(path, [
    'crates/config/', 'crates/platform/', 'crates/proxy/', 'crates/runtime/', 'crates/router/',
    'crates/stack/', 'crates/traits/', 'crates/transport/', 'crates/tun/',
    'vendor/', 'crates/ztls/', 'protocols/', 'proto/', 'src/application/tun', 'tests/tun',
  ])) || relevant.includes('scripts/prepare-wintun.ps1')
    || relevant.includes('scripts/capture-tun-windows.ps1')
    || relevant.some(path => path.startsWith('scripts/report-tun-route-reconcile'))
    || qualificationPolicyChanged;
  return selectedScope(true, compatibility, tun);
}

export function scopeForEvent(eventName, event, git) {
  // Explicit and scheduled qualification always exercise the complete matrix.
  // Branch pushes and pull requests are selected from their complete Git diff.
  if (eventName === 'workflow_dispatch' || eventName === 'schedule') {
    return fullScope();
  }

  try {
    let base;
    let head;
    if (eventName === 'pull_request') {
      base = event.pull_request?.base?.sha;
      head = event.pull_request?.head?.sha;
    } else if (eventName === 'push') {
      base = event.before;
      head = event.after;
    }
    const validSha = value => typeof value === 'string'
      && /^[a-f0-9]{40}$/.test(value) && !/^0+$/.test(value);
    if (!validSha(base) || !validSha(head)) return fullScope();
    if (eventName === 'pull_request') {
      base = git(['merge-base', base, head]).trim();
      if (!validSha(base)) return fullScope();
    }
    // --no-renames includes both sides of moves; -z preserves unusual filenames.
    // Local Git avoids the API's changed-file pagination/truncation limits.
    const paths = git(['diff', '--name-only', '--no-renames', '-z', base, head, '--'])
      .split('\0').filter(Boolean);
    return selectScope(paths);
  } catch {
    // Force pushes and missing history must run more checks, never skip them.
    console.warn('Changed-file detection failed; running the full CI scope.');
    return fullScope();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
  const scope = scopeForEvent(process.env.GITHUB_EVENT_NAME, event, args =>
    execFileSync('git', args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
  );
  for (const [name, enabled] of Object.entries(scope)) {
    appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${enabled}\n`);
  }
  console.log(JSON.stringify(scope));
}
