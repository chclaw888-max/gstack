import { describe, test, expect, beforeEach, afterEach } from 'bun:test';
import { execSync, ExecSyncOptionsWithStringEncoding } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { pathToFileURL } from 'url';

// Regression tests for #1947: the community security dashboard must FAIL CLOSED.
// A backend error, an unreachable backend, or unparseable data must render
// "unknown / degraded", never a reassuring "0 attacks / Good news" — reporting 0
// when the real state is unknown is a fail-open on a security-signaling surface
// (the same class the project's "4 security guards failing open" wave corrected).
//
// The dashboard fetches `${GSTACK_SUPABASE_URL}/functions/v1/community-pulse` via
// curl, so we point GSTACK_SUPABASE_URL at a `file://` fixture dir (curl reads
// file:// URLs) for the success/error cases and a non-existent path to simulate an
// unreachable backend.

const ROOT = path.resolve(import.meta.dir, '..');
const BIN = path.join(ROOT, 'bin', 'gstack-security-dashboard');
const HAS_JQ = (() => {
  try {
    execSync('command -v jq', { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

// The bin fetches over curl, so the tests serve fixtures via a file:// URL.
// curl's file:// support (and Windows path → URL handling) varies, so probe it
// once: where it works we run the full fixture-reading suite; where it doesn't
// the fail-closed/degraded tests still run everywhere (they only need curl to
// NOT return data). pathToFileURL builds a correct URL on every platform
// (file:///tmp/... on Unix, file:///C:/... on Windows).
const CAN_CURL_FILE = (() => {
  try {
    const probe = path.join(os.tmpdir(), `gstack-secdash-probe-${process.pid}.json`);
    fs.writeFileSync(probe, '{"ok":1}');
    const out = execSync(`curl -sf --max-time 5 "${pathToFileURL(probe).href}"`, { encoding: 'utf-8' });
    fs.rmSync(probe, { force: true });
    return out.includes('"ok"');
  } catch {
    return false;
  }
})();

let tmpDir: string;
let fixtureFile: string;

beforeEach(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gstack-secdash-'));
  const fnDir = path.join(tmpDir, 'functions', 'v1');
  fs.mkdirSync(fnDir, { recursive: true });
  fixtureFile = path.join(fnDir, 'community-pulse');
});

afterEach(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function run(args: string, env: Record<string, string>): string {
  const execOpts: ExecSyncOptionsWithStringEncoding = {
    env: { ...process.env, GSTACK_SUPABASE_ANON_KEY: 'test-anon-key', ...env },
    encoding: 'utf-8',
    timeout: 20000,
  };
  // The dashboard exits 0 in every state (degraded included), so no try/catch.
  return execSync(`bash ${BIN} ${args}`, execOpts);
}

function writeFixture(json: object) {
  fs.writeFileSync(fixtureFile, JSON.stringify(json));
}

const reachableUrl = () => pathToFileURL(tmpDir + path.sep).href.replace(/\/$/, '');
const unreachableUrl = () => pathToFileURL(path.join(tmpDir, 'does-not-exist')).href;

describe('gstack-security-dashboard fail-closed (#1947)', () => {
  test('unreachable backend reports "unknown / degraded", not "0 attacks"', () => {
    const out = run('', { GSTACK_SUPABASE_URL: unreachableUrl() });
    expect(out).toContain('Attacks detected last 7 days: unknown');
    expect(out).toMatch(/Degraded/i);
    // The fail-open strings must NOT appear.
    expect(out).not.toContain('Attacks detected last 7 days: 0');
    expect(out).not.toContain('Good news');
  });

  test.if(CAN_CURL_FILE)('explicit backend error flag degrades instead of showing zero', () => {
    writeFixture({ error: true, security: { error: true, attacks_last_7_days: 0 } });
    const out = run('', { GSTACK_SUPABASE_URL: reachableUrl() });
    expect(out).toContain('Attacks detected last 7 days: unknown');
    expect(out).toMatch(/internal error/i);
    expect(out).not.toContain('Good news');
  });

  test('--json surfaces an explicit error, not a fake all-zero security object', () => {
    const out = run('--json', { GSTACK_SUPABASE_URL: unreachableUrl() }).trim();
    const parsed = JSON.parse(out);
    expect(parsed.error).toBe('security_data_unavailable');
    expect(parsed.security).toBeNull();
    // Must NOT emit the old reassuring zero payload.
    expect(out).not.toContain('"attacks_last_7_days":0');
  });

  test.if(HAS_JQ && CAN_CURL_FILE)('a GENUINE zero still reads as "0 / Good news" (no over-degrade)', () => {
    writeFixture({
      security: { attacks_last_7_days: 0, top_attack_domains: [], top_attack_layers: [], verdict_distribution: [] },
    });
    const out = run('', { GSTACK_SUPABASE_URL: reachableUrl() });
    expect(out).toContain('Attacks detected last 7 days: 0');
    expect(out).toContain('Good news');
    expect(out).not.toMatch(/Degraded/i);
  });

  test.if(HAS_JQ && CAN_CURL_FILE)('a non-zero count from a healthy backend is reported verbatim', () => {
    writeFixture({
      security: {
        attacks_last_7_days: 4,
        top_attack_domains: [{ domain: 'evil.test', count: 4 }],
        top_attack_layers: [],
        verdict_distribution: [],
      },
    });
    const out = run('', { GSTACK_SUPABASE_URL: reachableUrl() });
    expect(out).toContain('Attacks detected last 7 days: 4');
    expect(out).not.toMatch(/Degraded/i);
  });
});
