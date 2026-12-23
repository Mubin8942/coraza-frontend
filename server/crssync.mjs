// The console's half of the scheduled Core Rule Set sync.
//
// The engines fetch new CRS releases themselves (APIFW_CRS_SYNC_* on the
// engine). The console compiles a policy with apifwctl before saving it, so
// it needs the same versions, or a policy naming a release the engines just
// added is refused here. This runs `apifwctl crs sync` into a directory of
// its own shortly after start and every day at the same time of day, and
// sooner again after a run that failed; apifwctl verifies
// each release against the CRS project's signing key built into the image,
// and compiles a policy against it before adding it.
import { execFile } from 'node:child_process';

const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;
const VERSION_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}$/;
// The first run waits this long after the console starts: right after a pod
// starts its network may not carry every connection yet, and a download that
// gets no answer holds the run until apifwctl gives up on it.
export const START_DELAY_MS = 30_000;
// After a failed run, the next try comes this many minutes later, then every
// hour until one works; never later than the daily run.
export const RETRY_MINUTES = [5, 15, 60];
// what the child gets of the console's environment: the way out, and nothing else
const PASS_ENV = ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY', 'no_proxy', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'TZ'];

/** The next time of day hh:mm after now, in the process's time zone. */
export const nextRun = (now, at) => {
  const m = TIME_RE.exec(at || '');
  if (!m) throw new Error(`CRS_SYNC_TIME must be HH:MM, got "${at}"`);
  const d = new Date(now);
  d.setHours(Number(m[1]), Number(m[2]), 0, 0);
  if (d.getTime() <= now) d.setDate(d.getDate() + 1);
  return d.getTime();
};

/**
 * Reads CRS_SYNC_* from env. Returns null when the sync is off; throws on a
 * setting that is wrong, so a typo stops the console rather than quietly
 * turning the sync off.
 */
export const crsSyncConfig = (env, defaults) => {
  if ((env.CRS_SYNC_ENABLED || 'false') !== 'true') return null;
  const versions = (env.CRS_SYNC_VERSIONS || '')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
  for (const v of versions) if (!VERSION_RE.test(v)) throw new Error(`CRS_SYNC_VERSIONS: "${v}" is not a CRS version`);
  const latest = (env.CRS_SYNC_LATEST || 'true') !== 'false';
  if (!latest && !versions.length) throw new Error('CRS_SYNC_LATEST=false and no CRS_SYNC_VERSIONS: nothing to sync');
  const at = env.CRS_SYNC_TIME || '03:30';
  nextRun(Date.now(), at);
  return { at, dir: env.CRS_SYNC_DIR || defaults.dir, versions, latest, keyFile: env.APIFW_CRS_KEY_FILE || '/opt/apifw/crs-key.asc' };
};

/**
 * cfg: { apifwctl, crsDir, at, dir, versions, latest, keyFile }
 * deps: { run (tests), now, setTimer, log }
 */
export const createCrsSync = (cfg, deps = {}) => {
  const now = deps.now || (() => Date.now());
  const log = deps.log || (() => {});
  const setTimer = deps.setTimer || ((fn, ms) => setTimeout(fn, ms).unref());
  const childEnv = Object.fromEntries(PASS_ENV.filter((k) => process.env[k]).map((k) => [k, process.env[k]]));
  const args = [
    '-o', 'json',
    ...(cfg.crsDir ? ['-crs-dir', cfg.crsDir] : []),
    'crs', 'sync',
    '-dest', cfg.dir,
    '-crs-key-file', cfg.keyFile,
    ...(cfg.latest ? ['-latest'] : []),
    ...(cfg.versions.length ? ['-versions', cfg.versions.join(',')] : []),
  ];
  const run =
    deps.run ||
    (() =>
      new Promise((resolve) => {
        execFile(cfg.apifwctl, args, { timeout: 11 * 60_000, maxBuffer: 1024 * 1024, env: childEnv }, (err, stdout, stderr) => {
          let report = null;
          try {
            report = JSON.parse(stdout);
          } catch {
            /* no report: the run did not get that far */
          }
          resolve({ ok: !err, report, error: err ? (stderr || err.message).trim().slice(0, 2000) : '' });
        });
      }));

  const state = { enabled: true, at: cfg.at, next: null, running: false, last: null, error: '', failures: 0 };
  let stopped = false;

  // what went wrong, as apifwctl's report says it per version; its exit
  // message alone ("the sync had errors") does not say what to fix
  const reasonOf = (r) => {
    const errs = Array.isArray(r.report?.errors) ? r.report.errors.filter((e) => typeof e === 'string' && e) : [];
    const text = errs.length ? errs.join('; ') : r.error || 'unknown error';
    // a download link carries its signature and token in the query: keep the address only
    return text.replace(/(https?:\/\/[^\s?"']+)\?[^\s"']*/g, '$1?…').slice(0, 2000);
  };

  /** Runs one sync; true when it worked, false when it failed, null when one was already running. */
  const once = async () => {
    if (state.running) return null;
    state.running = true;
    try {
      const r = await run();
      state.last = r.report;
      if (r.ok) {
        state.error = '';
        state.failures = 0;
        log({ event: 'crs_sync', msg: 'Core Rule Set sync done', added: r.report?.added || [] });
      } else {
        state.error = reasonOf(r);
        state.failures++;
      }
      return r.ok;
    } finally {
      state.running = false;
    }
  };

  // the next run: the daily one, or sooner when the last run failed
  const nextAfter = (ok) => {
    const daily = nextRun(now(), cfg.at);
    if (ok !== false) return daily;
    const minutes = RETRY_MINUTES[Math.min(state.failures, RETRY_MINUTES.length) - 1];
    return Math.min(daily, now() + minutes * 60_000);
  };
  const plan = (at, fn) => {
    if (stopped) return;
    state.next = at;
    setTimer(fn, Math.max(0, at - now()));
  };
  const cycle = async () => {
    if (stopped) return;
    const ok = await once();
    const at = nextAfter(ok);
    if (ok === false) {
      log({
        event: 'warning',
        msg: `Core Rule Set sync failed; the rule sets in use are unchanged; next try ${new Date(at).toISOString()}: ${state.error}`,
        failures: state.failures,
      });
    }
    plan(at, cycle);
  };

  return {
    start: () => plan(now() + (deps.startDelayMs ?? START_DELAY_MS), cycle),
    stop: () => {
      stopped = true;
    },
    runOnce: once,
    status: () => ({ ...state, next: state.next ? new Date(state.next).toISOString() : null }),
    // the checker compiles against the image's rule sets, then the synced ones
    crsDir: [cfg.crsDir, cfg.dir].filter(Boolean).join(':'),
  };
};
