import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { createCrsSync, crsSyncConfig, nextRun } from '../crssync.mjs';

describe('CRS sync schedule', () => {
  it('runs later today, or tomorrow once the time has passed', () => {
    const at = new Date(2026, 11, 20, 3, 0).getTime();
    assert.equal(nextRun(at, '03:30'), new Date(2026, 11, 20, 3, 30).getTime());
    assert.equal(nextRun(new Date(2026, 11, 20, 3, 30).getTime(), '03:30'), new Date(2026, 11, 21, 3, 30).getTime());
    assert.equal(nextRun(new Date(2026, 11, 31, 23, 59).getTime(), '00:00'), new Date(2027, 0, 1, 0, 0).getTime());
    for (const bad of ['3:30', '24:00', '12:60', '', '03:30;rm', undefined]) assert.throws(() => nextRun(at, bad), /HH:MM/);
  });

  it('is off unless asked for, and refuses settings that are wrong', () => {
    const d = { dir: '/tmp/x' };
    assert.equal(crsSyncConfig({}, d), null);
    assert.equal(crsSyncConfig({ CRS_SYNC_ENABLED: 'yes' }, d), null);
    assert.deepEqual(crsSyncConfig({ CRS_SYNC_ENABLED: 'true' }, d), { at: '03:30', dir: '/tmp/x', versions: [], latest: true, keyFile: '/opt/apifw/crs-key.asc' });
    const c = crsSyncConfig({ CRS_SYNC_ENABLED: 'true', CRS_SYNC_TIME: '01:05', CRS_SYNC_VERSIONS: ' 4.25.2, 4.31.0 ', CRS_SYNC_LATEST: 'false', CRS_SYNC_DIR: '/data/crs' }, d);
    assert.deepEqual([c.at, c.dir, c.versions, c.latest], ['01:05', '/data/crs', ['4.25.2', '4.31.0'], false]);
    assert.throws(() => crsSyncConfig({ CRS_SYNC_ENABLED: 'true', CRS_SYNC_TIME: '9am' }, d), /HH:MM/);
    assert.throws(() => crsSyncConfig({ CRS_SYNC_ENABLED: 'true', CRS_SYNC_VERSIONS: '4.x,--latest' }, d), /not a CRS version/);
    assert.throws(() => crsSyncConfig({ CRS_SYNC_ENABLED: 'true', CRS_SYNC_LATEST: 'false' }, d), /nothing to sync/);
  });

  const harness = (over = {}) => {
    const h = { clock: new Date(2026, 11, 20, 10, 0).getTime(), timers: [], runs: [], logs: [], results: [] };
    h.s = createCrsSync(
      { apifwctl: '/x', crsDir: '/opt/apifw/crs', at: '03:30', dir: '/data/sync', versions: [], latest: true, keyFile: '/k' },
      {
        now: () => h.clock,
        setTimer: (fn, ms) => h.timers.push({ fn, ms, at: h.clock + ms }),
        log: (e) => h.logs.push(e),
        run: () => {
          h.runs.push(h.clock);
          return over.run ? over.run() : Promise.resolve(h.results.shift() ?? { ok: true, report: { added: [] }, error: '' });
        },
        ...over.deps,
      }
    );
    // fires the newest timer at its time
    h.fire = async () => {
      const t = h.timers.at(-1);
      h.clock = t.at;
      await t.fn();
    };
    return h;
  };
  const MIN = 60_000;
  const DAILY = new Date(2026, 11, 21, 3, 30).getTime();
  const FAIL = { ok: false, report: { errors: ['4.32.0: Get "https://release-assets.githubusercontent.com/x?sig=SECRET&jwt=TOKEN": context deadline exceeded'] }, error: 'apifwctl: the sync had errors' };

  it('waits after start before the first run, then runs daily', async () => {
    const h = harness();
    assert.equal(h.s.crsDir, '/opt/apifw/crs:/data/sync');
    h.s.start();
    assert.deepEqual([h.runs.length, h.timers.length, h.timers[0].ms], [0, 1, 30_000]);
    assert.equal(h.s.status().next, new Date(h.clock + 30_000).toISOString());
    h.results.push({ ok: true, report: { added: ['4.32.0'] }, error: '' });
    await h.fire();
    assert.equal(h.runs.length, 1);
    assert.deepEqual(h.s.status().last.added, ['4.32.0']);
    assert.equal(h.timers.at(-1).at, DAILY);
    assert.ok(h.logs.some((l) => l.event === 'crs_sync' && l.added[0] === '4.32.0'));
  });

  it('a failed run is tried again after 5, 15 and 60 minutes, then hourly, until one works', async () => {
    const h = harness();
    h.s.start();
    h.results.push(FAIL, FAIL, FAIL, FAIL, FAIL);
    const start = h.clock + 30_000;
    await h.fire();
    assert.equal(h.timers.at(-1).at - h.clock, 5 * MIN);
    await h.fire();
    assert.equal(h.timers.at(-1).at - h.clock, 15 * MIN);
    await h.fire();
    assert.equal(h.timers.at(-1).at - h.clock, 60 * MIN);
    await h.fire();
    assert.equal(h.timers.at(-1).at - h.clock, 60 * MIN);
    assert.equal(h.s.status().failures, 4);
    await h.fire();
    assert.equal(h.runs.length, 5);
    assert.equal(h.runs[0], start);
    // the next one works: back to the daily time, the count cleared
    await h.fire();
    assert.equal(h.s.status().failures, 0);
    assert.equal(h.s.status().error, '');
    assert.equal(h.timers.at(-1).at, DAILY);
  });

  it('a retry never comes later than the daily run', async () => {
    const h = harness();
    h.clock = new Date(2026, 11, 21, 3, 0).getTime();
    h.s.start();
    h.results.push(FAIL, FAIL, FAIL);
    await h.fire(); // 03:00:30, retry at 03:05:30
    await h.fire(); // retry in 15 min would be 03:20:30
    await h.fire(); // retry in 60 min would be 04:20:30: the daily 03:30 comes first
    assert.equal(h.timers.at(-1).at, DAILY);
  });

  it('logs and reports the reason per version, without the link\'s signature or token', async () => {
    const h = harness();
    h.s.start();
    h.results.push(FAIL);
    await h.fire();
    const warn = h.logs.find((l) => l.event === 'warning');
    assert.match(warn.msg, /4\.32\.0: Get "https:\/\/release-assets\.githubusercontent\.com\/x\?…": context deadline exceeded/);
    assert.match(warn.msg, /next try /);
    assert.doesNotMatch(warn.msg + h.s.status().error, /SECRET|TOKEN/);
    assert.equal(warn.failures, 1);
    // without a report, apifwctl's own message is used
    h.results.push({ ok: false, report: null, error: 'signature does not verify' });
    await h.fire();
    assert.equal(h.s.status().error, 'signature does not verify');
  });

  it('one run at a time; a stopped sync plans nothing more', async () => {
    let release;
    const h = harness({ run: () => new Promise((r) => (release = r)) });
    h.s.start();
    const fired = h.fire();
    assert.equal(h.s.status().running, true);
    assert.equal(await h.s.runOnce(), null);
    assert.equal(h.runs.length, 1);
    h.s.stop();
    release({ ok: true, report: {}, error: '' });
    await fired;
    assert.equal(h.timers.length, 1);
  });
});
