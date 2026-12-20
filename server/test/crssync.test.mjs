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

  it('runs at start, then on the schedule, one run at a time', async () => {
    let clock = new Date(2026, 11, 20, 10, 0).getTime();
    const timers = [];
    let release;
    const runs = [];
    const s = createCrsSync(
      { apifwctl: '/x', crsDir: '/opt/apifw/crs', at: '03:30', dir: '/data/sync', versions: [], latest: true, keyFile: '/k' },
      {
        now: () => clock,
        setTimer: (fn, ms) => timers.push({ fn, ms }),
        run: () => {
          runs.push(clock);
          return new Promise((r) => (release = r));
        },
      }
    );
    assert.equal(s.crsDir, '/opt/apifw/crs:/data/sync');
    s.start();
    assert.equal(s.status().running, true);
    s.runOnce(); // a second run while one is going is not started
    assert.equal(runs.length, 1);
    release({ ok: true, report: { added: ['4.32.0'] }, error: '' });
    await new Promise((r) => setImmediate(r));
    assert.deepEqual([s.status().running, s.status().last.added], [false, ['4.32.0']]);
    assert.equal(timers.length, 1);
    assert.equal(timers[0].ms, new Date(2026, 11, 21, 3, 30).getTime() - clock);
    assert.equal(s.status().next, new Date(2026, 11, 21, 3, 30).toISOString());

    // a failed run is reported and the old state is kept running
    clock = new Date(2026, 11, 21, 3, 30).getTime();
    const fired = timers[0].fn();
    release({ ok: false, report: null, error: 'signature does not verify' });
    await fired;
    assert.equal(s.status().error, 'signature does not verify');
    assert.equal(timers.length, 2);
    s.stop();
  });
});
