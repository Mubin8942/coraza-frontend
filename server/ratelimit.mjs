/**
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
// Failed-attempt lockout: after `max` failures inside `windowMs` the key is
// locked for `lockMs`. Kept in memory per pod; bounded in size.
export class FailureLimiter {
  #map = new Map();
  constructor({ max, windowMs, lockMs, maxKeys = 10_000, now = () => Date.now() }) {
    Object.assign(this, { max, windowMs, lockMs, maxKeys, now });
  }
  /** Milliseconds until unlocked, or 0 if not locked. */
  lockedFor(key) {
    const e = this.#map.get(key);
    if (!e?.lockedUntil) return 0;
    const left = e.lockedUntil - this.now();
    if (left <= 0) {
      this.#map.delete(key);
      return 0;
    }
    return left;
  }
  fail(key) {
    const t = this.now();
    let e = this.#map.get(key);
    if (!e || t - e.first > this.windowMs) e = { count: 0, first: t, lockedUntil: 0 };
    e.count += 1;
    if (e.count >= this.max) e.lockedUntil = t + this.lockMs;
    this.#map.delete(key);
    this.#map.set(key, e);
    if (this.#map.size > this.maxKeys) this.#map.delete(this.#map.keys().next().value);
  }
  reset(key) {
    this.#map.delete(key);
  }
}
