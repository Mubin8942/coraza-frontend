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
// Password hashing (scrypt, salted) and the password policy.
import { randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCb);
const LOG_N = 15;
const R = 8;
const P = 1;
const KEYLEN = 32;
const MAXMEM = 64 * 1024 * 1024;

export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;

const derive = (password, salt, logN, r, p) =>
  scrypt(password.normalize('NFKC'), salt, KEYLEN, { N: 2 ** logN, r, p, maxmem: MAXMEM });

export const hashPassword = async (password) => {
  const salt = randomBytes(16);
  const key = await derive(password, salt, LOG_N, R, P);
  return ['scrypt', LOG_N, R, P, salt.toString('base64'), key.toString('base64')].join('$');
};

// Used when the user does not exist, so a wrong username takes as long as
// a wrong password and response time does not reveal which accounts exist.
let dummyHash;
const getDummyHash = async () => (dummyHash ??= await hashPassword(randomBytes(12).toString('hex')));

export const verifyPassword = async (password, stored) => {
  if (typeof password !== 'string' || password.length > MAX_PASSWORD_LENGTH) return false;
  const target = typeof stored === 'string' ? stored : await getDummyHash();
  const [alg, logN, r, p, saltB64, keyB64] = target.split('$');
  if (alg !== 'scrypt' || !saltB64 || !keyB64) return false;
  const expected = Buffer.from(keyB64, 'base64');
  const actual = await derive(password, Buffer.from(saltB64, 'base64'), Number(logN), Number(r), Number(p));
  const ok = expected.length === actual.length && timingSafeEqual(expected, actual);
  return ok && typeof stored === 'string';
};

/**
 * Returns null when the new password is acceptable, otherwise an error code
 * the UI translates: too_short | too_long | too_simple | contains_username | same_as_current.
 */
export const checkPasswordPolicy = (password, { username = '', current = '' } = {}) => {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) return 'too_short';
  if (password.length > MAX_PASSWORD_LENGTH) return 'too_long';
  if (password === current) return 'same_as_current';
  if (username && password.toLowerCase().includes(username.toLowerCase())) return 'contains_username';
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length;
  if (classes < 3) return 'too_simple';
  return null;
};
