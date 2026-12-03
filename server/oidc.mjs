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
// Microsoft Entra ID (Azure AD) sign-in: OpenID Connect authorization code
// flow with PKCE and a confidential client. The ID token is verified
// (RS256 signature against the tenant's JWKS, issuer, audience, tenant,
// expiry, nonce) even though it arrives over TLS from the token endpoint.
import { createHash, createPublicKey, randomBytes, verify as verifySig } from 'node:crypto';

const SKEW_SEC = 120;
const CACHE_MS = 60 * 60 * 1000;

export class OidcError extends Error {
  constructor(code, detail) {
    super(detail || code);
    this.code = code;
  }
}

const b64urlJson = (part) => {
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    throw new OidcError('bad_token', 'malformed JWT');
  }
};

export const randomToken = (bytes = 32) => randomBytes(bytes).toString('base64url');
export const pkceChallenge = (verifier) => createHash('sha256').update(verifier).digest('base64url');

export class AzureOidc {
  #cfg;
  #fetch;
  #meta = null;
  #metaAt = 0;
  #jwks = null;
  #jwksAt = 0;
  #now;

  /**
   * cfg: { tenantId, clientId, clientSecret, redirectUri, authority?, allowedGroups?: string[] }
   */
  constructor(cfg, { fetchImpl = fetch, now = () => Date.now() } = {}) {
    // undefined/empty settings must not override the defaults
    this.#cfg = {
      ...cfg,
      authority: cfg.authority || `https://login.microsoftonline.com/${cfg.tenantId}/v2.0`,
      allowedGroups: cfg.allowedGroups || [],
    };
    this.#fetch = fetchImpl;
    this.#now = now;
  }

  async #getJson(url, init) {
    let res;
    try {
      res = await this.#fetch(url, { ...init, signal: AbortSignal.timeout(8000) });
    } catch (e) {
      throw new OidcError('idp_unreachable', e.message);
    }
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new OidcError('idp_error', body.error_description || body.error || `HTTP ${res.status}`);
    return body;
  }

  async metadata() {
    if (!this.#meta || this.#now() - this.#metaAt > CACHE_MS) {
      const url = `${this.#cfg.authority.replace(/\/+$/, '')}/.well-known/openid-configuration`;
      this.#meta = await this.#getJson(url);
      this.#metaAt = this.#now();
    }
    return this.#meta;
  }

  async #key(kid) {
    const fresh = this.#jwks && this.#now() - this.#jwksAt < CACHE_MS;
    let jwk = fresh ? this.#jwks.keys?.find((k) => k.kid === kid) : undefined;
    // unknown kid: keys may have rotated; refetch at most once per minute
    if (!jwk && (!this.#jwks || this.#now() - this.#jwksAt > 60_000)) {
      this.#jwks = await this.#getJson((await this.metadata()).jwks_uri);
      this.#jwksAt = this.#now();
      jwk = this.#jwks.keys?.find((k) => k.kid === kid);
    }
    if (!jwk || jwk.kty !== 'RSA') throw new OidcError('bad_token', 'signing key not found');
    return createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' });
  }

  async authorizationUrl({ state, nonce, verifier }) {
    const meta = await this.metadata();
    const u = new URL(meta.authorization_endpoint);
    u.search = new URLSearchParams({
      client_id: this.#cfg.clientId,
      response_type: 'code',
      redirect_uri: this.#cfg.redirectUri,
      response_mode: 'query',
      scope: 'openid profile email',
      state,
      nonce,
      code_challenge: pkceChallenge(verifier),
      code_challenge_method: 'S256',
      prompt: 'select_account',
    }).toString();
    return u.toString();
  }

  async exchangeCode(code, verifier) {
    if (typeof code !== 'string' || !code || code.length > 4096) throw new OidcError('bad_request', 'missing code');
    const meta = await this.metadata();
    const tokens = await this.#getJson(meta.token_endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: this.#cfg.clientId,
        client_secret: this.#cfg.clientSecret,
        grant_type: 'authorization_code',
        code,
        redirect_uri: this.#cfg.redirectUri,
        code_verifier: verifier,
        scope: 'openid profile email',
      }).toString(),
    });
    if (typeof tokens.id_token !== 'string') throw new OidcError('bad_token', 'no id_token');
    return tokens.id_token;
  }

  /** True when sign-in is limited to AZURE_ALLOWED_GROUPS. */
  get restrictsGroups() {
    return this.#cfg.allowedGroups.length > 0;
  }

  /** Verifies the ID token and returns { name, oid, displayName }. */
  async verifyIdToken(idToken, expectedNonce) {
    const parts = typeof idToken === 'string' ? idToken.split('.') : [];
    if (parts.length !== 3) throw new OidcError('bad_token', 'malformed JWT');
    const header = b64urlJson(parts[0]);
    if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new OidcError('bad_token', 'unexpected alg');
    const key = await this.#key(header.kid);
    const ok = verifySig('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], 'base64url'));
    if (!ok) throw new OidcError('bad_token', 'bad signature');

    const c = b64urlJson(parts[1]);
    const meta = await this.metadata();
    const now = Math.floor(this.#now() / 1000);
    const issuer = String(meta.issuer).replace('{tenantid}', this.#cfg.tenantId);
    if (c.iss !== issuer) throw new OidcError('bad_token', 'wrong issuer');
    const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (!aud.includes(this.#cfg.clientId)) throw new OidcError('bad_token', 'wrong audience');
    if (c.tid !== undefined && c.tid !== this.#cfg.tenantId) throw new OidcError('bad_token', 'wrong tenant');
    if (typeof c.exp !== 'number' || c.exp + SKEW_SEC < now) throw new OidcError('bad_token', 'expired');
    if (typeof c.nbf === 'number' && c.nbf - SKEW_SEC > now) throw new OidcError('bad_token', 'not yet valid');
    if (typeof c.nonce !== 'string' || c.nonce !== expectedNonce) throw new OidcError('bad_token', 'nonce mismatch');

    const allowed = this.#cfg.allowedGroups;
    if (allowed.length) {
      // with too many groups Entra ID sends a link instead of the list; we
      // refuse rather than guess (assign the app to the group instead)
      if (c._claim_names?.groups) throw new OidcError('forbidden', 'group overage');
      const groups = Array.isArray(c.groups) ? c.groups : [];
      if (!groups.some((g) => allowed.includes(g))) throw new OidcError('forbidden', 'not in an allowed group');
    }
    const name = String(c.preferred_username || c.email || c.upn || c.name || c.oid || 'azure-user').slice(0, 128);
    const displayName = typeof c.name === 'string' ? c.name.slice(0, 128) : '';
    return { name, oid: c.oid, displayName };
  }
}
