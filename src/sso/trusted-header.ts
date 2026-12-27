import type { SsoIdentity, SsoProvider, SsoProviderFactory, SsoRequest } from './types.js';

const header = (req: SsoRequest, name: string): string => {
  const v = req.headers[name.toLowerCase()];
  return (Array.isArray(v) ? v[0] : v)?.trim() ?? '';
};

const normalizePeer = (p: string): string => p.replace(/^::ffff:/, '');

/**
 * Trusted-header SSO: a reverse proxy that already authenticated the user (Authelia
 * forward-auth, Authentik, oauth2-proxy, Caddy/nginx auth_request) injects identity
 * headers. Headers are honoured ONLY when the TCP peer is in `trusted_peers`
 * (default loopback), so a direct hit on the gateway port cannot forge them.
 * Env: MCP_SSO_HEADER_USER (Remote-User), _GROUPS (Remote-Groups), _EMAIL (Remote-Email),
 * MCP_SSO_TRUSTED_PEERS (127.0.0.1,::1).
 */
export const trustedHeaderProvider: SsoProviderFactory = (o) => {
  const userH = o.header_user || 'Remote-User';
  const groupsH = o.header_groups || 'Remote-Groups';
  const emailH = o.header_email || 'Remote-Email';
  const peers = new Set((o.trusted_peers || '127.0.0.1,::1').split(',').map((s) => normalizePeer(s.trim())).filter(Boolean));
  return {
    name: 'trusted-header',
    identify(req: SsoRequest): SsoIdentity | null {
      if (!peers.has(normalizePeer(req.peer))) return null;
      const username = header(req, userH);
      if (username === '') return null;
      const groups = header(req, groupsH).split(',').map((g) => g.trim()).filter(Boolean);
      const email = header(req, emailH);
      return { username, groups, ...(email ? { email } : {}) };
    },
  };
};
