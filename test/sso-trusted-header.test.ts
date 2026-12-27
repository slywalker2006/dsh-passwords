import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSsoProvider, loadSsoConfig } from '../src/sso/index.js';

const provider = () => createSsoProvider(loadSsoConfig({ MCP_SSO_PROVIDER: 'trusted-header' })!);
const headers = { 'remote-user': 'jo', 'remote-groups': 'admins, dev', 'remote-email': 'jo@example.com' };

test('SSO is off unless MCP_SSO_PROVIDER is set', () => {
  assert.equal(loadSsoConfig({}), undefined);
});

test('trusted-header: identity is read from a loopback peer', () => {
  assert.deepEqual(provider().identify({ headers, peer: '::ffff:127.0.0.1' }), {
    username: 'jo', groups: ['admins', 'dev'], email: 'jo@example.com',
  });
});

test('trusted-header: headers from an untrusted peer are ignored', () => {
  assert.equal(provider().identify({ headers, peer: '203.0.113.9' }), null);
});

test('trusted-header: no user header means fall back to password login', () => {
  assert.equal(provider().identify({ headers: {}, peer: '127.0.0.1' }), null);
});

test('unknown provider fails fast', () => {
  assert.throws(() => createSsoProvider({ provider: 'nope', adminGroup: 'admins', allowedGroup: '', options: {} }), /unknown provider/);
});
