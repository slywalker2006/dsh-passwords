// Pluggable SSO: a provider turns an incoming request into a verified identity.
// The gateway maps identities to local users and issues its normal session cookie, so
// quotas, permissions and audit stay in one place no matter which engine logged you in.

/** Minimal request view providers may read (keeps providers free of express types). */
export interface SsoRequest {
  headers: Record<string, string | string[] | undefined>;
  /** Raw TCP peer address (NOT X-Forwarded-For). */
  peer: string;
}

export interface SsoIdentity {
  username: string;
  groups: string[];
  email?: string;
}

export interface SsoProvider {
  readonly name: string;
  /** Verified identity, or null to fall back to the normal password login. Must never throw. */
  identify(req: SsoRequest): SsoIdentity | null;
}

/** Factory receives all MCP_SSO_* env values (lowercased suffix → value). */
export type SsoProviderFactory = (options: Record<string, string>) => SsoProvider;
