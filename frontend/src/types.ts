export type Role = "admin" | "issuer" | "auditor";
export const ROLES: { value: Role; label: string; hint: string }[] = [
  { value: "admin", label: "Admin", hint: "Manages CAs, templates, ACME and access" },
  { value: "issuer", label: "Issuer", hint: "Issues and revokes certificates" },
  { value: "auditor", label: "Auditor", hint: "Reads the audit log" },
];

export interface Tenant {
  id: string;
  slug: string;
  name: string;
  created_at: string;
}

export interface Me {
  name: string;
  kind: "user" | "key" | "operator";
  roles: Role[];
  tenant: Tenant | null;
  public_url: string;
  acme_url: string;
  fips_algorithms_only: boolean;
  has_password: boolean;
}

export interface Summary {
  valid: number;
  expiring: number;
  expired: number;
  revoked: number;
  cas: number;
}

export interface PermittedNames {
  dns_domains: string[];
  ip_ranges: string[];
  email_domains: string[];
}

export interface CA {
  id: string;
  name: string;
  parent_id: string | null;
  algorithm: string;
  not_after: string;
  revoked_at: string | null;
  key_is_here: boolean;
  permitted_names: PermittedNames | null;
  sha256_fingerprint: string;
  certificate_pem: string;
}

export interface CARequest {
  id: string;
  name: string;
  algorithm: string;
  created_at: string;
  csr_pem: string;
}

export interface TemplateSpec {
  key_algorithms: string[];
  default_days: number;
  max_days: number;
  key_usage: string[];
  extended_key_usage: string[];
  common_name: "san" | "any" | "drop";
  organization: string | null;
  organizational_unit: string | null;
  country: string | null;
  dns_domains: string[];
  allow_subdomains: boolean;
  allow_wildcards: boolean;
  ip_ranges: string[];
  email_domains: string[];
  uri_prefixes: string[];
}

export interface Template {
  id: string;
  name: string;
  version: number;
  spec: TemplateSpec;
}

export interface Certificate {
  id: string;
  ca_id: string;
  subordinate_ca_id: string | null;
  template_id: string | null;
  template_version: number | null;
  serial: string;
  subject: string;
  names: string[];
  algorithm: string;
  not_before: string;
  not_after: string;
  revoked_at: string | null;
  revocation_reason: string | null;
  certificate_pem: string;
  chain_pem?: string;
}

export interface AcmeEndpoint {
  id: string;
  name: string;
  ca_id: string;
  template_id: string;
  access_key_required: boolean;
  enabled: boolean;
}

export interface AccessKey {
  id: string;
  name: string;
  account_id: string | null;
  created_at: string;
  revoked_at: string | null;
  hmac_key?: string;
}

export interface AuditEvent {
  seq: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  details: Record<string, unknown>;
}

export interface AuditCheck {
  intact: boolean;
  events: number;
  head: string;
  broken_at: number | null;
}

export interface ApiKey {
  id: string;
  name: string;
  roles: Role[];
  created_at: string;
  revoked_at: string | null;
  token?: string;
}

export interface SsoSettings {
  issuer: string;
  client_id: string;
  role_claim: string;
  role_map: Record<string, Role[]>;
  default_roles: Role[];
  enabled: boolean;
}

export interface Sso {
  redirect_uri: string;
  settings: SsoSettings | null;
}

export interface User {
  id: string;
  email: string;
  name: string;
  roles: Role[];
  local: boolean;
  last_login_at: string | null;
  disabled_at: string | null;
}

export interface UserLink {
  user: User;
  link: string;
}
