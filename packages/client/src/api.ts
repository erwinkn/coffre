export type Api = {
  "DELETE /apps/:id": { input: undefined; output: { disconnected: true; }; };
  "DELETE /folders/:folder": { input: undefined; output: { folder: null; moved: string[]; }; };
  "DELETE /folders/:project/:environment/:folder": { input: undefined; output: WithOp<{ folder: null; moved: string[]; }>; };
  "DELETE /freezes/:target": { input: undefined; output: Frozen; };
  "DELETE /handles/:id": { input: undefined; output: WireRevoked; };
  "DELETE /identities/:id": { input: undefined; output: { unlinked: true; }; };
  "DELETE /instance-roles/:role": { input: undefined; output: WireImpact; };
  "DELETE /members/:member": { input: undefined; output: { report: null | OffboardingReport; revoked: WaysIn; }; };
  "DELETE /members/:member/bindings/:id": { input: undefined; output: { unbound: true; }; };
  "DELETE /members/:member/passkeys": { input: undefined; output: WireRemaining; };
  "DELETE /members/:member/tokens/:id": { input: undefined; output: WireRevoked; };
  "DELETE /passkeys/:id": { input: undefined; output: WireRemaining; };
  "DELETE /projects/:project": { input: undefined; output: DeletionResult; };
  "DELETE /projects/:project/:environment": { input: undefined; output: DeletionResult; };
  "DELETE /proxy/:name": { input: { digest: string; }; output: { digest: string; name: string; savedAt: string; }; };
  "DELETE /roles/:role": { input: undefined; output: WireImpact; };
  "DELETE /secrets/:project/:environment/:key/reference": { input: undefined; output: WithOp<{ reference: { holder: string; source: string; state: "broken"; }; }>; };
  "DELETE /sessions/:id": { input: undefined; output: WireRevoked; };
  "GET /approvals/:id": { input: undefined; output: { approval: ApprovalView; }; };
  "GET /apps": { input: undefined; output: { apps: ConnectedApp[]; }; };
  "GET /audit": {
    input: {
      actor?: string;
      before?: unknown;
      decision?: "allow" | "deny";
      detail?: "1" | "true";
      limit?: unknown;
      path?: string;
    };
    output: {
      entries: AuditEntryView[];
      head: null | { signedAt: string; size: number; };
      hidden?: { action: string; count: number; }[];
      holes: null | { above: number | null; aging: number; below: number | null; kept: number; }[];
      more: boolean;
      next: number | null;
    };
  };
  "GET /audit/keys": { input: undefined; output: { checks: string[]; kek: WireKek; previous: WireKek[]; }; };
  "GET /device-logins/:code": {
    input: undefined;
    output: {
      request: null | {
        clientIp: string | null;
        clientLabel: string | null;
        createdAt: string;
        expiresAt: string;
        userCode: string;
      };
      sessionDays: number;
    };
  };
  "GET /freezes": { input: undefined; output: { freezes: { frozenAt: string; service: string | null; target: string; }[]; }; };
  "GET /identities": { input: undefined; output: { identities: IdentityRow[]; more: boolean; }; };
  "GET /me": { input: undefined; output: Me; };
  "GET /members": { input: WirePath; output: { members: Member[]; removed: RemovedMember[]; }; };
  "GET /members/:member": { input: undefined; output: OffboardingReport; };
  "GET /members/:member/access": { input: undefined | WirePath; output: MemberAccess; };
  "GET /members/:member/bindings": { input: undefined; output: { bindings: BindingView[]; useOnly: boolean; }; };
  "GET /members/:member/bindings/:id/enrollments": {
    input: undefined;
    output: {
      enrollments: {
        activeSessions: number;
        createdAt: string;
        createdBy: string;
        expiresAt: string;
        hint: string;
        id: string;
        supersededAt: string | null;
      }[];
    };
  };
  "GET /members/:member/tokens": { input: undefined; output: { tokens: TokenRow[]; }; };
  "GET /oauth/authorizations": { input: WireClientId; output: AuthorizationView; };
  "GET /passkeys": {
    input: undefined;
    output: {
      passkeys: {
        algorithm: number;
        createdAt: string;
        id: string;
        lastTouchedAt: string | null;
        name: string;
      }[];
      resetNotice: null | { at: string; by: string; };
    };
  };
  "GET /personal/:project": { input: undefined; output: { configs: PersonalConfig[]; }; };
  "GET /projects": { input: undefined; output: { projects: ProjectSummary[]; }; };
  "GET /projects/:project/:environment/missing": { input: undefined; output: { dismissed: DismissedKey[]; missing: MissingKey[]; }; };
  "GET /projects/:project/:environment/version": { input: undefined; output: { version: string; }; };
  "GET /proxy": {
    input: undefined;
    output: {
      digest: string;
      routes: {
        definition: WireDefinition;
        digest: string | null;
        kind: "cipher" | "credential" | "signer" | "tunnel" | "verifier";
        name: string;
        savedAt: string | null;
        savedBy: string | null;
        source: "code" | "database";
      }[];
    };
  };
  "GET /references": { input: { path: string; }; output: { references: ListedReference[]; }; };
  "GET /roles": { input: undefined; output: RolesView; };
  "GET /secrets/:project/:environment": {
    input: undefined;
    output: {
      keys: SecretKey[];
      loosenable: boolean;
      parents: string[];
      permissions: WirePermissions[];
      personal: null | { fallback: boolean; of: string; };
      protected: boolean;
      rotateAfterDays: number | null;
      unprotectable: boolean;
    };
  };
  "GET /secrets/:project/:environment/:key/versions": { input: { before?: string; }; output: { archived: boolean; key: string; more: boolean; versions: SecretVersion[]; }; };
  "GET /sessions": { input: undefined; output: { more: boolean; sessions: SessionRow[]; }; };
  "GET /settings": { input: undefined; output: SettingsView; };
  "GET /workloads/lookup": { input: { github?: string; gitlab?: string; gitlabUrl?: string; }; output: WorkloadIds; };
  "GET /workloads/repositories": {
    input: undefined;
    output: { app: null; } | {
      app: { installUrl: string; name: string; };
      installations: string[];
      repositories: { github: string; ownerId: string; private: boolean; repositoryId: string; }[];
      truncated: boolean;
    };
  };
  "PATCH /access/:member": { input: WireRole; output: { changes: WireChanges; }; };
  "PATCH /folders/:folder": { input: WireName; output: { folder: string; moved: string[]; }; };
  "PATCH /folders/:project/:environment/:folder": { input: WireName; output: WithOp<{ folder: string; moved: string[]; }>; };
  "PATCH /passkeys/:id": { input: WireName; output: { id: string; name: string; }; };
  "PATCH /projects/:project": {
    input: { archived?: boolean; folder?: string | null; name?: string; slug?: string; };
    output: { project: { archivedAt: string | null; folder: string | null; name: string; slug: string; }; };
  };
  "PATCH /projects/:project/:environment": {
    input: { archived?: boolean; name?: string; protected?: boolean; slug?: string; };
    output: { environment: EnvironmentView; };
  };
  "PATCH /projects/:project/:environment/dismissals": {
    input: { [key: string]: null | true; };
    output: WithOp<{ keys: { [key: string]: "dismissed" | "restored" | "unchanged"; }; }>;
  };
  "PATCH /secrets/:project/:environment": {
    input: {
      [key: string]: string | null | { generated: Generation; replaces?: string | null; sensitivity?: "secret" | "sensitive"; value: string; } | { ref: string; } | { replaces?: string | null; sensitivity: WireSensitivity; value: string; } | { sensitivity: WireSensitivity; };
    };
    output: DryRunResult | SetResult;
  };
  "PATCH /secrets/:project/:environment/:key": { input: { archived?: boolean; folder?: string | null; inherit?: boolean; key?: string; }; output: InheritResult; };
  "POST /approvals/:id": { input: { approve: boolean; basis?: string | null; digest: string; value?: string; }; output: Decision; };
  "POST /auth/challenge": { input: { act: "add" | "confirm"; }; output: { challenge: string; origin: string; rpId: string; userName: string; }; };
  "POST /auth/confirm": {
    input: {
      touch: {
        authenticatorData: string;
        challenge: string;
        clientData: string;
        credential: string;
        origin: string;
        signature: string;
      };
    };
    output: { confirmedAt: string; };
  };
  "POST /device-logins/:code": { input: { approve: boolean; }; output: { decided: true; }; };
  "POST /freezes": { input: { reason: string; target: string; }; output: Frozen; };
  "POST /handles": { input: { expiresInMinutes?: number; label: string; paths: string[]; }; output: IssuedToken; };
  "POST /members/:member/bindings": {
    input: {
      claims: WireUnknownMap;
      issuer?: string | null;
      jwks?: WireJwks;
      label?: string | null;
      policy?: WireUnknownMap;
      profile: string;
      replaces?: string[];
      scope?: WireValues;
    };
    output: { binding: BindingMade; replaced: string[]; } | BindingPlan;
  };
  "POST /members/:member/bindings/:id/enrollments": {
    input: { expiresAt?: string; expiresInSeconds?: number; };
    output: {
      code: string;
      createdAt: string;
      expiresAt: string;
      hint: string;
      id: string;
      scope: {
        environmentId: string | null;
        permissions?: { normal: WirePermissions[]; protected: WirePermissions[]; };
        projectId: string | null;
        reads?: "*" | string[];
        role: string;
        sensitive?: boolean;
      }[];
    };
  };
  "POST /members/:member/bindings/:id/enrollments/:enrollment/promote": { input: { [key: string]: never; }; output: { promoted: string; promotedAt: string; superseded: string[]; }; };
  "POST /members/:member/bindings/keys": { input: { issuer: string; jwks: WireJwks; }; output: { bindings: BindingMade[]; replaced: string[]; } | KeysPlan; };
  "POST /members/:member/tokens": {
    input: { expiresInDays?: number; expiresInMinutes?: number; label?: string | null; scope?: WireValues; };
    output: IssuedToken | TokenPlan;
  };
  "POST /members/:member/tokens/:id/approve": { input: undefined; output: never; };
  "POST /oauth/authorizations": { input: { approve: boolean; request: WireClientId; scopes?: string[]; }; output: { redirect: string; }; };
  "POST /passkeys": {
    input: {
      passkey: {
        algorithm: -257 | -7 | -8;
        authenticatorData: string;
        challenge: string;
        clientData: string;
        credential: string;
        name: string;
        origin: string;
        publicKey: string;
      };
    };
    output: { createdAt: string; id: string; name: string; };
  };
  "POST /reveals": {
    input: { keys?: string[]; path: string; };
    output: WithOp<{
      secrets: WireValues;
      sensitive: string[];
      useOnly: string[];
      values: WireValues;
      version: string | null;
      versions: { [key: string]: number; };
    }>;
  };
  "POST /secrets/:project/:environment/:key/prune": { input: { minVersion: number; }; output: WithOp<{ currentVersion: number; key: string; minVersion: number; }>; };
  "POST /secrets/:project/:environment/:key/restore": { input: { version: number; }; output: WithOp<{ key: string; sensitivity: WireSensitivity; version: number; }>; };
  "PUT /instance-roles/:role": { input: RoleDefinition; output: WireImpact; };
  "PUT /members/:member": {
    input: { access?: WireRole; createOnly?: true; role?: WireRole2; scope?: WireScope; };
    output: {
      changes?: WireChanges;
      created: boolean;
      instanceRole: WireRole2;
      member: string;
      scope: Scope;
    };
  };
  "PUT /projects/:project": {
    input: { name?: string; };
    output: { created: boolean; project: { archivedAt: string | null; name: string; slug: string; }; };
  };
  "PUT /projects/:project/:environment": {
    input: { from?: string; inherit?: boolean; name?: string; references?: boolean; };
    output: {
      created: boolean;
      environment: EnvironmentView;
      forked: null | {
        copied: string[];
        from: string;
        inherits: boolean;
        keys: number;
        references: number;
      };
    };
  };
  "PUT /proxy/:name": {
    input: { definition: WireDefinition; digest: string; };
    output: { digest: string; name: string; routeDigest: string; savedAt: string; };
  };
  "PUT /roles/:role": { input: RoleDefinition; output: WireImpact; };
  "PUT /settings": { input: { serviceAccounts: WireScope; }; output: SettingsView; };
};

export type AccessValue = string | null | { role: string; until: string | null; was?: null | { role: string; until: string | null; }; };

export type ApprovalView = {
  asks: null | { value: { label: string; note: string; }; };
  basis: string | null;
  client: { host: string | null; name: string; registration: "cimd" | "dcr"; };
  createdAt: string;
  details: Detail[];
  digest: string;
  expiresAt: string;
  id: string;
  kind: "change" | "reveal";
  outcome: null | Outcome;
  ready: boolean;
  reveals: boolean;
  status: WireStatus;
  summary: string;
  tool: string;
};

export type AuditEntryView = WithOp<{
  action: string;
  actorId: string;
  actorType: "service" | "system" | "user";
  author: "app" | "vault";
  decision: "allow" | "deny";
  detail: boolean;
  environment: string | null;
  key: string | null;
  metadata: WireUnknownMap;
  occurredAt: string;
  project: string | null;
  proof: "failed" | "proven" | "unproven";
  reason: string | null;
  relatedSeq: number | null;
  requestId: string | null;
  run: null | { claims: { [key: string]: string | number; }; exchangeSeq: number; };
  secrets: null | { key: string | null; version: number | null; }[];
  seq: number;
  subject: string | null;
  token: null | { id: string; label: string; };
  version: number | null;
}>;

export type AuthInfo = {
  access: null | { assertion: boolean; };
  signin: null | {
    note: string | null;
    providers: { brand: "github" | "google" | "microsoft" | "oidc"; id: string; label: string; }[];
    title: string;
  };
};

export type PendingPasskeyInfo = {
  pending: null | {
    challenge: string;
    next: string;
    origin: string;
    provider: string;
    rpId: string;
    step: "assert" | "enroll";
    userName: string;
  };
};

export type AuthorizationView = {
  client: { host: string | null; id: string; name: string; registration: "cimd" | "dcr"; };
  connections: WireConnections[][];
  days: number;
  loopbackOnly: boolean;
  redirectHost: string;
  scopes: WireConnections[];
  status: "ready";
} | { message: string; redirect: string; status: "refused"; } | { message: string; status: "invalid"; };

export type BindingPlan = {
  claims: BindingClaims;
  issuer: string;
  jwksUri: string;
  keys: null | KeySummary[];
  policy: WirePolicy;
  profile: WireProfile;
  replaces: { id: string; why: "asked" | "keys_moved"; }[];
  scope: WireValues;
  withheld: string[];
};

export type BindingView = {
  claims: BindingClaims;
  createdAt: string;
  createdBy: string;
  id: string;
  issuer: string;
  jwksUri: string;
  keys: null | KeySummary[];
  label: string | null;
  lastUsedAt: string | null;
  policy: WirePolicy;
  profile: WireProfile;
  scope: null | WireValues;
};

export type ConnectedApp = {
  createdAt: string;
  expiresAt: string;
  host: string | null;
  id: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  name: string;
  registration: "cimd" | "dcr";
  scopes: WireConnections[];
};

export type Decision = { outcome: Outcome; shown: Detail[]; status: WireStatus; };

export type Deletion = {
  environments: string[];
  grants: { member: string; place: string; role: string; }[];
  keys: number;
  path: string;
  references: { holder: string; source: string; }[];
  stranded: string[];
  tombstone: string;
  versions: number;
};

export type DeletionResult = { deletion: Deletion; dryRun: boolean; };

export type DismissedKey = {
  dismissedAt: string;
  dismissedBy: string;
  folder: string | null;
  in: string[];
  key: string;
};

export type DryRunOutcome = "added" | "archived" | "changed" | "unchanged";

export type DryRunResult = { dryRun: true; keys: { [key: string]: DryRunOutcome; }; };

export type EnvironmentView = { archivedAt: string | null; name: string; protected: boolean; slug: string; };

export type IdentityRow = {
  createdAt: string;
  email: string | null;
  id: string;
  lastSignInAt: string | null;
  provider: string;
};

export type ImpactLine = {
  change: "narrows" | "widens";
  environments: number;
  examples: string[];
  people: number;
  permission: WirePermissions;
  projects: number;
  protected: boolean;
  services: number;
};

export type InheritResult = WithOp<{ archived?: boolean; folder?: string | null; inherit?: boolean; key: string; }>;

export type KeysPlan = {
  issuer: string;
  jwksUri: string;
  keys: KeySummary[];
  replaces: string[];
  withheld: string[];
};

export type ListedReference = {
  canBreak: boolean;
  createdAt: string | null;
  createdBy: string | null;
  endedAt: null;
  endedBy: null;
  holder: string;
  holderArchived: boolean;
  id: string;
  readers: null | string[];
  source: string;
  state: WireState;
  version: number | null;
};

export type Me = {
  canReadAudit: boolean;
  credentialExpiresAt: string | null;
  environments: { environment: string; permissions: WirePermissions[]; project: string; }[];
  features: { mcp: string | null; workloads: boolean; };
  instanceRole: WireRole2;
  passkeys: null | { confirmedAt: string | null; enrolled: boolean; policy: "off" | "optional" | "required"; };
  personalToken: null | { expiresAt: string; id: string; label: string; scope: WireValues; };
  principal: { id: string; type: "service" | "user"; };
  registered: boolean;
  runsInstance: boolean;
  scope: Scope;
  serviceSetup: null | Scope;
  setsUpServices: boolean;
  tampered: boolean;
};

export type Member = {
  declared: boolean;
  grants: MemberGrant[];
  instanceRole: WireRole2;
  managed: boolean;
  member: string;
  passkeyCount?: number;
  principalId: string;
  principalType: "service" | "user";
  reachesByRole: boolean;
  scope: null | Scope;
  tampered: boolean;
};

export type MemberAccess = {
  grants: MemberGrant[];
  instanceRole: WireRole2;
  managed: boolean;
  member: string;
  pathVisible?: boolean;
  principalId: string;
  principalType: "service" | "user";
  scope: null | Scope;
  status: WireStatus2;
};

export type MissingKey = { folder: string | null; in: string[]; key: string; };

export type OffboardingReport = {
  apps: null | ConnectedApp[];
  declared: boolean;
  exposed: {
    at: string;
    environment: string;
    how: "read" | "wrote";
    key: string;
    project: string;
    version: number;
  }[];
  instanceRole: WireRole2;
  issuedTokens: null | {
    expiresAt: string;
    hint: string;
    id: string;
    label: string | null;
    lastUsedAt: string | null;
    scope: null | WireValues;
    service: string;
  }[];
  live: WaysIn;
  passkeyCount?: number;
  personal: { of: string; project: string; slug: string; }[];
  personalTokens: null | TokenRow[];
  principalId: string;
  principalType: "service" | "user";
  references: null | {
    createdAt: string;
    createdBy: string;
    endedAt: null;
    endedBy: null;
    holder: string;
    id: string;
    source: string;
    state: WireState;
    version: number | null;
  }[];
  removedAt: string | null;
  removedBy: string | null;
  rotated: number;
  scope: Scope;
  status: WireStatus2;
  totals: { issuedTokens: number | null; personalTokens: number | null; references: number | null; };
};

export type PersonalConfig = {
  archived: boolean;
  createdAt: string;
  keys: string[];
  of: string;
  owner: string;
  slug: string;
};

export type ProjectSummary = {
  archivedAt: string | null;
  environments: {
    accessible: boolean;
    details: null | { archivedAt: string | null; secretCount: number | null; };
    name: string;
    parent: string | null;
    personal: boolean;
    protected: boolean;
    slug: string;
    unprotectable: boolean;
  }[];
  folder: string | null;
  name: string;
  permissions: WirePermissions[];
  secretCount: number | null;
  slug: string;
};

export type ReferenceView = {
  createdAt: string | null;
  createdBy: string | null;
  endedAt: null;
  endedBy: null;
  holder: string;
  id: string;
  source: string;
  state: WireState;
  version: number | null;
};

export type RemovedMember = { principalId: string; principalType: "service" | "user"; toRotate: number; };

export type RoleImpact = { impact: ImpactLine[]; revision: string; sentence: string; };

export type RoleView = {
  assignableToEnvironment: boolean;
  builtin: boolean;
  default: null | RoleDefinition;
  description: string;
  edited: boolean;
  fixed: boolean;
  grants: number;
  id: string;
  name: string;
  permissions: WirePermissions[];
  protected: WirePermissions[];
};

export type RolesView = { editable: boolean; instanceRoles: RoleView[]; roles: RoleView[]; };

export type SecretKey = {
  archived: boolean;
  folder: string | null;
  generated: null | Generation;
  key: string;
  parent: null | {
    changed: boolean;
    from: string;
    held: boolean;
    reset: boolean;
    state: "inherited" | "overridden" | "removed";
  };
  readable: boolean;
  reference: null | {
    canOpenSource: boolean;
    createdAt: string | null;
    createdBy: string | null;
    endedAt: null;
    endedBy: null;
    holder: string;
    id: string;
    source: string;
    sourceId: string;
    state: WireState;
    version: number | null;
  };
  secret: string | null;
  sensitivity: "plain" | "secret" | "sensitive" | null;
  updatedAt: string | null;
  updatedBy: string | null;
  value: string | null;
  version: number | null;
  versionId: string | null;
};

export type SecretVersion = {
  createdAt: string;
  createdBy: string;
  current: boolean;
  kek: string;
  plain: boolean;
  recipe: string | null;
  sensitivity: WireSensitivity;
  version: number;
};

export type SessionRow = {
  confirmedAt: string | null;
  createdAt: string;
  current: boolean;
  expiresAt: string;
  hint: string;
  id: string;
  kind: "browser" | "cli";
  label: string | null;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  provider: string | null;
};

export type SetResult = WithOp<{
  keys: { [key: string]: { archived: true; } | { reference: string; } | { sensitivity: WireSensitivity; version: number; }; };
}>;

export type SettingsView = { serviceAccounts: Scope; };

export type TokenPlan = { scope: WireValues; withheld?: string[]; };

export type TokenRow = {
  createdAt: string;
  createdBy: string;
  expiresAt: string;
  hint: string;
  id: string;
  label: string | null;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  scope: null | WireValues;
  session?: { bindingId: string | null; };
};

export type WorkloadIds = { github: string; ownerId: string; repositoryId: string; } | { github: string; ownerId: string; } | { gitlab: string; namespaceId: string; projectId: string; };

type BindingClaims = { [key: string]: string | string[] | { prefix: string; }; };

type BindingMade = { id: string; scope: WireValues; };

type Detail = {
  kind?: "mono" | "time";
  label: string;
  note?: string;
  value: string;
  warn?: true;
};

type Filter = "all" | { except: string[]; } | { only: string[]; };

type Frozen = { frozenAt: string | null; target: string; };

type Generation = { pair?: { private: string; public: string; }; recipe: string; };

type IssuedToken = {
  expiresAt: string;
  id: string;
  scope: WireValues;
  token: string;
  withheld?: string[];
};

type KeySummary = { alg: "ES256" | "RS256"; kid: string | null; thumbprint: string; };

type MemberGrant = {
  environment: string | null;
  expiresAt: string | null;
  id: string;
  permissions: WirePermissions[];
  project: string;
  role: string;
  roleName: string;
};

type Outcome = { error?: string; result?: WireUnknownMap; text: string; };

type RoleDefinition = { description: string; name: string; permissions: WirePermissions[]; protected: WirePermissions[]; };

type Scope = { environments: Filter; projects: Filter; };

type WaysIn = {
  apps: number;
  grants: number;
  identities: number;
  sessions: number;
  tokens: number;
};

type WireChanges = { [key: string]: "created" | "revoked" | "unchanged" | "updated"; };

type WireClientId = {
  client_id?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  redirect_uri?: string;
  resource?: string;
  response_type?: string;
  scope?: string;
  state?: string;
};

type WireConnections = "manage-access" | "read" | "reveal" | "write";

type WireDefinition = {
  cipher: {
    hkdf?: boolean;
    key: string;
    keyEncoding: WireKeyEncoding;
    kind: "aes-gcm";
    limit?: WireLimit;
    maxBytes?: number;
  };
  kind: "cipher";
  name: string;
} | { hosts?: string[]; key: string; kind: "tunnel"; name: string; } | {
  inject: {
    accessKeyId: string;
    kind: "sigv4";
    region: string;
    secretAccessKey: string;
    service: string;
    sessionToken?: string;
  } | { kind: "basic"; password: string; user: string; } | { kind: "form" | "json" | "query"; name: string; template: string; } | { kind: "header"; name: string; template: string; } | { kind: "path"; template: string; };
  kind: "credential";
  limit?: WireLimit;
  methods?: string[];
  name: string;
  paths?: string[];
  placeholder?: { claims: string[]; kind: "jwt"; } | { kind: "prefix"; prefix: string; };
  rules?: { methods: "*" | string[]; path: string; verdict: "allow" | "deny"; }[];
  upstream: string | WireValues;
} | { kind: "signer"; name: string; signer: WireEncoding | { key: string; kind: "private-key"; limit?: WireLimit; }; } | { kind: "verifier"; name: string; verifier: WireEncoding; };

type WireEncoding = {
  encoding: WireKeyEncoding;
  hash?: "sha256" | "sha512";
  hkdf?: boolean;
  key: string;
  keyEncoding?: WireKeyEncoding;
  kind: "hmac";
  limit?: WireLimit;
  maxBytes?: number;
  multiVersion?: boolean;
  prefix?: string;
};

type WireImpact = RoleImpact | {
  role: null | {
    assignableToEnvironment: boolean;
    builtin: boolean;
    default: null | RoleDefinition;
    description: string;
    edited: boolean;
    fixed: boolean;
    grants: number | null;
    id: string;
    name: string;
    permissions: WirePermissions[];
    protected: WirePermissions[];
  };
};

type WireJwks = { [key: string]: unknown; keys: WireUnknownMap[]; };

type WireKek = { id: string; provider: string; };

type WireKeyEncoding = "base64" | "base64url" | "hex";

type WireLimit = { perDay?: number; perMinute?: number; };

type WireName = { name: string; };

type WirePath = { path?: string; };

type WirePermissions = "audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write";

type WirePolicy = null | {
  approve?: true;
  audience?: string;
  keyAudience?: true;
  mintedBy?: string;
  onContention?: "alert";
  overlapMinutes?: number;
  reads?: { [key: string]: "*" | string[]; };
  repeats?: true;
  replicas?: number;
  sessionDays?: number;
  sessionHours?: number;
  sources?: string[];
  tokenMinutes?: number;
  unsignedUploads?: true;
};

type WireProfile = "aws" | "azure" | "cloudflare" | "custom" | "enrollment" | "fly" | "gcp" | "github" | "github-reusable" | "github-reusable-organization" | "gitlab" | "kubernetes" | "vercel";

type WireRemaining = { remaining: number; };

type WireRevoked = { revoked: true; };

type WireRole = { [key: string]: AccessValue; };

type WireRole2 = "admin" | "auditor" | "developer" | "member" | "owner";

type WireScope = { environments?: Filter; projects?: Filter; };

type WireSensitivity = "plain" | "secret" | "sensitive";

type WireState = "broken" | "live" | "source_archived" | "source_deleted" | "source_empty" | "source_is_reference";

type WireStatus = "approved" | "cancelled" | "denied" | "expired" | "failed" | "pending";

type WireStatus2 = "active" | "removed" | "tampered";

type WireUnknownMap = { [key: string]: unknown; };

type WireValues = { [key: string]: string; };

type WithOp<T> = { operationId: string | null } & T;
