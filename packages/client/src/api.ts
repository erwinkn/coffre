// Generated from the route table in packages/server/src/api/routes.ts by
// `pnpm --filter @coffre/client generate`. Do not edit: a test fails when it
// is out of date.

/** Every route, by `METHOD /path`: what a caller sends (the body, or the query of a GET) and gets back. */
export type Api = {
  "GET /audit": {
    input: {
      path?: string;
      actor?: string;
      decision?: "allow" | "deny";
      detail?: "1" | "true";
      before?: unknown;
      limit?: unknown;
    };
    output: {
      entries: AuditEntryView[];
      more: boolean;
      next: number | null;
      hidden?: {
        action: string;
        count: number;
      }[];
      head: null | {
        size: number;
        signedAt: string;
      };
      holes: null | {
        above: number | null;
        below: number | null;
        kept: number;
        aging: number;
      }[];
    };
  };
  "POST /reveals": {
    input: {
      path: string;
      keys?: string[];
    };
    output: {
      operationId: string | null;
      values: WireValues;
      versions: {
        [key: string]: number;
      };
      secrets: WireValues;
      sensitive: string[];
      useOnly: string[];
      version: string | null;
    };
  };
  "PATCH /secrets/:project/:environment": {
    input: {
      [key: string]: string | null | {
        value: string;
        generated: Generation;
        replaces?: string | null;
        sensitivity?: "secret" | "sensitive";
      } | {
        value: string;
        sensitivity: "plain" | "secret" | "sensitive";
        replaces?: string | null;
      } | {
        ref: string;
      } | {
        sensitivity: "plain" | "secret" | "sensitive";
      };
    };
    output: DryRunResult | SetResult;
  };
  "PATCH /secrets/:project/:environment/:key": {
    input: {
      key?: string;
      archived?: boolean;
      folder?: string | null;
      inherit?: boolean;
    };
    output: InheritResult;
  };
  "POST /secrets/:project/:environment/:key/restore": {
    input: {
      version: number;
    };
    output: {
      operationId: string | null;
      key: string;
      version: number;
      sensitivity: "plain" | "secret" | "sensitive";
    };
  };
  "PATCH /folders/:project/:environment/:folder": {
    input: WireName;
    output: {
      operationId: string | null;
      folder: string;
      moved: string[];
    };
  };
  "DELETE /folders/:project/:environment/:folder": {
    input: undefined;
    output: {
      operationId: string | null;
      folder: null;
      moved: string[];
    };
  };
  "PATCH /projects/:project/:environment/dismissals": {
    input: {
      [key: string]: null | true;
    };
    output: {
      operationId: string | null;
      keys: {
        [key: string]: "dismissed" | "restored" | "unchanged";
      };
    };
  };
  "DELETE /secrets/:project/:environment/:key/reference": {
    input: undefined;
    output: {
      operationId: string | null;
      reference: {
        holder: string;
        source: string;
        state: "broken";
      };
    };
  };
  "GET /secrets/:project/:environment": {
    input: undefined;
    output: {
      permissions: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
      keys: SecretKey[];
      parents: string[];
      personal: null | {
        of: string;
        fallback: boolean;
      };
      protected: boolean;
      unprotectable: boolean;
      loosenable: boolean;
      rotateAfterDays: number | null;
    };
  };
  "GET /secrets/:project/:environment/:key/versions": {
    input: {
      before?: string;
    };
    output: {
      key: string;
      archived: boolean;
      versions: SecretVersion[];
      more: boolean;
    };
  };
  "GET /references": {
    input: {
      path: string;
    };
    output: {
      references: ListedReference[];
    };
  };
  "GET /projects/:project/:environment/missing": {
    input: undefined;
    output: {
      missing: MissingKey[];
      dismissed: DismissedKey[];
    };
  };
  "GET /projects/:project/:environment/version": {
    input: undefined;
    output: {
      version: string;
    };
  };
  "GET /members/:member/bindings": {
    input: undefined;
    output: {
      bindings: BindingView[];
      useOnly: boolean;
    };
  };
  "POST /members/:member/bindings": {
    input: {
      profile: string;
      claims: WireUnknownMap;
      issuer?: string | null;
      scope?: WireValues;
      label?: string | null;
      replaces?: string[];
      jwks?: WireJwks;
      policy?: WireUnknownMap;
    };
    output: {
      binding: BindingMade;
      replaced: string[];
    } | BindingPlan;
  };
  "POST /members/:member/bindings/keys": {
    input: {
      issuer: string;
      jwks: WireJwks;
    };
    output: KeysPlan | {
      bindings: BindingMade[];
      replaced: string[];
    };
  };
  "DELETE /members/:member/bindings/:id": {
    input: undefined;
    output: {
      unbound: true;
    };
  };
  "GET /members/:member/tokens": {
    input: undefined;
    output: {
      tokens: TokenRow[];
    };
  };
  "POST /members/:member/tokens": {
    input: {
      label?: string | null;
      expiresInDays?: number;
      expiresInMinutes?: number;
      scope?: WireValues;
    };
    output: IssuedToken | TokenPlan;
  };
  "DELETE /members/:member/tokens/:id": {
    input: undefined;
    output: WireRevoked;
  };
  "POST /handles": {
    input: {
      label: string;
      paths: string[];
      expiresInMinutes?: number;
    };
    output: IssuedToken;
  };
  "DELETE /handles/:id": {
    input: undefined;
    output: WireRevoked;
  };
  "DELETE /sessions/:id": {
    input: undefined;
    output: WireRevoked;
  };
  "GET /members": {
    input: WirePath;
    output: {
      members: Member[];
      removed: RemovedMember[];
    };
  };
  "GET /members/:member": {
    input: undefined;
    output: OffboardingReport;
  };
  "GET /members/:member/access": {
    input: undefined | WirePath;
    output: MemberAccess;
  };
  "PUT /members/:member": {
    input: {
      role?: "admin" | "auditor" | "developer" | "member" | "owner";
      scope?: WireScope;
      createOnly?: true;
      access?: WireAccess;
    };
    output: {
      member: string;
      instanceRole: "admin" | "auditor" | "developer" | "member" | "owner";
      scope: Scope;
      created: boolean;
      changes?: WireChanges;
    };
  };
  "DELETE /members/:member": {
    input: undefined;
    output: {
      revoked: WaysIn;
      report: null | OffboardingReport;
    };
  };
  "PATCH /access/:member": {
    input: WireAccess;
    output: {
      changes: WireChanges;
    };
  };
  "GET /freezes": {
    input: undefined;
    output: {
      freezes: {
        target: string;
        service: string | null;
        frozenAt: string;
      }[];
    };
  };
  "POST /freezes": {
    input: {
      target: string;
      reason: string;
    };
    output: Frozen;
  };
  "DELETE /freezes/:target": {
    input: undefined;
    output: Frozen;
  };
  "GET /me": {
    input: undefined;
    output: Me;
  };
  "GET /projects": {
    input: undefined;
    output: {
      projects: ProjectSummary[];
    };
  };
  "PUT /projects/:project": {
    input: {
      name?: string;
    };
    output: {
      project: {
        slug: string;
        name: string;
        archivedAt: string | null;
      };
      created: boolean;
    };
  };
  "PATCH /projects/:project": {
    input: {
      name?: string;
      slug?: string;
      archived?: boolean;
      folder?: string | null;
    };
    output: {
      project: {
        slug: string;
        name: string;
        archivedAt: string | null;
        folder: string | null;
      };
    };
  };
  "DELETE /projects/:project": {
    input: undefined;
    output: DeletionResult;
  };
  "PUT /projects/:project/:environment": {
    input: {
      name?: string;
      from?: string;
      references?: boolean;
      inherit?: boolean;
    };
    output: {
      environment: EnvironmentView;
      created: boolean;
      forked: null | {
        keys: number;
        references: number;
        copied: string[];
        from: string;
        inherits: boolean;
      };
    };
  };
  "PATCH /projects/:project/:environment": {
    input: {
      name?: string;
      slug?: string;
      archived?: boolean;
      protected?: boolean;
    };
    output: {
      environment: EnvironmentView;
    };
  };
  "DELETE /projects/:project/:environment": {
    input: undefined;
    output: DeletionResult;
  };
  "PATCH /folders/:folder": {
    input: WireName;
    output: {
      folder: string;
      moved: string[];
    };
  };
  "DELETE /folders/:folder": {
    input: undefined;
    output: {
      folder: null;
      moved: string[];
    };
  };
  "GET /workloads/lookup": {
    input: {
      github?: string;
      gitlab?: string;
      gitlabUrl?: string;
    };
    output: WorkloadIds;
  };
  "GET /sessions": {
    input: undefined;
    output: {
      sessions: SessionRow[];
      more: boolean;
    };
  };
  "GET /identities": {
    input: undefined;
    output: {
      identities: IdentityRow[];
      more: boolean;
    };
  };
  "DELETE /identities/:id": {
    input: undefined;
    output: {
      unlinked: true;
    };
  };
  "GET /device-logins/:code": {
    input: undefined;
    output: {
      request: null | {
        userCode: string;
        clientLabel: string | null;
        clientIp: string | null;
        createdAt: string;
        expiresAt: string;
      };
      sessionDays: number;
    };
  };
  "POST /device-logins/:code": {
    input: {
      approve: boolean;
    };
    output: {
      decided: true;
    };
  };
  "GET /oauth/authorizations": {
    input: WireClientId;
    output: AuthorizationView;
  };
  "POST /oauth/authorizations": {
    input: {
      request: WireClientId;
      approve: boolean;
      scopes?: string[];
    };
    output: {
      redirect: string;
    };
  };
  "GET /apps": {
    input: undefined;
    output: {
      apps: ConnectedApp[];
    };
  };
  "DELETE /apps/:id": {
    input: undefined;
    output: {
      disconnected: true;
    };
  };
  "GET /audit/keys": {
    input: undefined;
    output: {
      kek: WireKek;
      previous: WireKek[];
      checks: string[];
    };
  };
  "GET /approvals/:id": {
    input: undefined;
    output: {
      approval: ApprovalView;
    };
  };
  "POST /approvals/:id": {
    input: {
      approve: boolean;
      digest: string;
      basis?: string | null;
      value?: string;
    };
    output: Decision;
  };
  "PUT /settings": {
    input: {
      serviceAccounts: WireScope;
    };
    output: SettingsView;
  };
  "GET /settings": {
    input: undefined;
    output: SettingsView;
  };
  "GET /workloads/repositories": {
    input: undefined;
    output: {
      app: {
        name: string;
        installUrl: string;
      };
      installations: string[];
      repositories: {
        github: string;
        repositoryId: string;
        ownerId: string;
        private: boolean;
      }[];
      truncated: boolean;
    } | {
      app: null;
    };
  };
  "GET /personal/:project": {
    input: undefined;
    output: {
      configs: PersonalConfig[];
    };
  };
  "GET /roles": {
    input: undefined;
    output: RolesView;
  };
  "PUT /roles/:role": {
    input: RoleDefinition;
    output: WireImpact;
  };
  "DELETE /roles/:role": {
    input: undefined;
    output: WireImpact;
  };
  "PUT /instance-roles/:role": {
    input: RoleDefinition;
    output: WireImpact;
  };
  "DELETE /instance-roles/:role": {
    input: undefined;
    output: WireImpact;
  };
  "GET /members/:member/bindings/:id/enrollments": {
    input: undefined;
    output: {
      enrollments: {
        createdAt: string;
        expiresAt: string;
        supersededAt: string | null;
        id: string;
        hint: string;
        createdBy: string;
        activeSessions: number;
      }[];
    };
  };
  "POST /members/:member/bindings/:id/enrollments": {
    input: {
      expiresInSeconds?: number;
      expiresAt?: string;
    };
    output: {
      id: string;
      code: string;
      hint: string;
      scope: {
        projectId: string | null;
        environmentId: string | null;
        role: string;
        permissions?: {
          normal: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
          protected: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
        };
        sensitive?: boolean;
        reads?: "*" | string[];
      }[];
      createdAt: string;
      expiresAt: string;
    };
  };
  "POST /members/:member/bindings/:id/enrollments/:enrollment/promote": {
    input: {
      [key: string]: never;
    };
    output: {
      promoted: string;
      superseded: string[];
      promotedAt: string;
    };
  };
  "POST /members/:member/tokens/:id/approve": {
    input: undefined;
    output: never;
  };
  "PUT /proxy/:name": {
    input: {
      digest: string;
      definition: WireDefinition;
    };
    output: {
      routeDigest: string;
      digest: string;
      name: string;
      savedAt: string;
    };
  };
  "DELETE /proxy/:name": {
    input: {
      digest: string;
    };
    output: {
      digest: string;
      name: string;
      savedAt: string;
    };
  };
  "GET /proxy": {
    input: undefined;
    output: {
      digest: string;
      routes: {
        name: string;
        kind: "cipher" | "credential" | "signer" | "tunnel" | "verifier";
        definition: WireDefinition;
        source: "code" | "database";
        digest: string | null;
        savedBy: string | null;
        savedAt: string | null;
      }[];
    };
  };
  "POST /auth/challenge": {
    input: {
      act: "add" | "confirm";
    };
    output: {
      rpId: string;
      origin: string;
      userName: string;
      challenge: string;
    };
  };
  "POST /auth/confirm": {
    input: {
      touch: {
        origin: string;
        challenge: string;
        credential: string;
        clientData: string;
        authenticatorData: string;
        signature: string;
      };
    };
    output: {
      confirmedAt: string;
    };
  };
  "GET /passkeys": {
    input: undefined;
    output: {
      passkeys: {
        createdAt: string;
        lastTouchedAt: string | null;
        id: string;
        name: string;
        algorithm: number;
      }[];
      resetNotice: null | {
        by: string;
        at: string;
      };
    };
  };
  "POST /passkeys": {
    input: {
      passkey: {
        origin: string;
        challenge: string;
        credential: string;
        clientData: string;
        authenticatorData: string;
        publicKey: string;
        algorithm: -257 | -7 | -8;
        name: string;
      };
    };
    output: {
      id: string;
      name: string;
      createdAt: string;
    };
  };
  "PATCH /passkeys/:id": {
    input: WireName;
    output: {
      id: string;
      name: string;
    };
  };
  "DELETE /passkeys/:id": {
    input: undefined;
    output: WireRemaining;
  };
  "DELETE /members/:member/passkeys": {
    input: undefined;
    output: WireRemaining;
  };
  "POST /secrets/:project/:environment/:key/prune": {
    input: {
      minVersion: number;
    };
    output: {
      operationId: string | null;
      key: string;
      minVersion: number;
      currentVersion: number;
    };
  };
};

export type AccessValue = string | null | {
  role: string;
  until: string | null;
  was?: null | {
    role: string;
    until: string | null;
  };
};

export type ApprovalView = {
  id: string;
  status: "approved" | "cancelled" | "denied" | "expired" | "failed" | "pending";
  client: {
    name: string;
    host: string | null;
    registration: "cimd" | "dcr";
  };
  tool: string;
  summary: string;
  details: Detail[];
  asks: null | {
    value: {
      label: string;
      note: string;
    };
  };
  kind: "change" | "reveal";
  reveals: boolean;
  digest: string;
  basis: string | null;
  ready: boolean;
  createdAt: string;
  expiresAt: string;
  outcome: null | Outcome;
};

export type AuditEntryView = {
  seq: number;
  author: "app" | "vault";
  occurredAt: string;
  actorType: "service" | "system" | "user";
  actorId: string;
  action: string;
  decision: "allow" | "deny";
  reason: string | null;
  detail: boolean;
  subject: string | null;
  project: string | null;
  environment: string | null;
  key: string | null;
  version: number | null;
  secrets: null | {
    key: string | null;
    version: number | null;
  }[];
  operationId: string | null;
  relatedSeq: number | null;
  requestId: string | null;
  run: null | {
    exchangeSeq: number;
    claims: {
      [key: string]: string | number;
    };
  };
  token: null | {
    id: string;
    label: string;
  };
  metadata: WireUnknownMap;
  proof: "failed" | "proven" | "unproven";
};

export type AuthInfo = {
  signin: null | {
    title: string;
    note: string | null;
    providers: {
      id: string;
      label: string;
      brand: "github" | "google" | "microsoft" | "oidc";
    }[];
  };
  access: null | {
    assertion: boolean;
  };
};

export type PendingPasskeyInfo = {
  pending: null | {
    challenge: string;
    next: string;
    step: "assert" | "enroll";
    rpId: string;
    origin: string;
    userName: string;
    provider: string;
  };
};

export type AuthorizationView = {
  status: "invalid";
  message: string;
} | {
  status: "refused";
  message: string;
  redirect: string;
} | {
  status: "ready";
  client: {
    id: string;
    name: string;
    host: string | null;
    registration: "cimd" | "dcr";
  };
  redirectHost: string;
  loopbackOnly: boolean;
  scopes: ("manage-access" | "read" | "reveal" | "write")[];
  connections: ("manage-access" | "read" | "reveal" | "write")[][];
  days: number;
};

export type BindingPlan = {
  profile: "aws" | "azure" | "cloudflare" | "custom" | "enrollment" | "fly" | "gcp" | "github" | "github-reusable" | "github-reusable-organization" | "gitlab" | "kubernetes" | "vercel";
  issuer: string;
  jwksUri: string;
  keys: null | KeySummary[];
  claims: BindingClaims;
  scope: WireValues;
  policy: WirePolicy;
  withheld: string[];
  replaces: {
    id: string;
    why: "asked" | "keys_moved";
  }[];
};

export type BindingView = {
  id: string;
  profile: "aws" | "azure" | "cloudflare" | "custom" | "enrollment" | "fly" | "gcp" | "github" | "github-reusable" | "github-reusable-organization" | "gitlab" | "kubernetes" | "vercel";
  issuer: string;
  jwksUri: string;
  keys: null | KeySummary[];
  claims: BindingClaims;
  scope: null | WireValues;
  policy: WirePolicy;
  label: string | null;
  createdAt: string;
  createdBy: string;
  lastUsedAt: string | null;
};

export type ConnectedApp = {
  id: string;
  name: string;
  host: string | null;
  registration: "cimd" | "dcr";
  scopes: ("manage-access" | "read" | "reveal" | "write")[];
  createdAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  expiresAt: string;
};

export type Decision = {
  status: "approved" | "cancelled" | "denied" | "expired" | "failed" | "pending";
  outcome: Outcome;
  shown: Detail[];
};

export type Deletion = {
  path: string;
  tombstone: string;
  environments: string[];
  keys: number;
  versions: number;
  grants: {
    member: string;
    place: string;
    role: string;
  }[];
  references: {
    holder: string;
    source: string;
  }[];
  stranded: string[];
};

export type DeletionResult = {
  dryRun: boolean;
  deletion: Deletion;
};

export type DismissedKey = {
  dismissedBy: string;
  dismissedAt: string;
  key: string;
  in: string[];
  folder: string | null;
};

export type DryRunOutcome = "added" | "archived" | "changed" | "unchanged";

export type DryRunResult = {
  dryRun: true;
  keys: {
    [key: string]: DryRunOutcome;
  };
};

export type EnvironmentView = {
  slug: string;
  name: string;
  archivedAt: string | null;
  protected: boolean;
};

export type IdentityRow = {
  id: string;
  provider: string;
  email: string | null;
  createdAt: string;
  lastSignInAt: string | null;
};

export type ImpactLine = {
  change: "narrows" | "widens";
  permission: "audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write";
  protected: boolean;
  people: number;
  services: number;
  environments: number;
  projects: number;
  examples: string[];
};

export type InheritResult = {
  inherit?: boolean;
  folder?: string | null;
  archived?: boolean;
  operationId: string | null;
  key: string;
};

export type KeysPlan = {
  issuer: string;
  jwksUri: string;
  keys: KeySummary[];
  replaces: string[];
  withheld: string[];
};

export type ListedReference = {
  readers: null | string[];
  canBreak: boolean;
  holderArchived: boolean;
  id: string;
  holder: string;
  source: string;
  state: "broken" | "live" | "source_archived" | "source_deleted" | "source_empty" | "source_is_reference";
  version: number | null;
  createdBy: string | null;
  createdAt: string | null;
  endedBy: null;
  endedAt: null;
};

export type Me = {
  principal: {
    type: "service" | "user";
    id: string;
  };
  registered: boolean;
  tampered: boolean;
  instanceRole: "admin" | "auditor" | "developer" | "member" | "owner";
  scope: Scope;
  runsInstance: boolean;
  canReadAudit: boolean;
  setsUpServices: boolean;
  serviceSetup: null | Scope;
  features: {
    mcp: string | null;
    workloads: boolean;
  };
  personalToken: null | {
    id: string;
    label: string;
    expiresAt: string;
    scope: WireValues;
  };
  credentialExpiresAt: string | null;
  environments: {
    project: string;
    environment: string;
    permissions: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
  }[];
  passkeys: null | {
    policy: "off" | "optional" | "required";
    enrolled: boolean;
    confirmedAt: string | null;
  };
};

export type Member = {
  passkeyCount?: number;
  member: string;
  principalType: "service" | "user";
  principalId: string;
  instanceRole: "admin" | "auditor" | "developer" | "member" | "owner";
  scope: null | Scope;
  reachesByRole: boolean;
  managed: boolean;
  tampered: boolean;
  declared: boolean;
  grants: MemberGrant[];
};

export type MemberAccess = {
  member: string;
  principalType: "service" | "user";
  principalId: string;
  status: "active" | "removed" | "tampered";
  instanceRole: "admin" | "auditor" | "developer" | "member" | "owner";
  scope: null | Scope;
  pathVisible?: boolean;
  managed: boolean;
  grants: MemberGrant[];
};

export type MissingKey = {
  key: string;
  in: string[];
  folder: string | null;
};

export type OffboardingReport = {
  passkeyCount?: number;
  principalType: "service" | "user";
  principalId: string;
  status: "active" | "removed" | "tampered";
  instanceRole: "admin" | "auditor" | "developer" | "member" | "owner";
  scope: Scope;
  declared: boolean;
  removedAt: string | null;
  removedBy: string | null;
  live: WaysIn;
  exposed: {
    project: string;
    environment: string;
    key: string;
    version: number;
    how: "read" | "wrote";
    at: string;
  }[];
  rotated: number;
  issuedTokens: null | {
    id: string;
    service: string;
    label: string | null;
    hint: string;
    expiresAt: string;
    lastUsedAt: string | null;
    scope: null | WireValues;
  }[];
  apps: null | ConnectedApp[];
  personalTokens: null | TokenRow[];
  references: null | {
    id: string;
    version: number | null;
    source: string;
    state: "broken" | "live" | "source_archived" | "source_deleted" | "source_empty" | "source_is_reference";
    holder: string;
    endedBy: null;
    endedAt: null;
    createdBy: string;
    createdAt: string;
  }[];
  totals: {
    issuedTokens: number | null;
    personalTokens: number | null;
    references: number | null;
  };
  personal: {
    project: string;
    of: string;
    slug: string;
  }[];
};

export type PersonalConfig = {
  of: string;
  owner: string;
  slug: string;
  keys: string[];
  archived: boolean;
  createdAt: string;
};

export type ProjectSummary = {
  slug: string;
  name: string;
  archivedAt: string | null;
  folder: string | null;
  permissions: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
  environments: {
    slug: string;
    name: string;
    accessible: boolean;
    parent: string | null;
    protected: boolean;
    unprotectable: boolean;
    personal: boolean;
    details: null | {
      archivedAt: string | null;
      secretCount: number | null;
    };
  }[];
  secretCount: number | null;
};

export type ReferenceView = {
  id: string;
  holder: string;
  source: string;
  state: "broken" | "live" | "source_archived" | "source_deleted" | "source_empty" | "source_is_reference";
  version: number | null;
  createdBy: string | null;
  createdAt: string | null;
  endedBy: null;
  endedAt: null;
};

export type RemovedMember = {
  principalType: "service" | "user";
  principalId: string;
  toRotate: number;
};

export type RoleImpact = {
  impact: ImpactLine[];
  sentence: string;
  revision: string;
};

export type RoleView = {
  name: string;
  description: string;
  permissions: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
  protected: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
  id: string;
  builtin: boolean;
  edited: boolean;
  fixed: boolean;
  default: null | RoleDefinition;
  assignableToEnvironment: boolean;
  grants: number;
};

export type RolesView = {
  roles: RoleView[];
  instanceRoles: RoleView[];
  editable: boolean;
};

export type SecretKey = {
  key: string;
  reference: null | {
    id: string;
    holder: string;
    source: string;
    state: "broken" | "live" | "source_archived" | "source_deleted" | "source_empty" | "source_is_reference";
    version: number | null;
    createdBy: string | null;
    createdAt: string | null;
    endedBy: null;
    endedAt: null;
    sourceId: string;
    canOpenSource: boolean;
  };
  folder: string | null;
  archived: boolean;
  version: number | null;
  versionId: string | null;
  secret: string | null;
  updatedAt: string | null;
  updatedBy: string | null;
  generated: null | Generation;
  value: string | null;
  sensitivity: "plain" | "secret" | "sensitive" | null;
  readable: boolean;
  parent: null | {
    from: string;
    state: "inherited" | "overridden" | "removed";
    changed: boolean;
    reset: boolean;
    held: boolean;
  };
};

export type SecretVersion = {
  version: number;
  createdAt: string;
  createdBy: string;
  current: boolean;
  kek: string;
  recipe: string | null;
  plain: boolean;
  sensitivity: "plain" | "secret" | "sensitive";
};

export type SessionRow = {
  id: string;
  kind: "browser" | "cli";
  label: string | null;
  hint: string;
  provider: string | null;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  confirmedAt: string | null;
  current: boolean;
};

export type SetResult = {
  operationId: string | null;
  keys: {
    [key: string]: {
      version: number;
      sensitivity: "plain" | "secret" | "sensitive";
    } | {
      archived: true;
    } | {
      reference: string;
    };
  };
};

export type SettingsView = {
  serviceAccounts: Scope;
};

export type TokenPlan = {
  scope: WireValues;
  withheld?: string[];
};

export type TokenRow = {
  id: string;
  label: string | null;
  hint: string;
  createdAt: string;
  createdBy: string;
  expiresAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  scope: null | WireValues;
  session?: {
    bindingId: string | null;
  };
};

export type WorkloadIds = {
  github: string;
  repositoryId: string;
  ownerId: string;
} | {
  github: string;
  ownerId: string;
} | {
  gitlab: string;
  projectId: string;
  namespaceId: string;
};

type BindingClaims = {
  [key: string]: string | string[] | {
    prefix: string;
  };
};

type BindingMade = {
  id: string;
  scope: WireValues;
};

type Detail = {
  label: string;
  value: string;
  kind?: "mono" | "time";
  note?: string;
  warn?: true;
};

type Filter = "all" | {
  only: string[];
} | {
  except: string[];
};

type Frozen = {
  target: string;
  frozenAt: string | null;
};

type Generation = {
  recipe: string;
  pair?: {
    private: string;
    public: string;
  };
};

type IssuedToken = {
  id: string;
  token: string;
  expiresAt: string;
  scope: WireValues;
  withheld?: string[];
};

type KeySummary = {
  kid: string | null;
  alg: "ES256" | "RS256";
  thumbprint: string;
};

type MemberGrant = {
  id: string;
  project: string;
  environment: string | null;
  role: string;
  roleName: string;
  permissions: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
  expiresAt: string | null;
};

type Outcome = {
  text: string;
  result?: WireUnknownMap;
  error?: string;
};

type RoleDefinition = {
  name: string;
  description: string;
  permissions: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
  protected: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
};

type Scope = {
  projects: Filter;
  environments: Filter;
};

type WaysIn = {
  grants: number;
  sessions: number;
  tokens: number;
  identities: number;
  apps: number;
};

type WireAccess = {
  [key: string]: AccessValue;
};

type WireChanges = {
  [key: string]: "created" | "revoked" | "unchanged" | "updated";
};

type WireClientId = {
  client_id?: string;
  redirect_uri?: string;
  response_type?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  state?: string;
  scope?: string;
  resource?: string;
};

type WireDefinition = {
  kind: "credential";
  name: string;
  upstream: string | WireValues;
  inject: {
    kind: "header";
    name: string;
    template: string;
  } | {
    kind: "form" | "json" | "query";
    name: string;
    template: string;
  } | {
    kind: "path";
    template: string;
  } | {
    kind: "basic";
    user: string;
    password: string;
  } | {
    kind: "sigv4";
    accessKeyId: string;
    secretAccessKey: string;
    region: string;
    service: string;
    sessionToken?: string;
  };
  placeholder?: {
    kind: "jwt";
    claims: string[];
  } | {
    kind: "prefix";
    prefix: string;
  };
  methods?: string[];
  paths?: string[];
  rules?: {
    verdict: "allow" | "deny";
    methods: "*" | string[];
    path: string;
  }[];
  limit?: WireLimit;
} | {
  kind: "tunnel";
  name: string;
  key: string;
  hosts?: string[];
} | {
  kind: "signer";
  name: string;
  signer: WireEncoding | {
    key: string;
    kind: "private-key";
    limit?: WireLimit;
  };
} | {
  kind: "verifier";
  name: string;
  verifier: WireEncoding;
} | {
  kind: "cipher";
  name: string;
  cipher: {
    keyEncoding: "base64" | "base64url" | "hex";
    key: string;
    kind: "aes-gcm";
    maxBytes?: number;
    hkdf?: boolean;
    limit?: WireLimit;
  };
};

type WireEncoding = {
  encoding: "base64" | "base64url" | "hex";
  key: string;
  kind: "hmac";
  keyEncoding?: "base64" | "base64url" | "hex";
  hash?: "sha256" | "sha512";
  prefix?: string;
  maxBytes?: number;
  hkdf?: boolean;
  multiVersion?: boolean;
  limit?: WireLimit;
};

type WireImpact = RoleImpact | {
  role: null | {
    fixed: boolean;
    name: string;
    description: string;
    permissions: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
    id: string;
    protected: ("audit.read" | "environment.manage" | "grant.manage" | "project.manage" | "secret.archive" | "secret.read" | "secret.use" | "secret.write")[];
    default: null | RoleDefinition;
    builtin: boolean;
    edited: boolean;
    assignableToEnvironment: boolean;
    grants: number | null;
  };
};

type WireJwks = {
  [key: string]: unknown;
  keys: WireUnknownMap[];
};

type WireKek = {
  provider: string;
  id: string;
};

type WireLimit = {
  perMinute?: number;
  perDay?: number;
};

type WireName = {
  name: string;
};

type WirePath = {
  path?: string;
};

type WirePolicy = null | {
  sources?: string[];
  audience?: string;
  keyAudience?: true;
  sessionHours?: number;
  replicas?: number;
  sessionDays?: number;
  overlapMinutes?: number;
  mintedBy?: string;
  approve?: true;
  onContention?: "alert";
  unsignedUploads?: true;
  repeats?: true;
  tokenMinutes?: number;
  reads?: {
    [key: string]: "*" | string[];
  };
};

type WireRemaining = {
  remaining: number;
};

type WireRevoked = {
  revoked: true;
};

type WireScope = {
  projects?: Filter;
  environments?: Filter;
};

type WireUnknownMap = {
  [key: string]: unknown;
};

type WireValues = {
  [key: string]: string;
};
