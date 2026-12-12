import type { Me } from '@coffre/client';
import { runsInstance, type Filter, type Scope } from '@coffre/core/access';
import type { Called } from '@coffre/core/vault';

import { placesWithSetup, type PlaceRow } from '../../db/queries/places.ts';
import { canAnywhere, permissionsAt, placeOf, projectsReached, seesProject, settingOf, setsUpAnywhere } from '../caller.ts';
import { mcpOf, resourceOf } from '../../mcp/oauth.ts';
import { route } from '../route.ts';
import { scopePaths } from './tokens.ts';

function scopeView(scope: Scope, known: readonly PlaceRow[]): Scope {
  const names = new Map(known.map((project) => [project.id, project.slug]));
  const named = (ids: readonly string[]) => ids.flatMap((id) => names.get(id) ?? []).sort();
  const projects: Filter = scope.projects === 'all' ? 'all' : 'only' in scope.projects ? { only: named(scope.projects.only) } : { except: named(scope.projects.except) };
  return { projects, environments: scope.environments };
}

function personalToken({ credential, holds }: Called, known: readonly PlaceRow[]): Me['personalToken'] {
  if (credential.kind !== 'personal' || holds.credentialScope == null) return null;
  const slugs = Object.fromEntries(known.flatMap((project) => [[project.id, project.slug], ...project.environments.map((environment) => [environment.id, environment.slug])]));
  return { id: credential.id, label: credential.label ?? '', expiresAt: credential.expiresAt, scope: scopePaths(holds.credentialScope, slugs) };
}

export const meRoutes = {
  ...route('GET /me', {
    run: async (ctx): Promise<Me> => {
      const who = await ctx.caller();
      const runs = runsInstance(who.holds);
      const person = who.principal.startsWith('user:');
      const read = await placesWithSetup(ctx.db, projectsReached(who), person && !runs && who.holds.credentialScope == null);
      const known = read.places;
      const setting = person ? settingOf(read.setting) : null;
      const environments: Me['environments'] = [];
      for (const project of known) {
        if (project.archived) continue;
        for (const environment of project.environments) {
          if (environment.archived) continue;
          const { parent } = environment;
          if (environment.owner !== null && (environment.owner !== who.principal || parent === null || parent.archived)) continue;
          const permissions = permissionsAt(who, placeOf(project, environment));
          if (permissions.length === 0) continue;
          environments.push({ project: project.slug, environment: environment.owner === null ? environment.slug : `${parent!.slug}@me`, permissions });
        }
      }
      const mcp = mcpOf(ctx.auth);
      return {
        principal: { type: person ? 'user' : 'service', id: who.principal.slice(who.principal.indexOf(':') + 1) },
        passkeys: who.passkeys ?? null,
        registered: true,
        tampered: false,
        instanceRole: who.holds.role,
        scope: scopeView(who.holds.scope, known),
        runsInstance: runs,
        canReadAudit: canAnywhere(who, 'audit.read'),
        setsUpServices: setsUpAnywhere(who, setting, read.roles, known),
        serviceSetup: setting === null ? null : scopeView(setting, runs ? known : known.filter((project) => seesProject(who, project))),
        features: { mcp: mcp === null ? null : resourceOf(mcp.publicUrl), workloads: ctx.auth.mode === 'signin' && ctx.auth.signin.workloads !== null },
        personalToken: personalToken(who, known),
        credentialExpiresAt: who.credential.expiresAt,
        environments,
      };
    },
  }),
};
