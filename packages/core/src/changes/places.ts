export type PlacesChanges = ProjectCreate | EnvironmentCreate | ProjectEdit | EnvironmentEdit | FolderRefile | PlaceDelete;

export type ProjectEdited = { id: string; slug: string; archivedAt: string | null; folder: string | null };
export type EnvironmentEdited = { id: string; slug: string; archivedAt: string | null; protected: boolean };

export type PlacesAnswers = {
  'project.create': { id: string };
  'environment.create': { id: string; slug: string; protected: boolean; forked?: Forked };
  'folder.refile': { moved: string[] };
  'project.delete': PlaceDeleted;
  'environment.delete': PlaceDeleted;
} & { [K in ProjectEdit['op']]: ProjectEdited } & { [K in EnvironmentEdit['op']]: EnvironmentEdited };

export type ProjectCreate = {
  op: 'project.create';
  project: string;
};

export type EnvironmentCreate = { op: 'environment.create'; project: string; environment: string } & (
  | { mine: false; parent: string | null; protected: boolean; copy?: EnvironmentCopy }
  | { mine: true }
);

export type EnvironmentCopy = { from: string; references: boolean };

export type Forked = { keys: number; references: number; copied: string[] };

export type ProjectEdit = { project: string } & (
  | { op: 'project.update'; slug: string }
  | { op: 'project.archive' }
  | { op: 'project.restore' }
  | { op: 'project.move'; folder: string | null }
);

export type EnvironmentEdit = { project: string; environment: string } & (
  | { op: 'environment.update'; slug: string }
  | { op: 'environment.archive' }
  | { op: 'environment.restore' }
  | { op: 'environment.protect' }
  | { op: 'environment.unprotect' }
  | { op: 'upstream.freeze'; upstream: string }
  | { op: 'upstream.thaw'; upstream: string }
);

export type FolderRefile = { op: 'folder.refile'; folder: string; to: string | null };

export type PlaceDelete =
  | { op: 'project.delete'; project: string }
  | { op: 'environment.delete'; project: string; environment: string; mine: boolean };

export type PlaceDeleted = {
  path: string;
  tombstone: string;
  environments: string[];
  keys: number;
  versions: number;
  grants: { member: string; place: string; role: string }[];
  references: { holder: string; source: string }[];
  stranded: string[];
};
