import { useEffect, useState, type ReactNode } from 'react';
import { useNavigate } from '@tanstack/react-router';
import { Autocomplete } from '@base-ui/react/autocomplete';
import { Dialog } from '@base-ui/react/dialog';
import type { ProjectSummary } from '../shared/models';
import type { UiCapabilities } from '../lib/capabilities';
import { isActiveAccessibleEnvironment } from '../lib/project-environments';
import { useMounted } from '../lib/mounted';
import { usePreferences } from '../lib/preferences';
import { administrationEntries } from './affordances';
import {
  Folder,
  Key,
  Layers,
  Ledger,
  Monitor,
  Moon,
  Search,
  Settings,
  SlashCircle,
  Sun,
  UserCog,
  Users,
} from './icons';

export function sections(capabilities: UiCapabilities, denials = false) {
  const page = <P extends '/projects' | '/users' | '/service-accounts' | '/audit' | '/settings'>(
    path: P, label: string, icon: typeof Folder, value: string, denied = false,
  ) => ({ path, label, icon, value, denied });
  type Page = ReturnType<typeof page>;
  return [
    page('/projects', 'Projects', Folder, 'projects all'),
    ...administrationEntries<Page>(capabilities, {
      users: [page('/users', 'Users', Users, 'users people members directory')],
      services: [page('/service-accounts', 'Service accounts', Key, 'service accounts tokens machines ci oidc directory')],
      audit: [
        page('/audit', 'Audit', Ledger, 'audit log history reads'),
        ...(denials ? [page('/audit', 'Audit, denials', SlashCircle, 'audit denials denied refused', true)] : []),
      ],
    }),
    page('/settings', 'Settings', Settings, 'settings instance sign-in'),
  ];
}

type Command = {
  value: string;
  icon: ReactNode;
  label: ReactNode;
  hint?: string;
  run: () => void;
  path?: string;
};

type CommandGroup = { value: string; items: Command[] };

function matches(command: Command, query: string): boolean {
  const value = command.value.toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .every((word) => value.includes(word));
}

export function CommandPalette({
  projects,
  capabilities,
}: {
  projects: ProjectSummary[];
  capabilities: UiCapabilities;
}) {
  const { portal, setTheme } = usePreferences();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'k' && (event.metaKey || event.ctrlKey)) {
        event.preventDefault();
        setOpen((value) => !value);
      }
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, []);

  const active = projects.filter((project) => project.archivedAt === null);
  const closing = (action: () => void) => () => {
    setOpen(false);
    action();
  };

  const mounted = useMounted();
  const commands: CommandGroup[] = [
    {
      value: 'Environments',
      items: active.flatMap((project) =>
        project.environments.filter(isActiveAccessibleEnvironment).map((environment) => ({
          value: `${project.slug}/${environment.slug}`,
          icon: <Layers size={15} />,
          label: (
            <span className="mono">
              {project.slug}/{environment.slug}
            </span>
          ),
          hint: `${environment.details.secretCount} secret${
            environment.details.secretCount === 1 ? '' : 's'
          }`,
          path: '/projects/$project/$environment',
          run: closing(() =>
            navigate({
              to: '/projects/$project/$environment',
              params: { project: project.slug, environment: environment.slug },
            }),
          ),
        })),
      ),
    },
    {
      value: 'Projects',
      items: active.map((project) => ({
        value: project.slug,
        icon: <Folder size={15} />,
        label: <span className="mono">{project.slug}</span>,
        path: '/projects/$project',
        run: closing(() =>
          navigate({ to: '/projects/$project', params: { project: project.slug } }),
        ),
      })),
    },
    {
      value: 'Pages',
      items: [
        ...sections(capabilities, true).map(({ path, label, icon: Icon, value, denied }) => ({
          path, label, value, icon: <Icon size={15} />,
          run: closing(() => path === '/audit'
            ? navigate({ to: path, search: denied ? { decision: 'deny', detail: '1' } : {} })
            : navigate({ to: path })),
        })),
        {
          value: 'account preferences appearance identity profile me',
          icon: <UserCog size={15} />, label: 'Account', path: '/account',
          run: closing(() => navigate({ to: '/account' })),
        },
      ],
    },
    {
      value: 'Appearance',
      items: ([
        ['system', 'Match system colours', Monitor, 'automatic'],
        ['light', 'Light', Sun, 'paper'],
        ['dark', 'Dark', Moon, 'night'],
      ] as const).map(([theme, label, Icon, alias]) => ({
        value: `theme ${theme} ${alias}`, icon: <Icon size={15} />, label, run: closing(() => setTheme(theme)),
      })),
    },
  ];
  const groups = commands
    .map((group) => ({ ...group, items: group.items.filter((item) => item.path === undefined || mounted(item.path)) }))
    .filter((group) => group.items.length > 0);

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <button
        type="button"
        className="search-trigger"
        onClick={() => setOpen(true)}
        aria-label="Search projects and environments"
        aria-keyshortcuts="Meta+K Control+K"
      >
        <Search size={14} />
        <span className="search-label">Search…</span>
        <kbd aria-hidden>⌘K</kbd>
      </button>

      <Dialog.Portal container={portal}>
        <Dialog.Backdrop className="overlay" />
        <Dialog.Popup className="palette" aria-label="Jump to a project, environment or page">
          <Autocomplete.Root
            items={groups}
            filter={matches}
            itemToStringValue={(command: Command) => command.value}
            open
            inline
            autoHighlight="always"
            keepHighlight
          >
            <Autocomplete.Input
              className="palette-input"
              placeholder="Search projects, environments and pages…"
              aria-label="Search projects, environments and pages"
            />

            <div className="palette-list">
              <Autocomplete.Empty className="palette-empty">
                Nothing by that name.
              </Autocomplete.Empty>
              <Autocomplete.List>
                {(group: CommandGroup) => (
                  <Autocomplete.Group key={group.value} items={group.items}>
                    <Autocomplete.GroupLabel className="palette-group-label">
                      {group.value}
                    </Autocomplete.GroupLabel>
                    <Autocomplete.Collection>
                      {(command: Command) => (
                        <Autocomplete.Item
                          key={command.value}
                          value={command}
                          className="palette-item"
                          onClick={command.run}
                        >
                          {command.icon}
                          {command.label}
                          {command.hint !== undefined && (
                            <span className="palette-hint">{command.hint}</span>
                          )}
                        </Autocomplete.Item>
                      )}
                    </Autocomplete.Collection>
                  </Autocomplete.Group>
                )}
              </Autocomplete.List>
            </div>

            <div className="palette-foot" aria-hidden>
              <span>
                <kbd>↑</kbd>
                <kbd>↓</kbd> move
              </span>
              <span>
                <kbd>↵</kbd> open
              </span>
              <span>
                <kbd>esc</kbd> close
              </span>
            </div>
          </Autocomplete.Root>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
