import {
  useEffect,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from 'react';
import { Link, useRouterState } from '@tanstack/react-router';
import { Dialog } from '@base-ui/react/dialog';
import { Menu } from '@base-ui/react/menu';
import { INSTANCE_ROLES } from '@coffre/core/access';
import { PROJECT_PAGES } from '@coffre/core/pages';
import type { Me, ProjectSummary } from '../shared/models';
import type { UiCapabilities } from '../lib/capabilities';
import { isActiveAccessibleEnvironment } from '../lib/project-environments';
import { useMounted } from '../lib/mounted';
import { usePreferences } from '../lib/preferences';
import { CommandPalette, sections } from './command-palette';
import { ThemeMenuItems } from './theme';
import { Tile } from './tile';
import { MenuAction, MenuPopup, Tip } from './ui';
import {
  Check,
  ChevronsUpDown,
  GitHub,
  Lock,
  Mark,
  Menu as MenuIcon,
  PanelLeft,
  SignOut,
  UserCog,
  X,
} from './icons';

type Principal = { type: 'user' | 'service'; id: string } | null;
type InstanceRole = Me['instanceRole'] | null;

type ShellProps = {
  projects: ProjectSummary[];
  principal: Principal;
  instanceRole: InstanceRole;
  capabilities: UiCapabilities;
  children: ReactNode;
};

const REPOSITORY = 'https://github.com/erwinkn/coffre';

const WIDE = '(width > 60rem)';

function useSidebarCollapsed(): [boolean, () => void] {
  const { sidebar, setSidebar } = usePreferences();
  const collapsed = sidebar === 'collapsed';
  return [collapsed, () => setSidebar(collapsed ? 'expanded' : 'collapsed')];
}

const CURRENT = { 'aria-current': 'page' } as const;

function roleLabel(principal: Principal, instanceRole: InstanceRole): string {
  if (principal?.type === 'service') return 'Token';
  return INSTANCE_ROLES[instanceRole ?? 'member'].name;
}

export function Brand() {
  return (
    <span className="brand">
      <Mark size={24} />
      <span className="brand-name">coffre</span>
    </span>
  );
}

export function Shell({ projects, principal, instanceRole, capabilities, children }: ShellProps) {
  const { portal } = usePreferences();
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const [drawerOpen, setDrawerOpen] = useState(false);
  const drawerClose = useRef<HTMLButtonElement>(null);
  const [collapsed, toggleSidebar] = useSidebarCollapsed();

  useEffect(() => setDrawerOpen(false), [pathname]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'b' && (event.metaKey || event.ctrlKey) && matchMedia(WIDE).matches) {
        event.preventDefault();
        toggleSidebar();
      }
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [toggleSidebar]);

  return (
    <div className="shell">
      <aside className="sidebar">
        <Sidebar
          principal={principal}
          instanceRole={instanceRole}
          capabilities={capabilities}
          collapsed={collapsed}
        />
      </aside>

      <div className="main">
        <header className="header">
          <Tip
            label={
              <>
                {collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                <kbd>⌘B</kbd>
              </>
            }
          >
            <button
              type="button"
              className="btn btn-quiet btn-icon header-sidebar"
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              aria-keyshortcuts="Meta+B Control+B"
              onClick={toggleSidebar}
            >
              <PanelLeft size={16} />
            </button>
          </Tip>

          <Dialog.Root open={drawerOpen} onOpenChange={setDrawerOpen}>
            <Dialog.Trigger
              className="btn btn-quiet btn-icon header-menu"
              aria-label="Open navigation"
            >
              <MenuIcon size={18} />
            </Dialog.Trigger>
            <Dialog.Portal container={portal}>
              <Dialog.Backdrop className="overlay" />
              <Dialog.Popup className="drawer" initialFocus={drawerClose}>
                <Dialog.Title className="visually-hidden">Navigation</Dialog.Title>
                <Sidebar
                  principal={principal}
                  instanceRole={instanceRole}
                  capabilities={capabilities}
                  close={
                    <Dialog.Close
                      ref={drawerClose}
                      className="btn btn-quiet btn-sm btn-icon"
                      aria-label="Close navigation"
                    >
                      <X size={16} />
                    </Dialog.Close>
                  }
                />
              </Dialog.Popup>
            </Dialog.Portal>
          </Dialog.Root>

          <Breadcrumbs
            pathname={pathname}
            projects={projects}
            canListPrincipals={capabilities.canManageGrants}
          />

          <div className="header-end">
            <CommandPalette projects={projects} capabilities={capabilities} />
            <Tip label="coffre on GitHub">
              <a
                className="btn btn-quiet btn-icon"
                href={REPOSITORY}
                target="_blank"
                rel="noreferrer"
                aria-label="coffre on GitHub"
              >
                <GitHub size={16} />
              </a>
            </Tip>
          </div>
        </header>

        <main className="content" id="content">
          {children}
        </main>
      </div>
    </div>
  );
}

function Sidebar({
  principal,
  instanceRole,
  capabilities,
  collapsed = false,
  close,
}: {
  principal: Principal;
  instanceRole: InstanceRole;
  capabilities: UiCapabilities;
  collapsed?: boolean;
  close?: ReactNode;
}) {
  const mounted = useMounted();
  return (
    <>
      <div className="sidebar-head">
        <CollapsedTip collapsed={collapsed} label="coffre">
          <Link className="brand sidebar-brand" to="/projects">
            <Mark size={24} />
            <span className="brand-name">coffre</span>
          </Link>
        </CollapsedTip>
        {close}
      </div>

      <nav className="sidebar-nav" aria-label="Sections">
        {sections(capabilities).filter(({ path }) => mounted(path)).map(({ path, label, icon: Icon }) => (
          <CollapsedTip key={path} collapsed={collapsed} label={label}>
            <Link className="nav-link" to={path} activeProps={CURRENT}>
              <Icon size={16} />
              <span className="nav-label">{label}</span>
            </Link>
          </CollapsedTip>
        ))}
      </nav>

      {principal !== null && (
        <div className="sidebar-foot">
          <AccountMenu principal={principal} instanceRole={instanceRole} collapsed={collapsed} />
{mounted('/account') && (
          <Tip label="Account settings" side={collapsed ? 'right' : undefined}>
            <Link
              className="btn btn-quiet btn-icon sidebar-foot-settings"
              to="/account"
              aria-label="Account settings"
              activeProps={CURRENT}
            >
              <UserCog size={16} />
            </Link>
          </Tip>
          )}
        </div>
      )}
    </>
  );
}

function CollapsedTip({
  collapsed,
  label,
  children,
}: {
  collapsed: boolean;
  label: string;
  children: ReactElement;
}) {
  return collapsed ? (
    <Tip label={label} side="right">
      {children}
    </Tip>
  ) : (
    children
  );
}

function signOut() {
  const form = document.createElement('form');
  form.method = 'post';
  form.action = '/auth/signout';
  document.body.appendChild(form);
  form.submit();
}

function AccountMenu({
  principal,
  instanceRole,
  collapsed,
}: {
  principal: NonNullable<Principal>;
  instanceRole: InstanceRole;
  collapsed: boolean;
}) {
  return (
    <Menu.Root>
      <CollapsedTip collapsed={collapsed} label={principal.id}>
        <Menu.Trigger className="account" title={collapsed ? undefined : principal.id}>
          <span className="avatar" aria-hidden>
            {principal.id.slice(0, 1)}
          </span>
          <span className="account-text">
            <span className="account-name">{principal.id}</span>
            <span className="account-role">{roleLabel(principal, instanceRole)}</span>
          </span>
        </Menu.Trigger>
      </CollapsedTip>
      <MenuPopup className="menu-account" side="top" align="start">
        <ThemeMenuItems />

        <Menu.Separator className="menu-sep" />
        <MenuAction icon={SignOut} onClick={signOut}>Sign out</MenuAction>
      </MenuPopup>
    </Menu.Root>
  );
}

function Breadcrumbs({
  pathname,
  projects,
  canListPrincipals,
}: {
  pathname: string;
  projects: ProjectSummary[];
  canListPrincipals: boolean;
}) {
  const [section, projectSlug, place] = pathname
    .split('/')
    .filter((segment) => segment !== '')
    .map(decodeURIComponent);
  const environmentSlug = place !== undefined && (PROJECT_PAGES as readonly string[]).includes(place) ? undefined : place;

  if ((section === 'users' || section === 'service-accounts') && projectSlug !== undefined) {
    const label = <span>{section === 'users' ? 'Users' : 'Service accounts'}</span>;
    return (
      <nav className="crumbs" aria-label="Breadcrumb">
        {canListPrincipals ? (
          <Link className="crumb-link crumb-root" to={section === 'users' ? '/users' : '/service-accounts'}>
            {label}
          </Link>
        ) : (
          <span className="crumb-link crumb-root">{label}</span>
        )}
        <span className="crumb-sep" aria-hidden>
          /
        </span>
        <span className="crumb">
          <span className="crumb-link" aria-current="page">
            <span className="crumb-name">{projectSlug}</span>
          </span>
        </span>
      </nav>
    );
  }

  if (section !== 'projects' || projectSlug === undefined) return null;

  const listed = projects.filter((project) => project.archivedAt === null || project.slug === projectSlug);
  const project = projects.find((entry) => entry.slug === projectSlug);

  return (
    <nav className="crumbs" aria-label="Breadcrumb">
      <Link className="crumb-link crumb-root" to="/projects">
        <span>Projects</span>
      </Link>

      <span className="crumb-sep" aria-hidden>
        /
      </span>
      <Crumb slug={projectSlug} current={environmentSlug === undefined} items={listed} />
      {environmentSlug !== undefined && (
        <>
          <span className="crumb-sep" aria-hidden>/</span>
          <Crumb slug={environmentSlug} project={projectSlug} current items={project?.environments.filter(isActiveAccessibleEnvironment) ?? []} />
        </>
      )}
    </nav>
  );
}

function Crumb({ slug, current, project, items }: {
  slug: string; current: boolean; project?: string; items: { slug: string; protected?: boolean; details?: { secretCount: number } | null }[];
}) {
  const environment = project !== undefined;
  const guarded = environment && items.some((item) => item.slug === slug && item.protected);
  if (environment && items.length === 0) {
    return <span className="crumb-link" aria-current="page"><span className="crumb-name">{slug}</span></span>;
  }
  return (
    <Menu.Root>
      <Menu.Trigger
        className={`crumb-link crumb-switch${environment ? '' : ' crumb-project'}`}
        aria-label={`${slug}${guarded ? ', protected' : ''}, switch ${environment ? 'environment' : 'project'}`}
        aria-current={current ? 'page' : undefined}
      >
        {!environment && <Tile name={slug} />}
        <span className={environment ? 'crumb-name' : 'crumb-name crumb-project-name'}>{slug}</span>
        {guarded && <Lock size={12} className="crumb-lock" />}
        <ChevronsUpDown size={14} className="crumb-chevron" />
      </Menu.Trigger>
      <MenuPopup align="start">
        <Menu.Group>
          <Menu.GroupLabel className="menu-label">{environment ? `Environments in ${project}` : 'Projects'}</Menu.GroupLabel>
          {items.map((item) => (
            <Menu.LinkItem key={item.slug} className="menu-item" closeOnClick render={environment
              ? <Link to="/projects/$project/$environment" params={{ project, environment: item.slug }} />
              : <Link to="/projects/$project" params={{ project: item.slug }} />}>
              {environment ? (
                <>
                  <span className="mono">{item.slug}</span>
                  {item.protected && <Lock size={12} className="crumb-lock" label="protected" />}
                  <span className="menu-hint">{item.details?.secretCount ?? 0} secret{item.details?.secretCount === 1 ? '' : 's'}</span>
                </>
              ) : <><Tile name={item.slug} />{item.slug}</>}
              {item.slug === slug && <Check size={14} className="menu-check" />}
            </Menu.LinkItem>
          ))}
        </Menu.Group>
      </MenuPopup>
    </Menu.Root>
  );
}
