import { createRootRoute, createRoute, createRouter, redirect } from '@tanstack/react-router';

const root = createRootRoute();
const hook = createRoute({
  getParentRoute: () => root,
  path: '/hooks/deployed',
  server: {
    handlers: {
      POST: () => {
        throw redirect({ to: '/done' });
      },
    },
  },
});

const elsewhere = createRoute({
  getParentRoute: () => root,
  path: '/hooks/elsewhere',
  server: { handlers: { GET: () => Response.redirect('https://elsewhere.example/', 302) } },
});

export const getRouter = () => createRouter({ routeTree: root.addChildren([hook, elsewhere]) });
