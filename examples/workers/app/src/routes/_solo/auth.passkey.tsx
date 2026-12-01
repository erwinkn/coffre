import { createFileRoute } from '@tanstack/react-router';
import { passkeySignin } from '@coffre/ui';
import { PasskeySigninPage } from '@coffre/ui/pages/passkey';

export const Route = createFileRoute('/_solo/auth/passkey')({ ...passkeySignin, component: PasskeySigninPage });
