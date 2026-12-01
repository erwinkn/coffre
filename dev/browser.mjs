// Being a browser at a local stack: signing in through the dev IdP's
// stand-in GitHub, and calling the API as coffre's own pages do. The seed
// and the restore drill both act this way, so what they do is audited like
// anything a person does.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

/** The cookie a redirect sets, not one it clears, as a request sends it back; null for none. */
function cookieOf(response) {
    const set = response.headers.getSetCookie().find((cookie) => !/=;|max-age=0/i.test(cookie));
    return response.status === 302 && set !== undefined ? set.split(';')[0] : null;
}

/**
 * A passkey held in memory, for a sign-in the instance asks one of: made the
 * first time (`enroll`), touched after (`assert`), as WebAuthn's browser API
 * hands the server each, every field unpadded base64url.
 */
function softwarePasskey() {
    const pair = generateKeyPairSync('ed25519');
    const id = randomBytes(32);
    const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
    const ceremony = (type, { origin, challenge, rpId }, flags) => {
        const clientData = Buffer.from(JSON.stringify({ type, origin, challenge, crossOrigin: false }));
        const auth = Buffer.alloc(37);
        createHash('sha256').update(rpId).digest().copy(auth);
        // User present and verified, as a fingerprint or a PIN leaves them.
        auth[32] = 0x05 | flags;
        return { clientData, auth, fields: { origin, challenge, credential: b64(id), clientData: b64(clientData) } };
    };
    return {
        enroll(options) {
            const { fields, auth } = ceremony('webauthn.create', options, 0x40);
            const data = Buffer.concat([auth, Buffer.alloc(16), Buffer.from([0, id.length]), id]);
            const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' });
            return { passkey: { ...fields, authenticatorData: b64(data), publicKey: b64(publicKey), algorithm: -8, name: 'dev seed' } };
        },
        assert(options) {
            const { fields, auth, clientData } = ceremony('webauthn.get', options, 0);
            const signed = Buffer.concat([auth, createHash('sha256').update(clientData).digest()]);
            return { touch: { ...fields, authenticatorData: b64(auth), signature: b64(sign(null, signed, pair.privateKey)) } };
        },
    };
}

/**
 * A browser at the coffre at `api`, signing in through the dev IdP at `idp`.
 *
 * Behind a tunnel, the stack names itself by its public URLs (`tunnel.api`,
 * `tunnel.idp`): the redirects point there, and the app checks the origin of a
 * call against its own. Those answer only a person's browser, so this one sends
 * everything to `api` and `idp` instead, saying it is at the public origin.
 */
export function browser(api, idp, tunnel = {}) {
    const site = tunnel.api ?? api;
    const home = tunnel.idp ?? idp;
    const toLoopback = (address) => {
        const url = new URL(address);
        const local = url.origin === new URL(site).origin ? api : url.origin === new URL(home).origin ? idp : null;
        return local === null ? address : local + url.pathname + url.search;
    };

    // Each person's passkey, made the first time a sign-in asks for one.
    const passkeys = new Map();

    /**
     * Sign in as a browser would: leave for the stand-in GitHub, answer its
     * persona page with the email, and come back with a session cookie, or
     * null when coffre turns them away. Where the instance asks for a passkey,
     * this browser adds or touches its own.
     */
    async function trySignIn(email) {
        const leave = await fetch(`${api}/auth/signin/github`, { redirect: 'manual' });
        const pending = cookieOf(leave);
        if (pending === null) throw new Error(`leaving for GitHub: expected a redirect with a cookie, got ${leave.status}`);
        const authorize = new URL(leave.headers.get('location'));
        if (authorize.origin !== new URL(home).origin) throw new Error(`sign-in went to ${authorize.origin}, not the dev IdP`);
        const form = new URLSearchParams(authorize.searchParams);
        form.set('email', email);
        const approve = await fetch(toLoopback(authorize.origin + authorize.pathname), { method: 'POST', body: form, redirect: 'manual' });
        const back = await fetch(toLoopback(approve.headers.get('location') ?? `${site}/`), { headers: { cookie: pending }, redirect: 'manual' });
        if (new URL(back.headers.get('location') ?? '/', site).pathname === '/auth/passkey') return finishWithPasskey(email, cookieOf(back));
        return cookieOf(back);
    }

    /** The sign-in's second step, where the instance's passkeys ask for one: this browser's own, added or touched. */
    async function finishWithPasskey(email, cookie) {
        const { pending } = await (await fetch(`${api}/api/auth/passkey`, { headers: { cookie } })).json();
        if (pending === null) throw new Error(`signing in as ${email}: the passkey step expired`);
        if (!passkeys.has(email)) passkeys.set(email, softwarePasskey());
        const proof = pending.step === 'enroll' ? passkeys.get(email).enroll(pending) : passkeys.get(email).assert(pending);
        const done = await send(cookie, 'POST', '/api/auth/passkey', proof);
        if (!done.ok) throw new Error(`signing in as ${email} with a passkey: ${done.status} ${await done.text()}`);
        const set = done.headers.getSetCookie().find((each) => !/=;|max-age=0/i.test(each));
        return set === undefined ? null : set.split(';')[0];
    }

    async function signIn(email) {
        const session = await trySignIn(email);
        if (session === null) throw new Error(`signing in as ${email}: coffre turned them away`);
        return session;
    }

    /** A call as one of coffre's own pages makes it, with the session cookie: the response, whatever it says. */
    function send(session, method, path, body) {
        return fetch(`${api}${path}`, {
            method,
            headers: { cookie: session, origin: site, 'sec-fetch-site': 'same-origin', 'content-type': 'application/json' },
            body: body === undefined ? undefined : JSON.stringify(body),
            redirect: 'manual',
        });
    }

    /** `send`, which must succeed: its JSON. */
    async function call(session, method, path, body) {
        const response = await send(session, method, path, body);
        if (!response.ok) throw new Error(`${method} ${path} -> ${response.status} ${await response.text()}`);
        return response.status === 204 ? null : response.json();
    }

    return { trySignIn, signIn, send, call };
}
