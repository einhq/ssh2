/**
 * Changing an expired password while logging in (RFC 4252 8), and the client's
 * behavior when the connection goes before login is done.
 */

import { assert, assertEquals, assertRejects } from '@std/assert';
import { Client, type ClientConfig } from '../src/client.ts';
import { generateKeyPair } from '../src/keygen.ts';
import type { Protocol } from '../src/protocol/Protocol.ts';
import {
  type AuthenticationContext,
  type Connection,
  type PwdAuthContext,
  Server,
} from '../src/server.ts';
import { generateTestHostKeyEd25519 } from './integration_helpers.ts';

type OnAuth = (ctx: AuthenticationContext, conn: Connection) => void;

async function withServer(
  onAuth: OnAuth,
  run: (config: ClientConfig) => Promise<void>,
  onReady?: (conn: Connection) => void,
) {
  const hostKey = await generateTestHostKeyEd25519();
  const server = new Server({ hostKeys: [hostKey.parsedKey] });
  const errors: Error[] = [];
  server.on('connection', (conn: Connection) => {
    conn.on('authentication', (ctx) => onAuth(ctx, conn));
    conn.on('ready', () => onReady?.(conn));
    conn.on('error', (err: Error) => errors.push(err));
  });
  await server.listen(0, '127.0.0.1');
  const { hostname: host, port } = server.address()!;
  try {
    await run({ host, port, username: 'anna', hostVerifier: () => true });
  } finally {
    await server.close();
  }
  assertEquals(errors.map((err) => err.message), []);
}

/** Drop the socket under a server connection, without the DISCONNECT that `end()` sends */
function drop(conn: Connection) {
  (conn as unknown as { _transport: { close(): void } })._transport.close();
}

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Take the password 'old' only together with a new one of `minLength` characters */
function expiredPassword(seen: string[], minLength = 1): OnAuth {
  return (ctx) => {
    seen.push(ctx.method === 'password' ? `password ${ctx.password}` : ctx.method);
    if (ctx.method !== 'password') return ctx.reject(['password']);
    const ask = (pwd: PwdAuthContext, prompt: string) =>
      pwd.requestChange(prompt, (newPassword) => {
        seen.push(`new ${newPassword}`);
        if (newPassword.length < minLength) ask(pwd, 'Too short');
        else pwd.accept();
      });
    if (ctx.password === 'old') ask(ctx, 'Password expired');
    else ctx.reject(['password']);
  };
}

Deno.test('change password: the new password logs in', async () => {
  const seen: string[] = [];
  await withServer(expiredPassword(seen), async (config) => {
    const client = new Client();
    const prompts: string[] = [];
    client.on('change password', (prompt, done) => {
      prompts.push(prompt);
      done('nytt lösenord');
    });
    await client.connect({ ...config, password: 'old' });
    client.end();
    assertEquals(prompts, ['Password expired']);
    assertEquals(seen, ['none', 'password old', 'new nytt lösenord']);
  });
});

Deno.test('change password: a refused new password is asked for again', async () => {
  const seen: string[] = [];
  await withServer(expiredPassword(seen, 6), async (config) => {
    const client = new Client();
    const prompts: string[] = [];
    client.on('change password', (prompt, done) => {
      prompts.push(prompt);
      done(prompts.length === 1 ? 'short' : 'long enough');
    });
    await client.connect({ ...config, password: 'old' });
    client.end();
    assertEquals(prompts, ['Password expired', 'Too short']);
    assertEquals(seen, ['none', 'password old', 'new short', 'new long enough']);
  });
});

Deno.test('change password: the request repeats the password a provider gave', async () => {
  const requests: unknown[] = [];
  await withServer((ctx, conn) => {
    if (ctx.method !== 'password') return ctx.reject(['password']);
    const protocol = (conn as unknown as { _protocol: Protocol })._protocol;
    const handler = protocol._handlers.USERAUTH_REQUEST!;
    protocol._handlers.USERAUTH_REQUEST = (p, user, service, method, data) => {
      requests.push(data);
      handler(p, user, service, method, data);
    };
    ctx.requestChange('Password expired', () => ctx.accept());
  }, async (config) => {
    const client = new Client();
    client.on('change password', (_prompt, done) => done('new'));
    await client.connect({ ...config, password: () => 'asked for' });
    client.end();
    assertEquals(requests, [{ oldPassword: 'asked for', newPassword: 'new' }]);
  });
});

Deno.test('change password: the ready timeout waits for the answer', async () => {
  await withServer(expiredPassword([]), async (config) => {
    const client = new Client();
    client.on('change password', (_prompt, done) => {
      setTimeout(() => done('new'), 700);
    });
    await client.connect({ ...config, password: 'old', readyTimeout: 500 });
    client.end();
  });
});

for (const declines of [true, false]) {
  const title = declines ? 'false goes on' : 'without a listener the client goes on';
  Deno.test(`change password: ${title} to the next auth method`, async () => {
    const methods: string[] = [];
    await withServer((ctx) => {
      methods.push(ctx.method);
      if (ctx.method === 'password') ctx.requestChange('Password expired', () => ctx.accept());
      else ctx.reject(['password']);
    }, async (config) => {
      const client = new Client();
      if (declines) client.on('change password', (_prompt, done) => done(false));
      const err = await assertRejects(() => client.connect({ ...config, password: 'old' }));
      assertEquals((err as { level?: string }).level, 'client-authentication');
      assertEquals(methods, ['none', 'password']);
    });
  });
}

Deno.test('requestChange: the client may send another request instead', async () => {
  const seen: string[] = [];
  await withServer((ctx) => {
    if (ctx.method === 'password') {
      seen.push(ctx.password);
      if (ctx.password === 'other') return ctx.reject(['keyboard-interactive']);
      return ctx.requestChange('Password expired', (pw) => seen.push(`new ${pw}`));
    }
    if (ctx.method === 'keyboard-interactive') {
      return ctx.prompt([{ prompt: 'Code: ', echo: false }], (answers) => {
        seen.push(...answers);
        ctx.accept();
      });
    }
    ctx.reject(['password']);
  }, async (config) => {
    const client = new Client();
    // Password auth twice, then keyboard-interactive, which the client tries first by itself
    const inner = client as unknown as {
      _protocol: Protocol;
      _tryNextAuth(): void;
      _startAuth(): void;
    };
    inner._startAuth = () => inner._protocol.authPassword('anna', 'old');
    let next = 0;
    inner._tryNextAuth = () => {
      if (next++ === 0) inner._protocol.authPassword('anna', 'other');
      else inner._protocol.authKeyboard('anna');
    };
    client.on('keyboard-interactive', (_n, _i, _l, _p, finish) => finish(['1234']));
    await client.connect({ ...config });
    client.end();
    assertEquals(seen, ['old', 'other', '1234']);
  });
});

Deno.test('requestChange: requests sent while the new password is checked wait for it', async () => {
  const seen: string[] = [];
  await withServer((ctx) => {
    if (ctx.method !== 'password') return ctx.reject(['password']);
    seen.push(ctx.password);
    ctx.requestChange('Password expired', (newPassword) => {
      seen.push(`new ${newPassword}`);
      setTimeout(() => ctx.accept(), 50);
    });
  }, async (config) => {
    const client = new Client();
    client.on('change password', (_prompt, done) => {
      done('new');
      setTimeout(() => {
        (client as unknown as { _protocol: Protocol })._protocol.authPassword('anna', 'eager');
      }, 10);
    });
    await client.connect({ ...config, password: 'old', readyTimeout: 2000 });
    client.end();
    assertEquals(seen, ['old', 'new new']);
  });
});

Deno.test('requestChange: a change the server did not ask for is refused', async () => {
  const offered: string[] = [];
  await withServer((ctx) => {
    offered.push(ctx.method);
    ctx.accept();
  }, async (config) => {
    const client = new Client();
    const inner = client as unknown as { _protocol: Protocol; _startAuth(): void };
    const failed = new Promise<void>((resolve) => {
      inner._startAuth = () => {
        inner._protocol._handlers.USERAUTH_FAILURE = () => resolve();
        inner._protocol.authPassword('anna', 'old', 'new');
      };
    });
    const connected = assertRejects(() => client.connect(config));
    await failed;
    client.end();
    await connected;
    assertEquals(offered, []);
  });
});

Deno.test('server: keyboard-interactive follows a public key as a second step', async () => {
  const key = await generateKeyPair('ed25519');
  await withServer((ctx) => {
    if (ctx.method === 'publickey') {
      if (ctx.signature) ctx.reject(['keyboard-interactive'], true);
      else ctx.accept(); // answers the query with PK_OK
    } else if (ctx.method === 'keyboard-interactive') {
      ctx.prompt([{ prompt: 'Code: ', echo: false }], () => ctx.accept());
    } else {
      ctx.reject(['publickey']);
    }
  }, async (config) => {
    const client = new Client();
    client.on('keyboard-interactive', (_n, _i, _l, _p, finish) => finish(['1234']));
    await client.connect({ ...config, privateKey: key.private, tryKeyboard: true });
    client.end();
  });
});

Deno.test('client: no timeout is reported after the connection has closed', async () => {
  for (const during of ['auth', 'change password'] as const) {
    await withServer((ctx, conn) => {
      if (ctx.method !== 'password') return ctx.reject(['password']);
      if (during === 'auth') return drop(conn);
      ctx.requestChange('Password expired', () => {});
      setTimeout(() => drop(conn), 50);
    }, async (config) => {
      const client = new Client();
      const errors: string[] = [];
      client.on('error', (err) => errors.push(err.message));
      client.on('change password', (_prompt, done) => {
        setTimeout(() => done('too late'), 150);
      });
      const err = await assertRejects(() =>
        client.connect({ ...config, password: 'old', readyTimeout: 400 })
      );
      assert((err as Error).message.startsWith('Connection closed'), (err as Error).message);
      await pause(700);
      client.end();
      assertEquals(errors, [], during);
    });
  }
});

Deno.test('client: keepalives stop when the connection closes', async () => {
  await withServer((ctx) => ctx.accept(), async (config) => {
    const client = new Client();
    const errors: string[] = [];
    client.on('error', (err) => errors.push(err.message));
    const closed = new Promise<void>((resolve) => client.on('close', () => resolve()));
    await client.connect({ ...config, password: 'x', keepaliveInterval: 50 });
    await closed;
    await pause(400);
    client.end();
    assertEquals(errors, []);
  }, (conn) => setTimeout(() => drop(conn), 20));
});

Deno.test('client: the server ending the connection is no error', async () => {
  await withServer((ctx) => ctx.accept(), async (config) => {
    const client = new Client();
    const errors: string[] = [];
    client.on('error', (err) => errors.push(err.message));
    const closed = new Promise<void>((resolve) => client.on('close', () => resolve()));
    await client.connect({ ...config, password: 'x' });
    await closed;
    assertEquals(errors, []);
  }, (conn) => conn.end());
});
