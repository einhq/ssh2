/**
 * `authHandler`: the client's authentication in an order, or with credentials, of the
 * caller's choosing; and the order it follows by itself.
 */

import { assert, assertEquals, assertRejects } from '@std/assert';
import { BaseAgent } from '../src/agent.ts';
import { type AuthContext, type AuthHandler, Client, type ClientConfig } from '../src/client.ts';
import { generateKeyPair } from '../src/keygen.ts';
import { type ParsedKey, parseKey } from '../src/protocol/keyParser.ts';
import { type AuthenticationContext, type Connection, Server } from '../src/server.ts';
import { generateTestHostKeyEd25519 } from './integration_helpers.ts';

/**
 * Connect a client to a server that answers with `onAuth`; gives the attempts the server
 * saw (a public key once, when it is signed with) and what connecting failed with.
 */
async function authenticate(
  config: ClientConfig,
  onAuth: (ctx: AuthenticationContext) => void,
): Promise<{ attempts: string[]; error?: Error & { level?: string } }> {
  const hostKey = await generateTestHostKeyEd25519();
  const server = new Server({ hostKeys: [hostKey.parsedKey] });
  const attempts: string[] = [];
  server.on('connection', (conn: Connection) => {
    conn.on('authentication', (ctx) => {
      if (ctx.method !== 'publickey' || ctx.signature) attempts.push(ctx.method);
      onAuth(ctx);
    });
    conn.on('error', () => {});
  });
  await server.listen(0, '127.0.0.1');

  const client = new Client();
  const closed = new Promise<void>((resolve) => client.on('close', () => resolve()));
  let error;
  try {
    await client.connect({
      host: '127.0.0.1',
      port: server.address()!.port,
      username: 'anna',
      readyTimeout: 5000,
      hostVerifier: () => true,
      ...config,
    });
  } catch (err) {
    error = err as Error;
  }
  client.end();
  await closed;
  server.close();
  return { attempts, error };
}

async function privateKey(): Promise<ParsedKey> {
  const key = parseKey((await generateKeyPair('ed25519')).private);
  assert(!(key instanceof Error));
  return key;
}

Deno.test('authHandler: a list is the order of the methods, and nothing else is tried', async () => {
  const { private: key } = await generateKeyPair('ed25519');
  const { attempts, error } = await authenticate({
    privateKey: key,
    password: 'secret',
    tryKeyboard: true,
    authHandler: ['password', 'publickey'],
  }, (ctx) => {
    if (ctx.method === 'publickey') ctx.accept();
    else ctx.reject(['password', 'publickey', 'keyboard-interactive']);
  });
  assertEquals(error, undefined);
  assertEquals(attempts, ['password', 'publickey']);
});

Deno.test('authHandler: a list passes over what is not configured or not allowed', async () => {
  const { attempts, error } = await authenticate({
    password: 'secret',
    authHandler: ['publickey', 'agent', 'hostbased', 'none', 'keyboard-interactive', 'password'],
  }, (ctx) => ctx.reject(['password']));
  assertEquals(attempts, ['none', 'password']);
  assertEquals(error?.level, 'client-authentication');
});

Deno.test('authHandler: a function chooses each attempt, knowing how the last one went', async () => {
  const contexts: AuthContext[] = [];
  const choices = ['none', 'password', 'keyboard-interactive'] as const;
  const { attempts, error } = await authenticate({
    password: 'secret',
    authHandler: (context, callback) => {
      contexts.push(context);
      callback(choices[contexts.length - 1]);
    },
  }, (ctx) => {
    if (ctx.method === 'none') ctx.reject(['password']);
    else if (ctx.method === 'password') ctx.reject(['keyboard-interactive'], true);
    else ctx.accept();
  });
  assertEquals(error, undefined);
  assertEquals(attempts, [...choices]);
  assertEquals(contexts, [
    { username: 'anna', method: undefined, partialSuccess: false, allowed: [] },
    { username: 'anna', method: 'none', partialSuccess: false, allowed: ['password'] },
    {
      username: 'anna',
      method: 'password',
      partialSuccess: true,
      allowed: ['keyboard-interactive'],
    },
  ]);
});

Deno.test('authHandler: a function gives credentials of its own', async () => {
  const key = await privateKey();
  const agentKey = await privateKey();
  class OneKeyAgent extends BaseAgent {
    override async getIdentities() {
      return [agentKey];
    }
    override async sign(_key: ParsedKey | Uint8Array, data: Uint8Array) {
      const signature = await agentKey.sign(data);
      if (signature instanceof Error) throw signature;
      return signature;
    }
  }
  const requests: Parameters<Parameters<AuthHandler>[1]>[0][] = [
    { type: 'password', username: 'bea', password: 'first' },
    { type: 'publickey', username: 'bea', key },
    { type: 'agent', username: 'bea', agent: new OneKeyAgent() },
    {
      type: 'hostbased',
      username: 'bea',
      key,
      localHostname: 'client.example.com',
      localUsername: 'bea-there',
    },
    {
      type: 'keyboard-interactive',
      username: 'bea',
      prompt: (_name, _instructions, _lang, prompts, finish) =>
        finish(prompts.map(({ prompt }) => `answer to ${prompt}`)),
    },
  ];
  const seen: string[] = [];
  const all = ['password', 'publickey', 'hostbased', 'keyboard-interactive'];
  const { error } = await authenticate({
    authHandler: (_context, callback) => callback(requests.shift() ?? false),
  }, async (ctx) => {
    if (ctx.method === 'password') {
      seen.push(`${ctx.username} ${ctx.password}`);
    } else if (ctx.method === 'publickey') {
      if (!ctx.signature) return ctx.accept();
      const signedBy = async (signer: ParsedKey) =>
        await signer.verify(ctx.blob!, ctx.signature!, ctx.hashAlgo) === true;
      const signer = await signedBy(key) ? 'key' : await signedBy(agentKey) ? 'agent' : 'nobody';
      seen.push(`${ctx.username} signed by ${signer}`);
    } else if (ctx.method === 'hostbased') {
      seen.push(`${ctx.username} from ${ctx.localUsername}@${ctx.localHostname}`);
    } else if (ctx.method === 'keyboard-interactive') {
      ctx.prompt([{ prompt: 'Code', echo: true }], (answers) => {
        seen.push(`${ctx.username} ${answers}`);
        ctx.accept();
      });
      return;
    }
    ctx.reject(all);
  });
  assertEquals(error, undefined);
  assertEquals(seen, [
    'bea first',
    'bea signed by key',
    'bea signed by agent',
    'bea from bea-there@client.example.com',
    'bea answer to Code',
  ]);
});

Deno.test('authHandler: a password provider of a request is asked passwordAttempts times', async () => {
  const asked: number[] = [];
  let chosen = 0;
  const { attempts, error } = await authenticate({
    passwordAttempts: 2,
    authHandler: ({ username }, callback) =>
      callback(
        chosen++ < 2 && {
          type: 'password',
          username,
          password: (attempt) => {
            asked.push(attempt);
            return 'wrong';
          },
        },
      ),
  }, (ctx) => ctx.reject(['password']));
  assertEquals(asked, [1, 2, 1, 2]);
  assertEquals(attempts.length, 4);
  assertEquals(error?.level, 'client-authentication');
});

Deno.test('authHandler: the ready timeout waits for a function and for its prompt', async () => {
  const later = () => new Promise<void>((resolve) => setTimeout(resolve, 600));
  const { error } = await authenticate({
    readyTimeout: 400,
    authHandler: async ({ username }, callback) => {
      await later();
      callback({
        type: 'keyboard-interactive',
        username,
        prompt: async (_name, _instructions, _lang, _prompts, finish) => {
          await later();
          finish(['yes']);
        },
      });
    },
  }, (ctx) => {
    if (ctx.method !== 'keyboard-interactive') return ctx.reject();
    ctx.prompt('Sure?', () => ctx.accept());
  });
  assertEquals(error, undefined);
});

Deno.test('authHandler: a choice that cannot be made, or a function that fails, ends connecting', async () => {
  const outcome = async (authHandler: AuthHandler) => {
    const { attempts, error } = await authenticate({ authHandler }, (ctx) => ctx.reject());
    assertEquals(attempts, []);
    return error?.message;
  };
  assertEquals(
    await outcome((_context, callback) => callback('password')),
    "authHandler chose 'password', which nothing is configured for",
  );
  assertEquals(
    await outcome(() => {
      throw new Error('thrown');
    }),
    'thrown',
  );
  assertEquals(await outcome(() => Promise.reject(new Error('rejected'))), 'rejected');
  assertEquals(
    await outcome((_context, callback) => callback(false)),
    'All configured authentication methods failed',
  );
});

Deno.test('client: a method the server allows only after another one is still tried', async () => {
  const { private: key } = await generateKeyPair('ed25519');
  const { attempts, error } = await authenticate({ privateKey: key, password: 'secret' }, (ctx) => {
    if (ctx.method === 'none') ctx.reject(['password']);
    else if (ctx.method === 'password') ctx.reject(['publickey'], true);
    else ctx.accept();
  });
  assertEquals(error, undefined);
  assertEquals(attempts, ['none', 'password', 'publickey']);
});

Deno.test('client: agentForward needs an agent', async () => {
  await assertRejects(
    () => new Client().connect({ agentForward: true, hostVerifier: () => true }),
    Error,
    'You must set a valid agent',
  );
});
