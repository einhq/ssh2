/**
 * Agent forwarding: programs on the server use the client's agent, through ssh2-ts's own
 * server and through OpenSSH's sshd.
 */

import { assert, assertEquals, assertRejects, assertStringIncludes } from '@std/assert';
import { type Agent, BaseAgent, OpenSSHAgent, type SignOptions } from '../src/agent.ts';
import type { Channel } from '../src/Channel.ts';
import { Client, type ClientConfig } from '../src/client.ts';
import { generateKeyPair } from '../src/keygen.ts';
import { type ParsedKey, parseKey } from '../src/protocol/keyParser.ts';
import { type Connection, Server } from '../src/server.ts';
import { concatBytes, readUInt32BE, writeUInt32BE } from '../src/utils/binary.ts';
import { generateTestHostKeyEd25519 } from './integration_helpers.ts';
import { readAll, SSHD, startSshd, USER } from './sshd_helpers.ts';

const FAILURE = 5;
const REQUEST_IDENTITIES = 11;
const IDENTITIES_ANSWER = 12;
const REMOVE_ALL_IDENTITIES = 19;

/** An agent with the given keys, which signs with them itself. */
class KeyAgent extends BaseAgent {
  constructor(private keys: ParsedKey[]) {
    super();
  }
  override async getIdentities() {
    return this.keys;
  }
  override async sign(pubKey: ParsedKey | Uint8Array, data: Uint8Array, options?: SignOptions) {
    const wanted = (pubKey as ParsedKey).getPublicPEM();
    const key = this.keys.find((k) => k.getPublicPEM() === wanted);
    if (!key) throw new Error('No such key');
    const signature = await key.sign(data, options?.hash);
    if (signature instanceof Error) throw signature;
    return signature;
  }
}

/** Run `fn` with a client connected to ssh2-ts's server, which accepts all it asks for. */
async function withServer(
  config: ClientConfig,
  fn: (client: Client, conn: Connection, forwarded: () => number) => Promise<void>,
) {
  const hostKey = await generateTestHostKeyEd25519();
  const server = new Server({ hostKeys: [hostKey.parsedKey] });
  let asked = 0;
  const connected = new Promise<Connection>((resolve) => {
    server.on('connection', (conn) => {
      conn.on('authentication', (ctx) => ctx.accept());
      conn.on('session', (accept) => {
        const session = accept()!;
        session.on('auth-agent', (acceptAgent) => {
          asked++;
          acceptAgent?.();
        });
        session.on('exec', (acceptExec) => acceptExec());
        session.on('shell', (acceptShell) => acceptShell());
      });
      resolve(conn);
    });
  });
  await server.listen(0, '127.0.0.1');
  const client = new Client();
  const closed = new Promise<void>((resolve) => client.on('close', () => resolve()));
  try {
    await client.connect({
      host: '127.0.0.1',
      port: server.address()!.port,
      username: 'anna',
      hostVerifier: () => true,
      ...config,
    });
    await fn(client, await connected, () => asked);
  } finally {
    client.end();
    await closed;
    server.close();
  }
}

function openAgent(conn: Connection): Promise<Channel> {
  return new Promise((resolve, reject) =>
    conn.openssh_authAgent((err, channel) => err ? reject(err) : resolve(channel!))
  );
}

function message(type: number, length = 1): Uint8Array {
  const bytes = new Uint8Array(4 + length);
  writeUInt32BE(bytes, length, 0);
  bytes[4] = type;
  return bytes;
}

/** Read `count` messages from an agent, and give their types. */
async function answers(channel: Channel, count: number): Promise<number[]> {
  const types: number[] = [];
  let buffer: Uint8Array = new Uint8Array(0);
  const reader = channel.readable.getReader();
  while (types.length < count) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer = concatBytes([buffer, value]);
    while (buffer.length >= 4 && buffer.length >= 4 + readUInt32BE(buffer, 0)) {
      types.push(buffer[4]);
      buffer = buffer.subarray(4 + readUInt32BE(buffer, 0));
    }
  }
  reader.releaseLock();
  return types;
}

const agent: Agent = new KeyAgent([]);

Deno.test('agent forwarding: a channel to the agent nobody asked for is refused', async () => {
  await withServer({ agent }, async (client, conn, forwarded) => {
    const channel = await client.exec('true');
    assertEquals(await channel.accepted, true);
    assertEquals(forwarded(), 0);
    await assertRejects(() => openAgent(conn), Error, 'Agent forwarding was not asked for');
  });
});

Deno.test('agent forwarding: a command cannot ask for it without an agent', async () => {
  await withServer({}, async (client) => {
    await assertRejects(
      () => client.exec('true', { agentForward: true }),
      Error,
      'You must set a valid agent',
    );
    await assertRejects(
      () => client.shell({ agentForward: true }),
      Error,
      'You must set a valid agent',
    );
  });
});

Deno.test("agent forwarding: the connection's setting holds for what does not say otherwise", async () => {
  await withServer({ agent, agentForward: true }, async (client, _conn, forwarded) => {
    await (await client.exec('true', { agentForward: false })).accepted;
    assertEquals(forwarded(), 0);
    await (await client.exec('true')).accepted;
    assertEquals(forwarded(), 1);
    await (await client.shell()).accepted;
    assertEquals(forwarded(), 2);
  });
});

Deno.test('agent forwarding: requests are answered in order, however they are cut up', async () => {
  await withServer({ agent }, async (client, conn) => {
    await (await client.exec('true', { agentForward: true })).accepted;
    const channel = await openAgent(conn);
    const requests = concatBytes([
      message(REQUEST_IDENTITIES),
      message(REMOVE_ALL_IDENTITIES),
      message(REQUEST_IDENTITIES),
    ]);
    await channel.write(requests.subarray(0, 7));
    await channel.write(requests.subarray(7));
    assertEquals(await answers(channel, 3), [IDENTITIES_ANSWER, FAILURE, IDENTITIES_ANSWER]);

    const closed = new Promise<void>((resolve) => channel.on('close', () => resolve()));
    channel.end();
    await closed;
  });
});

Deno.test('agent forwarding: an agent that fails refuses, and is asked again', async () => {
  await withServer({ agent: new BaseAgent() }, async (client, conn) => {
    await (await client.exec('true', { agentForward: true })).accepted;
    const channel = await openAgent(conn);
    await channel.write(concatBytes([message(REQUEST_IDENTITIES), message(REQUEST_IDENTITIES)]));
    assertEquals(await answers(channel, 2), [FAILURE, FAILURE]);
  });
});

Deno.test('agent forwarding: a message too long closes its channel, not the connection', async () => {
  await withServer({ agent }, async (client, conn) => {
    await (await client.exec('true', { agentForward: true })).accepted;
    const channel = await openAgent(conn);
    const closed = new Promise<void>((resolve) => channel.on('close', () => resolve()));
    const long = message(REQUEST_IDENTITIES);
    writeUInt32BE(long, 256 * 1024 + 1, 0);
    channel.write(long);
    channel.write(new Uint8Array(100_000));
    await closed;
    assertEquals(await (await client.exec('true')).accepted, true);
  });
});

/** Run a command on `client`; gives its exit status, if it got to one, and all it printed. */
async function run(client: Client, command: string, forward = true) {
  const channel = await client.exec(command, { agentForward: forward });
  const status = new Promise<number | undefined>((resolve) => {
    channel.on('exit-status', resolve);
    channel.on('close', () => resolve(channel.exitInfo.code));
  });
  const [stdout, stderr] = await Promise.all([readAll(channel.stdout), readAll(channel.stderr)]);
  return { code: await status, out: stdout + stderr };
}

async function sshAgent(dir: string, keyFile: string) {
  const socket = `${dir}/agent.sock`;
  const child = new Deno.Command('ssh-agent', {
    args: ['-D', '-a', socket],
    stdout: 'null',
    stderr: 'null',
  }).spawn();
  for (let i = 0; i < 100; i++) {
    const added = await new Deno.Command('ssh-add', {
      args: ['-q', keyFile],
      env: { SSH_AUTH_SOCK: socket },
      stdout: 'null',
      stderr: 'null',
    }).output();
    if (added.success) break;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return {
    socket,
    async stop() {
      child.kill('SIGTERM');
      await child.status;
    },
  };
}

for (const type of ['ed25519', 'rsa', 'ecdsa'] as const) {
  Deno.test({
    name: `agent forwarding: OpenSSH's tools on sshd list and sign with the client's ${type} key`,
    ignore: !SSHD || !USER,
    async fn() {
      const bits = { ed25519: undefined, rsa: 2048, ecdsa: 256 }[type];
      const pair = await generateKeyPair(type, { bits, comment: 'forwarded' });
      const key = parseKey(pair.private);
      assert(!(key instanceof Error));
      const sshd = await startSshd([pair.public]);
      const pub = `${sshd.dir}/user.pub`;
      await Deno.writeTextFile(pub, `${pair.public}\n`);
      await Deno.writeTextFile(`${sshd.dir}/user`, pair.private, { mode: 0o600 });
      const real = await sshAgent(sshd.dir, `${sshd.dir}/user`);
      try {
        for (const agent of [new KeyAgent([key]), new OpenSSHAgent(real.socket)]) {
          const client = new Client();
          await client.connect({
            host: '127.0.0.1',
            port: sshd.port,
            username: USER,
            agent,
            hostVerifier: () => true,
          });
          const without = await run(client, 'echo "[$SSH_AUTH_SOCK]"', false);
          assertEquals(without.out.trim(), '[]');

          const listed = await run(client, 'ssh-add -L');
          assertEquals(listed.code, 0, listed.out);
          assertStringIncludes(listed.out, pair.public.split(' ')[1]);
          // -T signs with the agent and verifies the signature
          const signed = await run(client, `ssh-add -T ${pub}`);
          assertEquals(signed.code, 0, signed.out);
          const removed = await run(client, 'ssh-add -D');
          assert(removed.code !== 0, removed.out);
          client.end();
        }
      } finally {
        await real.stop();
        await sshd.stop();
      }
    },
  });
}

Deno.test({
  name: 'client: sshd finds a quiet client alive',
  ignore: !SSHD || !USER,
  async fn() {
    const pair = await generateKeyPair('ed25519');
    const sshd = await startSshd([pair.public], SSHD, [
      'ClientAliveInterval 1',
      'ClientAliveCountMax 1',
    ]);
    try {
      const client = new Client();
      await client.connect({
        host: '127.0.0.1',
        port: sshd.port,
        username: USER,
        privateKey: pair.private,
        hostVerifier: () => true,
      });
      const { code, out } = await run(client, 'sleep 4; echo awake', false);
      assertEquals(out.trim(), 'awake');
      assertEquals(code, 0);
      client.end();
    } finally {
      await sshd.stop();
    }
  },
});
