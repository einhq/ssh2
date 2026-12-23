/**
 * Compressed connections: between the client and the server, with OpenSSH's `ssh`
 * and `sshd`, through key exchanges, and from a client that means harm.
 *
 * The OpenSSH tests are skipped where its commands are missing.
 */

import { assert, assertEquals, assertLess, assertStringIncludes } from '@std/assert';
import type { Channel } from '../src/Channel.ts';
import { type AlgorithmConfig, Client } from '../src/client.ts';
import { generateKeyPair } from '../src/keygen.ts';
import { ZlibCompressor } from '../src/protocol/zlib.ts';
import { type Connection, Server, type ServerAuthContext } from '../src/server.ts';
import { concatBytes, fromString, toUtf8 } from '../src/utils/binary.ts';
import { generateTestHostKeyEd25519 } from './integration_helpers.ts';
import { connect, SSHD, startSshd, USER } from './sshd_helpers.ts';

async function hasSsh(): Promise<boolean> {
  try {
    return (await new Deno.Command('ssh', { args: ['-V'], stderr: 'null' }).output()).success;
  } catch {
    return false;
  }
}

/** `n` bytes in blocks that compress well, somewhat and not at all, in turn. */
function mixed(n: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(n);
  for (let at = 0, kind = 0; at < n; at += 65536, kind++) {
    const block = bytes.subarray(at, at + 65536);
    if (kind % 3 === 0) block.fill(97 + kind % 26);
    else crypto.getRandomValues(block);
    if (kind % 3 === 1) block.forEach((b, i) => block[i] = 97 + b % 26);
  }
  return bytes;
}

async function bytesOf(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of stream) chunks.push(chunk);
  return concatBytes(chunks);
}

/** Write `data` in pieces to a channel or a process, and end it. */
async function send(writable: WritableStream<Uint8Array>, data: Uint8Array): Promise<void> {
  const writer = writable.getWriter();
  for (let at = 0; at < data.length; at += 50000) {
    await writer.write(data.subarray(at, at + 50000));
  }
  await writer.close();
}

/** A server on 127.0.0.1 that lets anyone in and sends a command's input back to it. */
async function startEchoServer(compress?: string[]) {
  const hostKey = await generateTestHostKeyEd25519();
  const server = new Server({
    hostKeys: [hostKey.parsedKey],
    algorithms: compress && { compress },
  });
  const errors: Error[] = [];
  const agreed: { cs: string; sc: string }[] = [];
  server.on('connection', (conn: Connection) => {
    conn.on('error', (err: Error) => errors.push(err));
    conn.on('handshake', (negotiated) => {
      agreed.push({ cs: negotiated.cs.compress, sc: negotiated.sc.compress });
    });
    conn.on('authentication', (ctx: ServerAuthContext) => ctx.accept());
    conn.on('session', (accept) => {
      accept()!.on('exec', async (acceptExec) => {
        const channel: Channel = acceptExec()!;
        try {
          for await (const chunk of channel.readable) await channel.write(chunk);
          channel.exit(0);
          channel.end();
        } catch {
          // The connection ended first
        }
      });
    });
  });
  await server.listen(0, '127.0.0.1');
  return { server, port: server.address()!.port, errors, agreed };
}

async function connectTo(port: number, algorithms: AlgorithmConfig): Promise<Client> {
  const client = new Client();
  await client.connect({
    host: '127.0.0.1',
    port,
    username: 'test',
    password: 'test',
    hostVerifier: () => true,
    algorithms,
  });
  return client;
}

async function end(client: Client): Promise<void> {
  const closed = new Promise<void>((resolve) => client.once('close', () => resolve()));
  client.end();
  await closed;
}

/** Send `data` through a command that answers with its input, with `during` done midway. */
async function echo(
  client: Client,
  data: Uint8Array,
  during?: () => Promise<unknown>,
): Promise<Uint8Array> {
  const channel = await client.exec('cat');
  const [back] = await Promise.all([
    bytesOf(channel.stdout),
    send(channel.writable, data),
    during?.(),
  ]);
  return back;
}

for (const algorithm of ['zlib@openssh.com', 'zlib']) {
  Deno.test(`compression: client and server with ${algorithm}, through rekeys`, async () => {
    const { server, port, errors, agreed } = await startEchoServer([algorithm]);
    try {
      const client = await connectTo(port, { compress: [algorithm] });
      const data = mixed(2 * 1024 * 1024);
      assertEquals(await echo(client, data, () => client.rekey()), data);
      await client.rekey();
      assertEquals(await echo(client, data), data);
      await end(client);
      assertEquals(errors, []);
      assertEquals(agreed.length, 3);
      for (const { cs, sc } of agreed) assertEquals([cs, sc], [algorithm, algorithm]);
    } finally {
      await server.close();
    }
  });
}

Deno.test('compression: zlib, which starts before the sign-in, is used only when asked for', async () => {
  const { server, port, agreed } = await startEchoServer();
  try {
    await end(await connectTo(port, { compress: ['zlib', 'zlib@openssh.com'] }));
    await end(await connectTo(port, { compress: ['zlib', 'none'] }));
    assertEquals(agreed, [
      { cs: 'zlib@openssh.com', sc: 'zlib@openssh.com' },
      { cs: 'none', sc: 'none' },
    ]);
  } finally {
    await server.close();
  }
});

Deno.test('compression: a packet that expands without end closes that connection alone', async () => {
  const { server, port, errors } = await startEchoServer();
  try {
    const client = await connectTo(port, { compress: ['zlib@openssh.com'] });
    client.on('error', () => {});
    const closed = new Promise<void>((resolve) => client.once('close', () => resolve()));
    const compress = ZlibCompressor.prototype.compress;
    // deno-lint-ignore no-explicit-any
    const compressor = (client as any)._protocol._compressor as ZlibCompressor;
    compressor.compress = (_payload) => compress.call(compressor, new Uint8Array(20 * 1024 * 1024));
    client.exec('cat').catch(() => {});
    await closed;
    assertEquals(errors.length, 1);
    assertStringIncludes(errors[0].message, 'decompresses to more than');

    const next = await connectTo(port, { compress: ['zlib@openssh.com'] });
    assertEquals(toUtf8(await echo(next, fromString('still here'))), 'still here');
    await end(next);
  } finally {
    await server.close();
  }
});

Deno.test({
  name: 'compression: ssh -C sends and receives through rekeys',
  ignore: !(await hasSsh()),
  async fn() {
    const { server, port, errors, agreed } = await startEchoServer();
    try {
      const data = mixed(3 * 1024 * 1024);
      const ssh = new Deno.Command('ssh', {
        // deno-fmt-ignore
        args: [
          '-F', 'none', '-v', '-C', '-p', String(port),
          '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
          '-o', 'IdentityAgent=none', '-o', 'BatchMode=yes', '-o', 'RekeyLimit=512K',
          'test@127.0.0.1', 'cat',
        ],
        stdin: 'piped',
        stdout: 'piped',
        stderr: 'piped',
      }).spawn();
      const timer = setTimeout(() => ssh.kill(), 60_000);
      const [stdout, stderr] = await Promise.all([
        bytesOf(ssh.stdout),
        bytesOf(ssh.stderr),
        // ssh that fails closes its input, and its stderr says why
        send(ssh.stdin, data).catch(() => {}),
      ]);
      const { code } = await ssh.status;
      clearTimeout(timer);
      assertEquals(code, 0, toUtf8(stderr));
      assertEquals(stdout, data);
      assertEquals(errors, []);
      assert(agreed.length > 2, `${agreed.length} key exchanges`);
      for (const { cs, sc } of agreed) {
        assertEquals([cs, sc], ['zlib@openssh.com', 'zlib@openssh.com']);
      }
    } finally {
      await server.close();
    }
  },
});

Deno.test({
  name: 'compression: the client with sshd, through rekeys of either side',
  ignore: !SSHD || !USER,
  async fn() {
    const key = await generateKeyPair('ed25519');
    const sshd = await startSshd([key.public], SSHD, ['RekeyLimit 512K']);
    try {
      let exchanges = 0;
      const client = await connect(sshd.port, key.private, () => exchanges++, {
        compress: ['zlib@openssh.com'],
      });
      const data = mixed(3 * 1024 * 1024);
      assertEquals(await echo(client, data), data);
      assert(exchanges > 2, `${exchanges} key exchanges`);
      await client.rekey();
      assertEquals(await echo(client, data.subarray(0, 100000)), data.subarray(0, 100000));
      await end(client);
    } finally {
      await sshd.stop();
    }
  },
});

Deno.test('compression: what the channel carries is smaller on the wire', async () => {
  const { server, port } = await startEchoServer();
  try {
    const sizes: number[] = [];
    for (const compress of ['none', 'zlib@openssh.com']) {
      const client = await connectTo(port, { compress: [compress] });
      let sent = 0;
      // deno-lint-ignore no-explicit-any
      const internals = client as any;
      const write = internals._writeToTransport.bind(client);
      internals._writeToTransport = (data: Uint8Array) => {
        sent += data.length;
        return write(data);
      };
      const data = new Uint8Array(1024 * 1024);
      assertEquals(await echo(client, data), data);
      sizes.push(sent);
      await end(client);
    }
    assertLess(sizes[1], sizes[0] / 20);
  } finally {
    await server.close();
  }
});
