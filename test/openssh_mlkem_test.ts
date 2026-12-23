/**
 * The post-quantum key exchange `mlkem768x25519-sha256` against OpenSSH, which has
 * it from 9.9 on. $OPENSSH_PREFIX names an installation to use instead of the
 * system's; skipped when neither has it.
 */

import { assertEquals, assertGreater, assertStringIncludes } from '@std/assert';
import { generateKeyPair } from '../src/keygen.ts';
import { Server } from '../src/server.ts';
import { generateTestHostKeyEd25519 } from './integration_helpers.ts';
import { connect, readAll, SSHD, startSshd, USER } from './sshd_helpers.ts';

const MLKEM = 'mlkem768x25519-sha256';
const PREFIX = Deno.env.get('OPENSSH_PREFIX');
const SSH = PREFIX ? `${PREFIX}/bin/ssh` : 'ssh';
const SSHD_PATH = PREFIX ? `${PREFIX}/sbin/sshd` : SSHD;

async function hasMlkem(): Promise<boolean> {
  try {
    const { stdout } = await new Deno.Command(SSH, { args: ['-Q', 'kex'] }).output();
    return new TextDecoder().decode(stdout).split('\n').includes(MLKEM);
  } catch (e) {
    if (PREFIX) throw e;
    return false;
  }
}

const mlkem = await hasMlkem();
if (PREFIX && !mlkem) throw new Error(`${SSH} does not have ${MLKEM}`);

const SIZE = 3 * 1024 * 1024;

Deno.test({
  name: 'openssh mlkem: ssh chooses it by default, rekeys with it and does not warn',
  ignore: !mlkem,
  async fn() {
    const hostKey = await generateTestHostKeyEd25519();
    const key = await generateKeyPair('ed25519');
    const keyFile = await Deno.makeTempFile({ prefix: 'ssh2-mlkem-' });
    await Deno.writeTextFile(keyFile, key.private);

    const kex: string[] = [];
    const server = new Server({ hostKeys: [hostKey.parsedKey] });
    server.on('connection', (conn) => {
      conn.on('error', () => {});
      conn.on('handshake', (negotiated) => kex.push(negotiated.kex));
      conn.on('authentication', (ctx) => {
        if (ctx.method === 'publickey') ctx.accept();
        else ctx.reject(['publickey']);
      });
      conn.on('session', (accept) => {
        accept()?.on('exec', (accept) => {
          const stream = accept();
          if (!stream) return;
          stream.write(new Uint8Array(SIZE).fill(65));
          stream.exit(0);
          stream.end();
        });
      });
    });
    await server.listen(0, '127.0.0.1');

    try {
      const { code, stdout, stderr } = await new Deno.Command(SSH, {
        args: [
          ...['-F', '/dev/null', '-i', keyFile, '-p', `${server.address()!.port}`],
          ...['-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10'],
          ...['-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null'],
          ...['-o', 'RekeyLimit=1M', 'someone@127.0.0.1', 'data'],
        ],
        stdin: 'null',
      }).output();
      const messages = new TextDecoder().decode(stderr);

      assertEquals(code, 0, messages);
      assertEquals(stdout.length, SIZE);
      assertEquals(messages.includes('post-quantum'), false, messages);
      assertGreater(kex.length, 1, 'no rekey');
      assertEquals(new Set(kex), new Set([MLKEM]));
    } finally {
      await server.close();
      await Deno.remove(keyFile);
    }
  },
  sanitizeResources: false,
  sanitizeOps: false,
});

Deno.test({
  name: 'openssh mlkem: the client chooses it by default with sshd, and rekeys with it',
  ignore: !mlkem || !SSHD_PATH || !USER,
  async fn() {
    const key = await generateKeyPair('ed25519');
    const sshd = await startSshd([key.public], SSHD_PATH, ['RekeyLimit 1M']);
    try {
      const kex: string[] = [];
      const client = await connect(sshd.port, key.private, (algorithm) => kex.push(algorithm));
      const channel = await client.exec(`head -c ${SIZE} /dev/zero | tr '\\0' A; echo end`);
      const out = await readAll(channel.readable);
      assertEquals(out.length, SIZE + 4);
      assertStringIncludes(out.slice(-5), 'Aend');
      client.end();

      assertGreater(kex.length, 1, 'no rekey');
      assertEquals(new Set(kex), new Set([MLKEM]));
    } finally {
      await sshd.stop();
    }
  },
});
