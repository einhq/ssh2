/**
 * An OpenSSH sshd to connect to, and a connection of the client to it.
 */

import { type AlgorithmConfig, Client } from '../src/client.ts';

/** The system's sshd, if it has one. */
export const SSHD = ['/usr/sbin/sshd', '/usr/bin/sshd'].find((p) => {
  try {
    return Deno.statSync(p).isFile;
  } catch {
    return false;
  }
});
export const USER = Deno.env.get('USER');
// internal-sftp needs a privileged sshd; an unprivileged one refuses the subsystem
const SFTP_SERVER =
  ['/usr/lib/openssh/sftp-server', '/usr/libexec/openssh/sftp-server', '/usr/libexec/sftp-server']
    .find((p) => {
      try {
        return Deno.statSync(p).isFile;
      } catch {
        return false;
      }
    }) ?? 'internal-sftp';

export interface Sshd {
  port: number;
  dir: string;
  stop(): Promise<void>;
}

async function freePort(): Promise<number> {
  const l = Deno.listen({ hostname: '127.0.0.1', port: 0 });
  const port = (l.addr as Deno.NetAddr).port;
  l.close();
  return port;
}

/**
 * Start `sshd` for the current user on a random port of 127.0.0.1, with the given
 * public keys authorized and `config` added to its configuration.
 */
export async function startSshd(
  authorizedKeys: string[],
  sshd: string = SSHD!,
  config: string[] = [],
): Promise<Sshd> {
  const dir = await Deno.makeTempDir({ prefix: 'ssh2-sshd-' });
  const hostKey = `${dir}/host_ed25519`;
  await new Deno.Command('ssh-keygen', {
    args: ['-q', '-t', 'ed25519', '-N', '', '-f', hostKey],
    stdout: 'null',
    stderr: 'null',
  }).output();
  await Deno.writeTextFile(`${dir}/authorized_keys`, authorizedKeys.join('\n') + '\n');

  const port = await freePort();
  await Deno.writeTextFile(
    `${dir}/sshd_config`,
    [
      `Port ${port}`,
      'ListenAddress 127.0.0.1',
      `HostKey ${hostKey}`,
      `PidFile ${dir}/sshd.pid`,
      `AuthorizedKeysFile ${dir}/authorized_keys`,
      'StrictModes no',
      'UsePAM no',
      'PasswordAuthentication no',
      'KbdInteractiveAuthentication no',
      'PubkeyAuthentication yes',
      `Subsystem sftp ${SFTP_SERVER}`,
      'LogLevel ERROR',
      ...config,
    ].join('\n') + '\n',
  );

  const child = new Deno.Command(sshd, {
    args: ['-D', '-e', '-f', `${dir}/sshd_config`],
    stdout: 'null',
    stderr: 'piped',
  }).spawn();

  // Wait until it accepts connections
  const deadline = Date.now() + 5000;
  while (true) {
    try {
      const conn = await Deno.connect({ hostname: '127.0.0.1', port });
      conn.close();
      break;
    } catch {
      if (Date.now() > deadline) {
        try {
          child.kill();
        } catch { /* it exited by itself, and its stderr says why */ }
        const err = await readAll(child.stderr);
        throw new Error(`sshd did not start: ${err}`);
      }
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  return {
    port,
    dir,
    async stop() {
      try {
        child.kill('SIGTERM');
      } catch { /* already gone */ }
      await child.stderr.cancel().catch(() => {});
      await child.status;
      await Deno.remove(dir, { recursive: true });
    },
  };
}

export async function readAll(stream: ReadableStream<Uint8Array>): Promise<string> {
  let text = '';
  const decoder = new TextDecoder();
  for await (const chunk of stream) text += decoder.decode(chunk, { stream: true });
  return text + decoder.decode();
}

/** Connect as the current user; `onKex` gets the key exchange algorithm of every handshake. */
export async function connect(
  port: number,
  privateKey: string,
  onKex?: (algorithm: string) => void,
  algorithms?: AlgorithmConfig,
): Promise<Client> {
  const client = new Client();
  if (onKex) client.on('handshake', (negotiated) => onKex(negotiated.kex));
  await client.connect({
    host: '127.0.0.1',
    port,
    username: USER,
    privateKey,
    algorithms,
    readyTimeout: 10000,
    hostVerifier: () => true,
    debug: Deno.env.get('DBG') ? (m: string) => console.log('[C]', m) : undefined,
  });
  return client;
}
