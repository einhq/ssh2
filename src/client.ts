/**
 * SSH2 Client
 *
 * High-level SSH client for connecting to SSH servers.
 * Supports password, public key, agent, and keyboard-interactive authentication.
 */

import type { Transport } from './adapters/types.ts';
import { type Agent, AgentContext, createAgent, isAgent } from './agent.ts';
import { serveAgent } from './agent-forward.ts';
import {
  Channel,
  type ChannelInfo,
  type ClientChannel,
  MAX_WINDOW,
  PACKET_SIZE,
  WINDOW_THRESHOLD,
} from './Channel.ts';
import { notifyWindowAdjust } from './channel-window.ts';
import { hash } from './crypto/mod.ts';
import {
  CHANNEL_EXTENDED_DATATYPE,
  CHANNEL_OPEN_FAILURE,
  DEFAULT_CIPHER,
  DEFAULT_COMPRESSION,
  DEFAULT_KEX,
  DEFAULT_MAC,
  DEFAULT_SERVER_HOST_KEY,
  DISCONNECT_REASON,
  DISCONNECT_REASON_BY_VALUE,
  SUPPORTED_CIPHER,
  SUPPORTED_COMPRESSION,
  SUPPORTED_KEX,
  SUPPORTED_MAC,
  SUPPORTED_SERVER_HOST_KEY,
} from './protocol/constants.ts';
import type { NegotiatedAlgorithms } from './protocol/kex.ts';
import { type ParsedKey, parseKey } from './protocol/keyParser.ts';
import { Protocol, type ProtocolConfig } from './protocol/Protocol.ts';
import { SFTP } from './protocol/sftp/mod.ts';
import { encodeTerminalModes, makeBufferParser } from './protocol/utils.ts';
import {
  ChannelManager,
  type ChannelOrCallback,
  generateAlgorithmList,
  onChannelClose,
  onChannelOpenFailure,
} from './utils.ts';
import { EventEmitter } from './utils/events.ts';
import { transportChunks } from './utils/transport-read.ts';
import { coalesceTransportWrite } from './utils/transport-write.ts';

const STDERR = CHANNEL_EXTENDED_DATATYPE.STDERR;
const bufferParser = makeBufferParser();

/**
 * Algorithm configuration
 */
export interface AlgorithmConfig {
  kex?: string[];
  serverHostKey?: string[];
  cipher?: string[];
  hmac?: string[];
  compress?: string[];
}

/**
 * Authentication method types
 */
export type AuthMethod =
  | 'none'
  | 'password'
  | 'publickey'
  | 'agent'
  | 'keyboard-interactive'
  | 'hostbased';

/**
 * Authentication request for password
 */
export interface PasswordAuth {
  type: 'password';
  username: string;
  /** The password, or a provider asked up to `passwordAttempts` times */
  password: string | PasswordProvider;
}

/**
 * Authentication request for public key
 */
export interface PublicKeyAuth {
  type: 'publickey';
  username: string;
  /** The private key */
  key: ParsedKey;
}

/**
 * Authentication request for agent: each of its keys is tried, in the agent's order
 */
export interface AgentAuth {
  type: 'agent';
  username: string;
  agent: Agent | string;
}

/**
 * Authentication request for keyboard-interactive
 */
export interface KeyboardInteractiveAuth {
  type: 'keyboard-interactive';
  username: string;
  /**
   * Answers the server's prompts; the ready timeout does not run until it does. Without
   * it they are emitted as 'keyboard-interactive'.
   */
  prompt?: (
    name: string,
    instructions: string,
    lang: string,
    prompts: Array<{ prompt: string; echo: boolean }>,
    finish: (responses: string[]) => void,
  ) => void;
}

/**
 * Authentication request for hostbased
 */
export interface HostbasedAuth {
  type: 'hostbased';
  username: string;
  key: ParsedKey;
  localHostname: string;
  localUsername: string;
}

/**
 * Authentication request for none
 */
export interface NoneAuth {
  type: 'none';
  username: string;
}

/** Union type of all supported SSH authentication methods. */
export type AuthRequest =
  | PasswordAuth
  | PublicKeyAuth
  | AgentAuth
  | KeyboardInteractiveAuth
  | HostbasedAuth
  | NoneAuth;

/**
 * What an authentication handler chooses from
 */
export interface AuthContext {
  /** The username of the configuration */
  username: string;
  /** The method just tried; undefined when nothing has been */
  method?: AuthMethod;
  /** Whether the server accepted that method and wants another one as well */
  partialSuccess: boolean;
  /**
   * The methods the server says can go on, by their names in the protocol (an agent's keys
   * are 'publickey'). Empty before the first attempt, which 'none' can be to learn them.
   */
  allowed: string[];
}

/**
 * Chooses the next authentication attempt: the name of a method, which is tried with what
 * the configuration has for it, a request with credentials of its own, or `false` to give
 * up. It is called before the first attempt and after each one the server did not let the
 * user in on. The ready timeout does not run until it answers.
 */
export type AuthHandler = (
  context: AuthContext,
  callback: (nextAuth: AuthMethod | AuthRequest | false) => void,
) => void;

/**
 * Supplies a password for password auth; `attempt` counts from 1
 */
export type PasswordProvider = (attempt: number) => string | false | Promise<string | false>;

/**
 * Client connection configuration
 */
export interface ClientConfig {
  /** Hostname or IP to connect to */
  host?: string;
  /** Alias for host */
  hostname?: string;
  /** Port number (default: 22) */
  port?: number;
  /** Username for authentication */
  username?: string;
  /** Alias for username */
  user?: string;
  /**
   * Password for authentication, or a provider asked for one each time password
   * auth is attempted (return `false` to skip password auth). A provider is asked
   * again after a rejected password, up to `passwordAttempts` times; the ready
   * timeout does not run while it is pending, so it may prompt a person.
   */
  password?: string | PasswordProvider;
  /** How many times a password provider is asked before giving up (default: 3) */
  passwordAttempts?: number;
  /** Private key for authentication */
  privateKey?: string | Uint8Array;
  /** Passphrase for encrypted private key */
  passphrase?: string;
  /** SSH agent for authentication */
  agent?: Agent | string;
  /**
   * Forward the agent to every command and shell that does not say otherwise: programs on
   * the server can then list its keys and sign with them, while the connection lasts
   */
  agentForward?: boolean;
  /** Try keyboard-interactive authentication */
  tryKeyboard?: boolean;
  /**
   * The methods to try instead of the client's own, in order, each with what the
   * configuration has for it; or a function that chooses each attempt. In a list, a method
   * with nothing configured or that the server does not allow is passed over.
   */
  authHandler?: AuthHandler | AuthMethod[];
  /** Local hostname for hostbased auth */
  localHostname?: string;
  /** Local username for hostbased auth */
  localUsername?: string;
  /** Algorithm preferences */
  algorithms?: AlgorithmConfig;
  /** Ready timeout in milliseconds */
  readyTimeout?: number;
  /** Keepalive interval in milliseconds */
  keepaliveInterval?: number;
  /** Max keepalive failures before disconnect */
  keepaliveCountMax?: number;
  /** Custom identification string */
  ident?: string;
  /** Host key verifier - return true/false or a Promise resolving to boolean */
  hostVerifier?: (key: Uint8Array | string) => boolean | Promise<boolean>;
  /** Hash algorithm for host key verification */
  hostHash?: 'md5' | 'sha1' | 'sha256' | 'sha512';
  /** Debug logging function */
  debug?: (msg: string) => void;
  /** Pre-connected transport */
  transport?: Transport;
}

/**
 * Exec options
 */
export interface ExecOptions {
  /** Environment variables */
  env?: Record<string, string>;
  /** Pseudo-TTY settings */
  pty?: PtyOptions | boolean;
  /**
   * Forward the agent (default: the connection's `agentForward`). OpenSSH's sshd gives an
   * agent once forwarded to every later command on the connection
   */
  agentForward?: boolean;
}

/**
 * PTY options
 */
export interface PtyOptions {
  rows?: number;
  cols?: number;
  height?: number;
  width?: number;
  term?: string;
  /**
   * Terminal modes by their names in `TERMINAL_MODE`, such as `{ ECHO: 0, VINTR: 3 }`. A name
   * that is not there, or a value that is not a uint32, rejects the call
   */
  modes?: Record<string, number>;
}

/**
 * Shell options
 */
export interface ShellOptions {
  /** Environment variables */
  env?: Record<string, string>;
  /** Pseudo-TTY settings */
  pty?: PtyOptions | boolean;
  /** Forward the agent (default: the connection's `agentForward`) */
  agentForward?: boolean;
}

/**
 * Forward options
 */
export interface ForwardOptions {
  /** Remote bind address */
  bindAddr: string;
  /** Remote bind port */
  bindPort: number;
}

/**
 * Client events
 */
export interface ClientEvents {
  ready: [];
  error: [Error];
  end: [];
  close: [];
  banner: [string];
  greeting: [string];
  handshake: [NegotiatedAlgorithms];
  rekey: [];
  /**
   * The server wants a new password before it lets the user in: the prompt it sent, and
   * a function to answer with the new one, or with `false` to go on without password auth.
   * The ready timeout does not run until it is answered. Without a listener the client goes
   * on to its next auth method.
   */
  'change password': [string, (newPassword: string | false) => void];
  'keyboard-interactive': [
    string,
    string,
    string,
    Array<{ prompt: string; echo: boolean }>,
    (responses: string[]) => void,
  ];
  'tcp connection': [unknown, () => Channel, () => void];
  'unix connection': [unknown, () => Channel, () => void];
}

/**
 * SSH Client
 *
 * High-level API for SSH connections.
 */
export class Client extends EventEmitter<ClientEvents> {
  private _transport?: Transport;
  private _protocol?: Protocol;
  private _chanMgr: ChannelManager;
  private _callbacks: Array<(err: Error | boolean, data?: Uint8Array) => void> = [];
  private _forwarding: Map<string, boolean> = new Map();
  private _readyTimeout?: ReturnType<typeof setTimeout>;
  private _keepaliveTimer?: ReturnType<typeof setInterval>;
  private _keepaliveCount = 0;
  private _agent?: Agent;
  private _agentCtx?: AgentContext;
  private _agentKey?: ParsedKey;
  private _privateKey?: ParsedKey;
  private _remoteVer?: string;
  /** Our auth attempts not yet made, in order; unused with an authHandler function */
  private _authPending: AuthRequest[] = [];
  /** The auth attempt under way, or the last one */
  private _auth?: AuthRequest;
  /** What the server's last refusal said: the methods that can go on, and partial success */
  private _authAllowed: string[] = [];
  private _authPartial = false;
  private _passwordAttempt = 0;
  /** The password last sent, which a password change repeats */
  private _passwordSent = '';
  /** Signature algorithms the server accepts for user auth (RFC 8308 server-sig-algs) */
  private _serverSigAlgs?: string[];
  /** Signature algorithm of the outstanding publickey query */
  private _pkAlgo?: string;
  private _readyDeadline = 0;
  /** Pending CHANNEL_SUCCESS/FAILURE replies per local channel id, in request order */
  private _chanReplies = new Map<number, Array<(ok: boolean) => void>>();
  private _exchanges = 0;
  /** Whether the server was asked to forward the agent, and so may open channels to it */
  private _agentForwarding = false;
  private _config:
    & Required<
      Pick<
        ClientConfig,
        'host' | 'port' | 'username' | 'readyTimeout' | 'keepaliveInterval' | 'keepaliveCountMax'
      >
    >
    & ClientConfig;

  constructor() {
    super();
    this._chanMgr = new ChannelManager();
    this._config = {
      host: 'localhost',
      port: 22,
      username: '',
      readyTimeout: 20000,
      keepaliveInterval: 0,
      keepaliveCountMax: 3,
    };
  }

  /**
   * Connect to an SSH server
   */
  async connect(config: ClientConfig): Promise<void> {
    // Parse configuration
    this._config = {
      ...this._config,
      host: config.hostname || config.host || 'localhost',
      port: config.port || 22,
      username: config.username || config.user || '',
      readyTimeout: config.readyTimeout ?? 20000,
      keepaliveInterval: config.keepaliveInterval ?? 0,
      keepaliveCountMax: config.keepaliveCountMax ?? 3,
      ...config,
    };

    if (typeof this._config.username !== 'string') {
      throw new Error('Invalid username');
    }

    // Parse private key if provided
    if (config.privateKey) {
      let key: ParsedKey | Error;
      if (config.passphrase) {
        key = await parseKey(config.privateKey, config.passphrase);
      } else {
        key = parseKey(config.privateKey);
      }
      if (key instanceof Error) {
        throw new Error(`Cannot parse privateKey: ${key.message}`);
      }
      const privateKey = Array.isArray(key) ? key[0] : key;
      if (privateKey.getPrivatePEM() === null) {
        throw new Error('privateKey value does not contain a (valid) private key');
      }
      this._privateKey = privateKey;
    }

    // Set up agent
    if (typeof config.agent === 'string' && config.agent.length) {
      this._agent = createAgent(config.agent);
    } else if (isAgent(config.agent)) {
      this._agent = config.agent;
    }

    if (config.agentForward && !this._agent) {
      throw new Error('You must set a valid agent to allow agent forwarding');
    }

    this._agentForwarding = false;

    // Build algorithm offer
    const algorithms = this._buildAlgorithms(config.algorithms);

    // Set up host verifier
    const hostVerifier = this._buildHostVerifier(config);

    // Without a hostVerifier the server host key is accepted unconditionally,
    // which leaves the connection open to man-in-the-middle attacks. Surface
    // this rather than failing silently: through the debug hook if one is set,
    // otherwise as a one-time console warning.
    if (!config.hostVerifier) {
      const msg = 'ssh2-ts: no hostVerifier configured — the server host key is ' +
        'NOT verified, leaving the connection vulnerable to man-in-the-middle ' +
        'attacks. Provide a `hostVerifier` to enable host key verification.';
      if (config.debug) config.debug(msg);
      else console.warn(msg);
    }

    // Get or create transport
    this._releaseWriter();
    if (config.transport) {
      this._transport = config.transport;
    } else {
      // Use Deno transport
      const { denoTransport } = await import('./adapters/deno.ts');
      this._transport = await denoTransport.connect({
        host: this._config.host,
        port: this._config.port,
        timeout: this._config.readyTimeout,
      });
    }

    // The rest of the handshake and auth shares what is left of readyTimeout
    this._readyDeadline = Date.now() +
      (this._config.readyTimeout > 0 ? this._config.readyTimeout : 0);
    this._armReadyTimeout();

    // Set up protocol
    this._setupProtocol(algorithms, hostVerifier, config.debug);

    // Start reading from transport
    this._startReading();

    // Start protocol (send identification string)
    this._protocol!.start?.();

    // Wait for authentication to complete
    await new Promise<void>((resolve, reject) => {
      const cleanup = () => {
        this.removeListener('ready', onReady);
        this.removeListener('error', onError);
        this.removeListener('close', onClose);
      };
      const onReady = () => {
        cleanup();
        resolve();
      };
      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };
      const onClose = () => {
        cleanup();
        reject(new Error('Connection closed before authentication completed'));
      };
      this.once('ready', onReady);
      this.once('error', onError);
      this.once('close', onClose);
    });
  }

  /**
   * (Re)start the ready timer for whatever is left until the ready deadline
   */
  private _armReadyTimeout() {
    if (this._readyTimeout) {
      clearTimeout(this._readyTimeout);
      this._readyTimeout = undefined;
    }
    if (this._config.readyTimeout <= 0) return;

    const remaining = Math.max(0, this._readyDeadline - Date.now());
    this._readyTimeout = setTimeout(() => {
      this._readyTimeout = undefined;
      const err = new Error('Timed out while waiting for handshake') as Error & {
        level: string;
      };
      err.level = 'client-timeout';
      this.emit('error', err);
      this.end();
    }, remaining);
  }

  /**
   * Run something that may wait on a person (a host key question, a password,
   * an agent asking for a passphrase) with the ready timeout paused
   */
  private async _whilePaused<T>(fn: () => T | Promise<T>): Promise<T> {
    const deadlineLeft = this._readyDeadline - Date.now();
    if (this._readyTimeout) {
      clearTimeout(this._readyTimeout);
      this._readyTimeout = undefined;
    }
    try {
      return await fn();
    } finally {
      const open = this._protocol && !this._transport?.closed;
      if (open && this._config.readyTimeout > 0 && this._readyDeadline > 0) {
        this._readyDeadline = Date.now() + Math.max(deadlineLeft, 0);
        this._armReadyTimeout();
      }
    }
  }

  /**
   * Ask a callback-style function that may wait on a person, with the ready timeout paused.
   * Rejects when it throws, or returns a promise that rejects.
   */
  private _ask<T>(ask: (answer: (value: T) => void) => unknown): Promise<T> {
    return this._whilePaused(() =>
      new Promise<T>((resolve, reject) => {
        Promise.resolve(ask(resolve)).catch(reject);
      })
    );
  }

  /**
   * Build algorithm configuration
   */
  private _buildAlgorithms(config?: AlgorithmConfig) {
    const cs = {
      cipher: config?.cipher
        ? generateAlgorithmList(config.cipher, DEFAULT_CIPHER, SUPPORTED_CIPHER)
        : DEFAULT_CIPHER,
      mac: config?.hmac
        ? generateAlgorithmList(config.hmac, DEFAULT_MAC, SUPPORTED_MAC)
        : DEFAULT_MAC,
      compress: config?.compress
        ? generateAlgorithmList(config.compress, DEFAULT_COMPRESSION, SUPPORTED_COMPRESSION)
        : DEFAULT_COMPRESSION,
      lang: [] as string[],
    };

    return {
      // Always include kex-strict-c-v00@openssh.com for strict KEX, OpenSSH's extension
      kex:
        (config?.kex ? generateAlgorithmList(config.kex, DEFAULT_KEX, SUPPORTED_KEX) : DEFAULT_KEX)
          .concat(['ext-info-c', 'kex-strict-c-v00@openssh.com']),
      serverHostKey: config?.serverHostKey
        ? generateAlgorithmList(
          config.serverHostKey,
          DEFAULT_SERVER_HOST_KEY,
          SUPPORTED_SERVER_HOST_KEY,
        )
        : DEFAULT_SERVER_HOST_KEY,
      cs,
      sc: cs, // Server-to-client uses same algorithms as client-to-server
    };
  }

  /**
   * Build host verifier function
   */
  private _buildHostVerifier(config: ClientConfig) {
    if (!config.hostVerifier) return undefined;

    const verifier = config.hostVerifier;
    const hashAlgo = config.hostHash;

    return async (key: Uint8Array): Promise<boolean> => {
      let keyData: Uint8Array | string = key;
      if (hashAlgo) {
        const hashed = await hash(hashAlgo, key);
        // Convert to hex string
        keyData = Array.from(hashed)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }

      // A verifier may ask a person about an unknown host
      return await this._whilePaused(() => verifier(keyData));
    };
  }

  /**
   * Set up protocol handlers
   */
  private _setupProtocol(
    algorithms: ReturnType<typeof this._buildAlgorithms>,
    hostVerifier: ((key: Uint8Array) => boolean | Promise<boolean>) | undefined,
    debug?: (msg: string) => void,
  ) {
    const config: ProtocolConfig = {
      server: false,
      ident: this._config.ident,
      offer: algorithms,
      onWrite: (data) => {
        this._writeToTransport(data);
      },
      onError: (err) => {
        this._clearTimers();
        this.emit('error', err);
        this.end();
      },
      onHeader: (header) => {
        this._remoteVer = header.greeting;
        if (header.greeting) {
          this.emit('greeting', header.greeting);
        }
      },
      onHandshakeComplete: (algorithms) => {
        this._exchanges++;
        this.emit('handshake', algorithms);
        if (this._exchanges === 1) {
          // Request user auth service only on first handshake
          this._protocol!.service('ssh-userauth');
        } else {
          // Emit rekey event on subsequent handshakes
          this.emit('rekey');
        }
      },
      debug,
      hostVerifier,
    };

    this._protocol = new Protocol(config);

    // Set up message handlers
    this._setupMessageHandlers();
  }

  /**
   * Set up protocol message handlers
   */
  private _setupMessageHandlers() {
    if (!this._protocol) return;

    const handlers = this._protocol._handlers;

    handlers.DISCONNECT = (_p, reason, desc) => {
      if (reason !== DISCONNECT_REASON.BY_APPLICATION) {
        const description = desc || DISCONNECT_REASON_BY_VALUE[reason] ||
          `Unexpected disconnection: ${reason}`;
        const err = new Error(description) as Error & { code: number };
        err.code = reason;
        this.emit('error', err);
      }
      this.end();
    };

    handlers.SERVICE_ACCEPT = (_p, name) => {
      if (name === 'ssh-userauth') {
        this._startAuth();
      }
    };

    handlers.USERAUTH_BANNER = (_p, msg) => {
      this.emit('banner', msg);
    };

    handlers.USERAUTH_SUCCESS = () => {
      this._clearTimers();
      this._startKeepalive();
      // Clear agent state
      this._agentCtx = undefined;
      this._agentKey = undefined;
      this.emit('ready');
    };

    handlers.EXT_INFO = (_p, exts) => {
      for (const ext of exts) {
        if (ext.name === 'server-sig-algs' && ext.algs) this._serverSigAlgs = ext.algs;
      }
    };

    handlers.USERAUTH_FAILURE = (_p, authMethods, partialSuccess) => {
      this._onAuthFailure(authMethods, partialSuccess);
    };

    handlers.USERAUTH_PK_OK = (_p, echoedAlgo, _keyData) => {
      // Sign with the algorithm we asked with; a server may echo the key type
      const keyAlgo = this._pkAlgo ?? echoedAlgo;
      // Server accepted our public key query, now send the actual auth with signature
      const auth = this._auth;
      const protocol = this._protocol;
      if (!auth || !protocol) return;
      if (this._agentCtx && this._agentKey) {
        // Use agent to sign; an agent may ask a person for a passphrase
        const agentKey = this._agentKey;
        const agentCtx = this._agentCtx;
        this._whilePaused(() =>
          protocol.authPKSignWithAgent(auth.username, agentKey, agentCtx, keyAlgo)
        ).catch((err: unknown) => {
          this._config.debug?.(`Agent sign error: ${(err as Error).message}`);
          // Try next agent key
          this._tryAgentAuth();
        });
      } else if (auth.type === 'publickey') {
        protocol.authPKSign(auth.username, auth.key, keyAlgo)
          .catch((err: unknown) => this._abortAuth(err));
      }
    };

    handlers.USERAUTH_PASSWD_CHANGEREQ = (_p, prompt) => {
      this._changePassword(prompt);
    };

    handlers.USERAUTH_INFO_REQUEST = (_p, name, instructions, prompts) => {
      // Server is requesting keyboard-interactive input
      const prompt = this._auth?.type === 'keyboard-interactive' ? this._auth.prompt : undefined;
      if (prompt) {
        const protocol = this._protocol;
        this._ask<string[]>((finish) => prompt(name, instructions, '', prompts, finish)).then(
          (responses) => protocol?.authInfoResponse(responses),
        ).catch((err: unknown) => this._abortAuth(err));
        return;
      }
      const finish = (responses: string[]) => {
        this._protocol?.authInfoResponse(responses);
      };
      // Emit keyboard-interactive event with name, instructions, lang, prompts, finish callback
      this.emit('keyboard-interactive', name, instructions, '', prompts, finish);
    };

    handlers.REQUEST_SUCCESS = (_p, data) => {
      if (this._callbacks.length) {
        this._callbacks.shift()!(false, data || undefined);
      }
    };

    handlers.REQUEST_FAILURE = () => {
      if (this._callbacks.length) {
        this._callbacks.shift()!(true);
      }
    };

    handlers.CHANNEL_OPEN = (_p, info) => {
      this._handleChannelOpen(info);
    };

    handlers.CHANNEL_OPEN_CONFIRMATION = (_p, info) => {
      this._handleChannelOpenConfirmation(info);
    };

    handlers.CHANNEL_OPEN_FAILURE = (_p, recipient, reason, description) => {
      const channel = this._chanMgr.get(recipient);
      if (typeof channel === 'function') {
        onChannelOpenFailure(this._chanMgr, recipient, { reason, description }, channel);
      }
    };

    // The window is what the server may send before it is told it can send more; data past
    // it would have to be held without bound, so the server is cut off.
    const overrun = () => {
      this._protocol?.disconnect(DISCONNECT_REASON.PROTOCOL_ERROR);
      this._transport?.close();
    };

    handlers.CHANNEL_DATA = (_p, recipient, data) => {
      const channel = this._chanMgr.get(recipient);
      if (typeof channel !== 'object' || channel === null) return;

      // Check if this is an SFTP instance (has push method and type is 'sftp')
      // deno-lint-ignore no-explicit-any
      const obj = channel as any;
      if (typeof obj.push === 'function' && obj.type === 'sftp') {
        if (data.length > obj.incoming.window) return overrun();
        // SFTP parses synchronously, so its window is replenished as it arrives
        obj.incoming.window -= data.length;
        if (obj.incoming.window <= WINDOW_THRESHOLD) {
          const amount = MAX_WINDOW - obj.incoming.window;
          obj.incoming.window += amount;
          this._protocol?.channelWindowAdjust(obj.outgoing.id, amount);
        }
        obj.push(data);
        return;
      }

      const chan = channel as Channel;
      if (data.length > chan.incoming.window) return overrun();

      chan.pushData(data);
    };

    handlers.CHANNEL_EXTENDED_DATA = (_p, recipient, data, type) => {
      if (type !== STDERR) return;

      const channel = this._chanMgr.get(recipient);
      if (typeof channel !== 'object' || channel === null) return;

      const chan = channel as Channel;
      if (data.length > chan.incoming.window) return overrun();

      chan.pushData(data, true);
    };

    handlers.CHANNEL_WINDOW_ADJUST = (_p, recipient, amount) => {
      const channel = this._chanMgr.get(recipient);
      if (typeof channel !== 'object' || channel === null) return;

      // deno-lint-ignore no-explicit-any
      const obj = channel as any;
      if (typeof obj.push === 'function' && obj.type === 'sftp') {
        obj.outgoing.window += amount;
        notifyWindowAdjust(obj.outgoing);
        return;
      }

      (channel as Channel).adjustWindow(amount);
    };

    handlers.CHANNEL_SUCCESS = (_p, recipient) => {
      this._resetKeepalive();
      this._chanReplies.get(recipient)?.shift()?.(true);
    };

    handlers.CHANNEL_FAILURE = (_p, recipient) => {
      this._resetKeepalive();
      this._chanReplies.get(recipient)?.shift()?.(false);
    };

    handlers.CHANNEL_REQUEST = (_p, recipient, type, wantReply, data) => {
      const channel = this._chanMgr.get(recipient);
      if (typeof channel !== 'object' || channel === null) return;

      // None of the requests that want an answer is one the client serves. OpenSSH's sshd
      // asks (keepalive@openssh.com) to learn whether the client is alive.
      const { id, state } = (channel as Channel).outgoing;
      if (wantReply && id !== undefined && (state === 'open' || state === 'eof')) {
        this._protocol?.channelFailure(id);
      }

      const chan = channel as Channel;
      if (type === 'exit-status' && typeof data === 'number') {
        chan.handleExitStatus(data);
      } else if (type === 'exit-signal' && typeof data === 'object' && data !== null) {
        const signalData = data as { signal: string; coreDumped: boolean; errorMessage: string };
        chan.handleExitSignal(
          `SIG${signalData.signal}`,
          signalData.coreDumped,
          signalData.errorMessage,
        );
      }
    };

    handlers.CHANNEL_EOF = (_p, recipient) => {
      const channel = this._chanMgr.get(recipient);
      if (typeof channel !== 'object' || channel === null) return;

      // Check if this is an SFTP instance (has push method and type is 'sftp')
      // deno-lint-ignore no-explicit-any
      const obj = channel as any;
      if (typeof obj.push === 'function' && obj.type === 'sftp') {
        obj.push(null);
        return;
      }

      (channel as Channel).handleEOF();
    };

    handlers.CHANNEL_CLOSE = (_p, recipient) => {
      this._failChannelReplies(recipient);
      const channel = this._chanMgr.get(recipient);
      if (channel) {
        onChannelClose(this._chanMgr, recipient, channel as ChannelOrCallback);
      }
    };
  }

  /**
   * Start reading from transport
   */
  private async _startReading() {
    const transport = this._transport;
    if (!transport) return;

    try {
      for await (const chunk of transportChunks(transport)) {
        try {
          await this._protocol?.parse(chunk, 0, chunk.length);
        } catch (err) {
          this.emit('error', err as Error);
          this.end();
          break;
        }
      }
    } catch (err) {
      // Closing the transport on this side fails the read under way: an end, not an error
      if (!transport.closed) {
        this.emit('error', err as Error);
      }
    } finally {
      // Nothing more can be read, so the socket is closed whichever side ended it
      transport.close();
      this._clearTimers();
      this._cleanup(new Error('Connection lost'));
      this.emit('end');
      this.emit('close');
    }
  }

  /** Write queue for sequential writes */
  private _writeQueue: Uint8Array[] = [];
  private _writeInProgress = false;
  /** The transport's writer, held for the connection's life rather than taken per write. */
  private _writer: WritableStreamDefaultWriter<Uint8Array> | undefined;

  /**
   * Write data to transport (queued for sequential writes)
   */
  private _writeToTransport(data: Uint8Array): void {
    if (!this._transport || this._transport.closed) return;
    this._writeQueue.push(data);
    this._processWriteQueue();
  }

  /**
   * Process the write queue
   */
  private async _processWriteQueue(): Promise<void> {
    if (this._writeInProgress) {
      return;
    }
    if (!this._transport || this._transport.closed) return;

    this._writeInProgress = true;

    try {
      const writer = this._writer ??= this._transport.writable.getWriter();

      for (let i = 0; i < this._writeQueue.length;) {
        const { data, nextIndex } = coalesceTransportWrite(this._writeQueue, i);
        await writer.write(data);
        i = nextIndex;
      }
      this._writeQueue.length = 0;
    } catch (err) {
      // Clear the queue to prevent infinite recursion when transport is closed
      this._writeQueue.length = 0;
      this._releaseWriter();
      this.emit('error', err as Error);
    } finally {
      this._writeInProgress = false;
      // Check if more data arrived while we were processing
      if (this._writeQueue.length > 0) {
        this._processWriteQueue();
      } else if (this._closing && this._transport) {
        this._releaseWriter();
        this._transport.close();
        this._transport = undefined;
      }
    }
  }

  private _releaseWriter(): void {
    this._writer?.releaseLock();
    this._writer = undefined;
  }

  /**
   * Start authentication
   */
  private _startAuth() {
    const { authHandler, tryKeyboard } = this._config;
    // 'none' first to learn what the server allows, password last as OpenSSH does
    const methods: AuthMethod[] = Array.isArray(authHandler) ? authHandler : [
      'none',
      'publickey',
      'agent',
      'hostbased',
      ...(tryKeyboard ? ['keyboard-interactive' as const] : []),
      'password',
    ];

    this._authPending = methods.map((method) => this._configuredAuth(method))
      .filter((auth) => auth !== undefined);
    this._auth = undefined;
    this._authAllowed = [];
    this._authPartial = false;
    this._tryNextAuth();
  }

  /**
   * The attempt at a method with what the configuration has for it, if it has that
   */
  private _configuredAuth(method: AuthMethod): AuthRequest | undefined {
    const { username, password, localHostname, localUsername } = this._config;
    const key = this._privateKey;
    switch (method) {
      case 'none':
      case 'keyboard-interactive':
        return { type: method, username };
      case 'publickey':
        return key && { type: method, username, key };
      case 'agent':
        return this._agent && { type: method, username, agent: this._agent };
      case 'hostbased':
        return key && localHostname && localUsername
          ? { type: method, username, key, localHostname, localUsername }
          : undefined;
      case 'password':
        return password === undefined ? undefined : { type: method, username, password };
    }
  }

  /**
   * The server rejected the current attempt: retry within the method while it
   * has more to offer (agent keys, password attempts), otherwise move on. An
   * authHandler function chooses anew once a method has succeeded in part.
   */
  private _onAuthFailure(allowed: string[], partialSuccess: boolean) {
    this._authAllowed = allowed;
    this._authPartial = partialSuccess;

    if (!partialSuccess || typeof this._config.authHandler !== 'function') {
      const auth = this._auth;
      if (auth?.type === 'agent' && this._agentCtx && allowed.includes('publickey')) {
        this._tryAgentAuth();
        return;
      }

      if (
        auth?.type === 'password' &&
        typeof auth.password === 'function' &&
        this._passwordAttempt < (this._config.passwordAttempts ?? 3) &&
        allowed.includes('password')
      ) {
        this._tryPasswordAuth(auth);
        return;
      }
    }

    this._tryNextAuth();
  }

  /**
   * Make the next attempt: the one an authHandler function chooses, or the first of
   * ours that the server allows. Each of ours is made once; one that is not allowed
   * yet stays, as a server that wants two methods may allow it after the first.
   */
  private _tryNextAuth() {
    const { authHandler } = this._config;
    if (typeof authHandler === 'function') {
      this._askAuthHandler(authHandler);
      return;
    }

    // Until the first failure (usually 'none') we do not know what the server allows
    const allowed = this._authAllowed;
    const next = this._authPending.findIndex(({ type }) =>
      allowed.length === 0 || allowed.includes(type === 'agent' ? 'publickey' : type)
    );
    if (next === -1) this._failAuth();
    else this._sendAuth(this._authPending.splice(next, 1)[0]);
  }

  /**
   * Make the attempt that an authHandler function chooses
   */
  private async _askAuthHandler(authHandler: AuthHandler) {
    const protocol = this._protocol;
    const context: AuthContext = {
      username: this._config.username,
      method: this._auth?.type,
      partialSuccess: this._authPartial,
      allowed: [...this._authAllowed],
    };
    try {
      const next = await this._ask<AuthMethod | AuthRequest | false>((answer) =>
        authHandler(context, answer)
      );
      if (!protocol || this._protocol !== protocol) return;

      if (next === false) {
        this._failAuth();
        return;
      }
      const auth = typeof next === 'string' ? this._configuredAuth(next) : next;
      if (!auth) throw new Error(`authHandler chose '${next}', which nothing is configured for`);
      this._sendAuth(auth);
    } catch (err) {
      if (this._protocol === protocol) this._abortAuth(err);
    }
  }

  /**
   * Send an auth attempt
   */
  private _sendAuth(auth: AuthRequest) {
    const protocol = this._protocol;
    if (!protocol) return;

    this._auth = auth;
    this._agentCtx = undefined;
    this._agentKey = undefined;
    this._passwordAttempt = 0;

    switch (auth.type) {
      case 'none':
        protocol.authNone(auth.username);
        break;
      case 'publickey':
        this._pkAlgo = this._keyAlgo(auth.key);
        protocol.authPK(auth.username, auth.key, this._pkAlgo);
        break;
      case 'agent':
        this._tryAgentAuth();
        break;
      case 'hostbased':
        protocol.authHostbased(auth.username, auth.key, auth.localHostname, auth.localUsername)
          .catch((err: unknown) => this._abortAuth(err));
        break;
      case 'keyboard-interactive':
        protocol.authKeyboard(auth.username);
        break;
      case 'password':
        this._tryPasswordAuth(auth);
        break;
    }
  }

  /**
   * End the connection: there is nothing more to authenticate with
   */
  private _failAuth() {
    const err = new Error('All configured authentication methods failed') as Error & {
      level: string;
    };
    err.level = 'client-authentication';
    this._abortAuth(err);
  }

  /**
   * End the connection with an error of the authentication
   */
  private _abortAuth(err: unknown) {
    this.emit('error', err instanceof Error ? err : new Error(String(err)));
    this.end();
  }

  /**
   * Send a password, asking the provider for it when there is one
   */
  private async _tryPasswordAuth({ username, password }: PasswordAuth) {
    const attempt = ++this._passwordAttempt;

    let value: string | false;
    if (typeof password === 'function') {
      try {
        value = await this._whilePaused(() => password(attempt));
      } catch (err) {
        this._abortAuth(err);
        return;
      }
      if (!this._protocol) return;
    } else {
      value = password;
    }

    if (value === false) {
      this._tryNextAuth();
      return;
    }
    this._passwordSent = value;
    this._protocol?.authPassword(username, value);
  }

  /**
   * Answer the server's demand for a new password with the one a 'change password'
   * listener gives, or go on to the next auth method when none does
   */
  private async _changePassword(prompt: string) {
    let value: string | false = false;
    if (this.listenerCount('change password') > 0) {
      value = await this._ask<string | false>((answer) =>
        this.emit('change password', prompt, answer)
      );
    } else {
      this._config.debug?.(
        "The server wants a new password, and nothing listens for 'change password'",
      );
    }
    if (!this._protocol) return;

    if (value === false) {
      this._tryNextAuth();
      return;
    }
    this._protocol.authPassword(
      this._auth?.username ?? this._config.username,
      this._passwordSent,
      value,
    );
  }

  /**
   * Signature algorithm for a user key: RSA keys sign with SHA-2 when the server
   * says (server-sig-algs) it accepts that, as OpenSSH 8.8+ refuses `ssh-rsa`
   */
  private _keyAlgo(key: ParsedKey): string {
    if (key.type !== 'ssh-rsa') return key.type;
    const algs = this._serverSigAlgs;
    if (algs?.includes('rsa-sha2-512')) return 'rsa-sha2-512';
    if (algs?.includes('rsa-sha2-256')) return 'rsa-sha2-256';
    return 'ssh-rsa';
  }

  /**
   * Try agent authentication with the agent's next key
   */
  private async _tryAgentAuth() {
    const auth = this._auth;
    if (auth?.type !== 'agent') return;

    try {
      if (!this._agentCtx) {
        this._agentCtx = new AgentContext(auth.agent);
        await this._agentCtx.init();
      }

      const key = this._agentCtx.nextKey();
      if (key) {
        this._agentKey = key;
        this._pkAlgo = this._keyAlgo(key);
        this._protocol?.authPK(auth.username, key, this._pkAlgo);
        return;
      }
    } catch (err) {
      this._config.debug?.(`Agent auth error: ${(err as Error).message}`);
    }

    // No more agent keys
    this._agentCtx = undefined;
    this._agentKey = undefined;
    this._tryNextAuth();
  }

  /**
   * Handle incoming channel open request
   */
  private _handleChannelOpen(info: {
    type: string;
    sender: number;
    window: number;
    packetSize: number;
    data?: unknown;
  }) {
    switch (info.type) {
      case 'forwarded-tcpip':
        this._handleForwardedTcpip(info);
        break;
      case 'forwarded-streamlocal@openssh.com':
        this._handleForwardedUnix(info);
        break;
      case 'auth-agent@openssh.com':
        this._handleForwardedAgent(info);
        break;
      default:
        // Reject unknown channel types
        this._protocol?.channelOpenFail(
          info.sender,
          CHANNEL_OPEN_FAILURE.UNKNOWN_CHANNEL_TYPE,
          'Unknown channel type',
          '',
        );
    }
  }

  /**
   * Handle forwarded TCP connection
   */
  private _handleForwardedTcpip(info: {
    sender: number;
    window: number;
    packetSize: number;
    data?: unknown;
  }) {
    const accept = () => this._acceptChannel(info);
    const reject = () => {
      this._protocol?.channelOpenFail(
        info.sender,
        CHANNEL_OPEN_FAILURE.ADMINISTRATIVELY_PROHIBITED,
        'Connection rejected',
        '',
      );
    };

    this.emit('tcp connection', info.data, accept, reject);
  }

  /**
   * Handle forwarded Unix connection
   */
  private _handleForwardedUnix(info: {
    sender: number;
    window: number;
    packetSize: number;
    data?: unknown;
  }) {
    const accept = () => this._acceptChannel(info);
    const reject = () => {
      this._protocol?.channelOpenFail(
        info.sender,
        CHANNEL_OPEN_FAILURE.ADMINISTRATIVELY_PROHIBITED,
        'Connection rejected',
        '',
      );
    };

    this.emit('unix connection', info.data, accept, reject);
  }

  /**
   * Answer a program on the server from the agent, if forwarding was asked for
   */
  private _handleForwardedAgent(info: { sender: number; window: number; packetSize: number }) {
    if (!this._agentForwarding || !this._agent) {
      this._protocol?.channelOpenFail(
        info.sender,
        CHANNEL_OPEN_FAILURE.ADMINISTRATIVELY_PROHIBITED,
        'Agent forwarding was not asked for',
        '',
      );
      return;
    }
    serveAgent(this._agent, this._acceptChannel(info), this._config.debug);
  }

  /**
   * Accept an incoming channel
   */
  private _acceptChannel(info: {
    sender: number;
    window: number;
    packetSize: number;
  }): Channel {
    const localId = this._chanMgr.add();
    if (localId === -1) {
      throw new Error('No available channel IDs');
    }

    const chanInfo: ChannelInfo = {
      type: 'forwarded',
      incoming: {
        id: localId,
        window: MAX_WINDOW,
        packetSize: PACKET_SIZE,
        state: 'open',
      },
      outgoing: {
        id: info.sender,
        window: info.window,
        packetSize: info.packetSize,
        state: 'open',
      },
    };

    const channel = new Channel(
      { _protocol: this._protocol! },
      chanInfo,
    );

    this._chanMgr.update(localId, channel);

    this._protocol?.channelOpenConfirm(
      info.sender,
      localId,
      MAX_WINDOW,
      PACKET_SIZE,
    );

    return channel;
  }

  /**
   * Handle channel open confirmation
   */
  private _handleChannelOpenConfirmation(info: {
    recipient: number;
    sender: number;
    window: number;
    packetSize: number;
  }) {
    const callback = this._chanMgr.get(info.recipient);
    if (typeof callback !== 'function') return;

    const chanInfo: ChannelInfo = {
      type: 'session',
      incoming: {
        id: info.recipient,
        window: MAX_WINDOW,
        packetSize: PACKET_SIZE,
        state: 'open',
      },
      outgoing: {
        id: info.sender,
        window: info.window,
        packetSize: info.packetSize,
        state: 'open',
      },
    };

    const channel = new Channel(
      { _protocol: this._protocol! },
      chanInfo,
    );

    this._chanMgr.update(info.recipient, channel);
    (callback as (err: Error | undefined, channel: Channel) => void)(undefined, channel);
  }

  /**
   * Start keepalive timer
   */
  private _startKeepalive() {
    if (this._config.keepaliveInterval <= 0) return;

    this._keepaliveCount = 0;
    this._keepaliveTimer = setInterval(() => {
      if (++this._keepaliveCount > this._config.keepaliveCountMax) {
        this._clearTimers();
        const err = new Error('Keepalive timeout') as Error & { level: string };
        err.level = 'client-timeout';
        this.emit('error', err);
        this.end();
        return;
      }

      this._callbacks.push(() => this._resetKeepalive());
      this._protocol?.ping();
    }, this._config.keepaliveInterval);
  }

  /**
   * Reset keepalive counter
   */
  private _resetKeepalive() {
    this._keepaliveCount = 0;
  }

  /**
   * Clear all timers
   */
  private _clearTimers() {
    if (this._readyTimeout) {
      clearTimeout(this._readyTimeout);
      this._readyTimeout = undefined;
    }
    if (this._keepaliveTimer) {
      clearInterval(this._keepaliveTimer);
      this._keepaliveTimer = undefined;
    }
  }

  /**
   * Open a new session channel
   */
  private _openChannel(
    type: string,
    callback: (err: Error | undefined, channel: Channel) => void,
  ) {
    const localId = this._chanMgr.add(callback as unknown as ChannelOrCallback);
    if (localId === -1) {
      callback(new Error('No available channel IDs'), undefined as unknown as Channel);
      return;
    }

    this._protocol?.channelOpen(type, localId, MAX_WINDOW, PACKET_SIZE);
  }

  /**
   * Wait for the reply to a want-reply request just sent on a channel. Replies
   * come back in request order, so every want-reply request must register one.
   */
  private _channelReply(localId: number): Promise<boolean> {
    return new Promise((resolve) => {
      let queue = this._chanReplies.get(localId);
      if (!queue) {
        queue = [];
        this._chanReplies.set(localId, queue);
      }
      queue.push(resolve);
    });
  }

  private _failChannelReplies(localId: number) {
    const queue = this._chanReplies.get(localId);
    this._chanReplies.delete(localId);
    for (const cb of queue ?? []) cb(false);
  }

  /**
   * Whether a command or shell gets the agent forwarded; throws without an agent to forward
   */
  private _forwardsAgent(options?: { agentForward?: boolean }): boolean {
    const forwards = options?.agentForward ?? this._config.agentForward ?? false;
    if (forwards && !this._agent) {
      throw new Error('You must set a valid agent to allow agent forwarding');
    }
    return forwards;
  }

  /**
   * Ask the server to forward the agent to what is about to run on a session's channel
   */
  private _requestAgentForwarding(channel: Channel) {
    this._agentForwarding = true;
    this._protocol?.authAgentRequest(channel.outgoing.id!);
    this._channelReply(channel.incoming.id!).then((ok) => {
      if (!ok) this._config.debug?.('The server refused to forward the agent');
    });
  }

  /**
   * Execute a command on the server
   */
  exec(command: string, options?: ExecOptions): Promise<ClientChannel> {
    return new Promise((resolve, reject) => {
      const agentForward = this._forwardsAgent(options);
      const ptyOpts = options?.pty === true ? {} : options?.pty;
      const modes = encodeTerminalModes(ptyOpts ? ptyOpts.modes : null);
      this._openChannel('session', (err, channel) => {
        if (err) return reject(err);

        // Send environment variables if specified
        if (options?.env) {
          for (const [name, value] of Object.entries(options.env)) {
            this._protocol?.env(channel.outgoing.id!, name, value);
          }
        }

        // Set up PTY if requested
        if (ptyOpts) {
          this._protocol?.pty(
            channel.outgoing.id!,
            ptyOpts.rows || 24,
            ptyOpts.cols || 80,
            ptyOpts.height || 480,
            ptyOpts.width || 640,
            ptyOpts.term || 'xterm',
            modes,
          );
        }

        if (agentForward) this._requestAgentForwarding(channel);

        // Execute command
        this._protocol?.exec(channel.outgoing.id!, command, true);
        channel.subtype = 'exec';
        // Resolve now rather than on the reply: a caller attaching listeners
        // after the await must not miss output or an exit status that arrives
        // right behind the reply. A refusal closes the channel.
        channel.accepted = this._channelReply(channel.incoming.id!).then((ok) => {
          if (!ok) channel.close();
          return ok;
        });
        resolve(channel as ClientChannel);
      });
    });
  }

  /**
   * Start an interactive shell
   */
  shell(options?: ShellOptions): Promise<ClientChannel> {
    return new Promise((resolve, reject) => {
      const agentForward = this._forwardsAgent(options);
      const ptyOpts = options?.pty === false
        ? null
        : (typeof options?.pty === 'object' ? options.pty : {});
      const modes = encodeTerminalModes(ptyOpts?.modes);
      this._openChannel('session', (err, channel) => {
        if (err) return reject(err);

        // Send environment variables if specified
        if (options?.env) {
          for (const [name, value] of Object.entries(options.env)) {
            this._protocol?.env(channel.outgoing.id!, name, value);
          }
        }

        // Set up PTY
        if (ptyOpts) {
          this._protocol?.pty(
            channel.outgoing.id!,
            ptyOpts.rows || 24,
            ptyOpts.cols || 80,
            ptyOpts.height || 480,
            ptyOpts.width || 640,
            ptyOpts.term || 'xterm',
            modes,
          );
        }

        if (agentForward) this._requestAgentForwarding(channel);

        // Start shell
        this._protocol?.shell(channel.outgoing.id!, true);
        channel.subtype = 'shell';
        // Resolve now rather than on the reply: a caller attaching listeners
        // after the await must not miss output or an exit status that arrives
        // right behind the reply. A refusal closes the channel.
        channel.accepted = this._channelReply(channel.incoming.id!).then((ok) => {
          if (!ok) channel.close();
          return ok;
        });
        resolve(channel as ClientChannel);
      });
    });
  }

  /**
   * Start an SFTP session
   */
  sftp(): Promise<SFTP> {
    return new Promise((resolve, reject) => {
      this._openChannel('session', (err, channel) => {
        if (err) return reject(err);

        // Create channel info for SFTP (with required id fields)
        const chanInfo = {
          type: 'sftp',
          incoming: {
            id: channel.incoming.id!,
            window: channel.incoming.window,
            packetSize: channel.incoming.packetSize,
            state: channel.incoming.state,
          },
          outgoing: {
            id: channel.outgoing.id!,
            window: channel.outgoing.window,
            packetSize: channel.outgoing.packetSize,
            state: channel.outgoing.state,
          },
        };

        // Get remote ident for OpenSSH detection
        const remoteIdent = this._protocol?.remoteIdent;
        const remoteIdentStr = remoteIdent ? new TextDecoder().decode(remoteIdent) : undefined;

        // Create SFTP instance
        const sftp = new SFTP(
          {
            protocol: this._protocol!,
            remoteIdentRaw: remoteIdentStr,
          },
          chanInfo,
          { debug: this._config.debug },
        );

        // Update channel manager with SFTP instance
        this._chanMgr.update(channel.incoming.id!, sftp as unknown as Channel);

        // Set up event handlers
        const onReady = () => {
          removeListeners();
          resolve(sftp);
        };

        const onError = (err: Error) => {
          removeListeners();
          reject(err);
        };

        const onClose = () => {
          removeListeners();
          reject(new Error('SFTP session closed unexpectedly'));
        };

        const removeListeners = () => {
          sftp.removeListener('ready', onReady);
          sftp.removeListener('error', onError);
          sftp.removeListener('close', onClose);
        };

        sftp.on('ready', onReady);
        sftp.on('error', onError);
        sftp.on('close', onClose);

        // Request SFTP subsystem then initialize
        this._protocol?.subsystem(channel.outgoing.id!, 'sftp', true);
        this._channelReply(channel.incoming.id!).then((ok) => {
          if (ok) return;
          removeListeners();
          sftp.end();
          reject(new Error('sftp subsystem request refused by server'));
        });

        // Initialize SFTP protocol (sends version packet)
        sftp._init();
      });
    });
  }

  /**
   * Request TCP port forwarding
   */
  forwardIn(bindAddr: string, bindPort: number): Promise<number> {
    return new Promise((resolve, reject) => {
      this._callbacks.push((err, data) => {
        if (err) {
          reject(new Error('Forward request failed'));
          return;
        }

        let port = bindPort;
        if (data && data.length >= 4) {
          bufferParser.init(data, 0);
          port = bufferParser.readUInt32BE() || bindPort;
          bufferParser.clear();
        }

        this._forwarding.set(`${bindAddr}:${port}`, true);
        resolve(port);
      });

      this._protocol?.tcpipForward(bindAddr, bindPort, true);
    });
  }

  /**
   * Cancel TCP port forwarding
   */
  unforwardIn(bindAddr: string, bindPort: number): Promise<void> {
    return new Promise((resolve, reject) => {
      this._callbacks.push((err) => {
        if (err) {
          reject(new Error('Unforward request failed'));
          return;
        }

        this._forwarding.delete(`${bindAddr}:${bindPort}`);
        resolve();
      });

      this._protocol?.cancelTcpipForward(bindAddr, bindPort, true);
    });
  }

  /**
   * Create a direct TCP connection
   */
  forwardOut(
    srcAddr: string,
    srcPort: number,
    dstAddr: string,
    dstPort: number,
  ): Promise<Channel> {
    return new Promise((resolve, reject) => {
      const cb = (err: Error | undefined, channel: Channel) => {
        if (err) reject(err);
        else resolve(channel);
      };
      const localId = this._chanMgr.add(cb as unknown as ChannelOrCallback);
      if (localId === -1) {
        reject(new Error('No available channel IDs'));
        return;
      }

      this._protocol?.directTcpip(
        localId,
        MAX_WINDOW,
        PACKET_SIZE,
        dstAddr,
        dstPort,
        srcAddr,
        srcPort,
      );
    });
  }

  /**
   * Get the remote server's SSH version string
   */
  get remoteVersion(): string | undefined {
    return this._remoteVer;
  }

  /**
   * Initiate rekeying
   */
  rekey(): Promise<void> {
    return new Promise((resolve, reject) => {
      try {
        this._protocol!.rekey();
        this.once('rekey', () => resolve());
      } catch (err) {
        reject(err);
      }
    });
  }

  /**
   * Request forwarding of connections to a UNIX socket (OpenSSH extension)
   */
  openssh_forwardInStreamLocal(socketPath: string): Promise<void> {
    return new Promise((resolve, reject) => {
      this._callbacks.push((err) => {
        if (err) {
          reject(new Error('Streamlocal forward request failed'));
          return;
        }

        this._forwarding.set(`unix:${socketPath}`, true);
        resolve();
      });

      this._protocol?.streamlocalForward(socketPath, true);
    });
  }

  /**
   * Cancel forwarding of connections to a UNIX socket (OpenSSH extension)
   */
  openssh_unforwardInStreamLocal(socketPath: string): Promise<void> {
    return new Promise((resolve, reject) => {
      this._callbacks.push((err) => {
        if (err) {
          reject(new Error('Streamlocal unforward request failed'));
          return;
        }

        this._forwarding.delete(`unix:${socketPath}`);
        resolve();
      });

      this._protocol?.cancelStreamlocalForward(socketPath, true);
    });
  }

  /**
   * Connect to a UNIX socket on the server (OpenSSH extension)
   */
  openssh_forwardOutStreamLocal(socketPath: string): Promise<Channel> {
    return new Promise((resolve, reject) => {
      const cb = (err: Error | undefined, channel: Channel) => {
        if (err) reject(err);
        else resolve(channel);
      };
      const localId = this._chanMgr.add(cb as unknown as ChannelOrCallback);
      if (localId === -1) {
        reject(new Error('No available channel IDs'));
        return;
      }

      this._protocol?.directStreamlocal(
        localId,
        MAX_WINDOW,
        PACKET_SIZE,
        socketPath,
      );
    });
  }

  /**
   * End the connection
   */
  end(): void {
    this._clearTimers();
    this._cleanup(new Error('Connection closed'));

    let sealing: Promise<void> | undefined;
    if (this._protocol) {
      this._protocol.disconnect(DISCONNECT_REASON.BY_APPLICATION);
      // The DISCONNECT may still be being sealed behind a bulk transfer's packets.
      sealing = this._protocol.outboundWritten();
      this._protocol = undefined;
    }

    const close = () => {
      if (!this._transport) return;
      this._closing = true;
      // If no write is in progress, close immediately; otherwise _processWriteQueue will close
      if (!this._writeInProgress) {
        this._releaseWriter();
        this._transport.close();
        this._transport = undefined;
      }
    };
    if (sealing) sealing.then(close, close);
    else close();
  }

  private _closing = false;

  /**
   * Clean up pending callbacks and channels
   */
  private _cleanup(err: Error): void {
    for (const localId of [...this._chanReplies.keys()]) this._failChannelReplies(localId);

    // Clean up channel manager (will call pending channel open callbacks)
    this._chanMgr.cleanup(err);

    // Clean up global request callbacks
    const callbacks = this._callbacks;
    this._callbacks = [];
    for (const cb of callbacks) {
      try {
        cb(err);
      } catch {
        // Ignore errors in callbacks
      }
    }
  }

  /**
   * Destroy the connection immediately
   */
  destroy(): void {
    this.end();
  }
}
