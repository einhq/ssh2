/**
 * SSH packet compression (RFC 4253 6.2).
 *
 * Each direction of a connection is one zlib stream: a packet refers back to the
 * data of those before it, and is flushed so that the peer can read it at once.
 * `node:zlib` provides this; the Compression Streams API cannot flush.
 */

import { constants, createDeflate, createInflate, type Deflate, type Inflate } from 'node:zlib';

import { allocBytes, concatBytes } from '../utils/binary.ts';

/** The longest payload a packet may decompress to, OpenSSH's own limit on a packet. */
export const MAX_DECOMPRESSED_LENGTH = 256 * 1024;

const OPTIONS = { flush: constants.Z_PARTIAL_FLUSH };

/** Pass one packet through `stream`, and settle with all it gives for it. */
function transform(
  stream: Deflate | Inflate,
  data: Uint8Array,
  limit = Infinity,
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const chunks: Uint8Array[] = [];
    let length = 0;
    const onData = (chunk: Uint8Array) => {
      length += chunk.length;
      if (length > limit) {
        stream.destroy(new Error(`a packet decompresses to more than ${limit} bytes`));
        return;
      }
      // Not as the Buffer it is, whose slice() would not copy
      chunks.push(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.length));
    };
    stream.on('data', onData);
    stream.write(data, (err) => {
      stream.off('data', onData);
      // Deno reports data that is no zlib stream to `errored`, not to this callback
      const failure = err ?? stream.errored;
      if (failure) reject(failure);
      else resolve(chunks.length === 1 ? chunks[0] : concatBytes(chunks));
    });
  });
}

/** Compresses the packets of one direction. The next one goes in when the last has come out. */
export class ZlibCompressor {
  private _stream = createDeflate(OPTIONS);

  constructor() {
    // Each failure is the packet's, whose promise rejects
    this._stream.on('error', () => {});
  }

  compress(payload: Uint8Array): Promise<Uint8Array> {
    return transform(this._stream, payload);
  }

  /** Free the stream; a packet after this is refused. */
  cleanup(): void {
    this._stream.destroy();
  }
}

/** Decompresses the packets of one direction, one at a time as {@link ZlibCompressor}. */
export class ZlibDecompressor {
  private _stream = createInflate(OPTIONS);

  constructor() {
    this._stream.on('error', () => {});
  }

  /** Rejects for data that does not continue the stream, or gives nothing or too much. */
  async decompress(data: Uint8Array): Promise<Uint8Array> {
    const payload = await transform(this._stream, data, MAX_DECOMPRESSED_LENGTH);
    if (payload.length === 0) throw new Error('a packet decompresses to nothing');
    return payload;
  }

  /** Free the stream; a packet after this is refused. */
  cleanup(): void {
    this._stream.destroy();
  }
}

/**
 * Protocol interface for packet writers (internal use)
 */
interface ZlibProtocol {
  _kexinit: unknown;
  _cipher: {
    allocPacket(payloadSize: number): Uint8Array;
  };
}

/**
 * Packet writer without compression
 */
export class PacketWriter {
  allocStart = 5;
  allocStartKEX = 5;
  private _protocol: ZlibProtocol;

  constructor(protocol: ZlibProtocol) {
    this._protocol = protocol;
  }

  cleanup(): void {}

  alloc(payloadSize: number, force?: boolean): Uint8Array {
    if (this._protocol._kexinit === undefined || force) {
      return this._protocol._cipher.allocPacket(payloadSize);
    }
    return allocBytes(payloadSize);
  }

  finalize(packet: Uint8Array, _force?: boolean): Uint8Array {
    return packet;
  }
}

/**
 * Packet reader without compression
 */
export class PacketReader {
  cleanup(): void {}

  read(data: Uint8Array): Uint8Array {
    return data;
  }
}
