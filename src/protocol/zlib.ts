/**
 * SSH Protocol Compression
 *
 * Provides zlib compression/decompression for SSH packets using Web Compression API.
 * Note: Web Compression API doesn't support stateful compression with partial flush
 * like traditional zlib, so each packet is compressed independently.
 */

import { allocBytes, concatBytes } from '../utils/binary.ts';

const MAX_OUTPUT_LENGTH = 256 * 1024 * 1024; // 256 MB max

/**
 * Zlib compressor using Web Compression API
 *
 * Uses 'deflate-raw' format (raw DEFLATE without zlib wrapper).
 * Note: This is a simplified implementation that compresses each packet
 * independently without dictionary sharing across packets.
 */
export class ZlibCompressor {
  /**
   * Compress data using Web Compression API
   */
  async compressAsync(data: Uint8Array): Promise<Uint8Array> {
    const stream = new CompressionStream('deflate-raw');
    const writer = stream.writable.getWriter();
    const reader = stream.readable.getReader();

    // Start reading in background (required for Deno's Web Compression API)
    const readPromise = (async () => {
      const chunks: Uint8Array[] = [];
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      return chunks;
    })();

    // Write data (copy to avoid SharedArrayBuffer issues), close, and read every chunk
    const [chunks] = await Promise.all([
      readPromise,
      writer.write(new Uint8Array(data)),
      writer.close(),
    ]);

    // Concatenate chunks
    if (chunks.length === 0) {
      return allocBytes(0);
    }
    if (chunks.length === 1) {
      return chunks[0];
    }

    return concatBytes(chunks);
  }

  /**
   * Clean up resources
   */
  cleanup(): void {
    // Web Compression API doesn't require explicit cleanup
  }
}

/**
 * Zlib decompressor using Web Compression API
 */
export class ZlibDecompressor {
  private _totalOutput = 0;

  /**
   * Decompress data asynchronously
   */
  async decompressAsync(data: Uint8Array): Promise<Uint8Array> {
    const stream = new DecompressionStream('deflate-raw');
    const writer = stream.writable.getWriter();
    const reader = stream.readable.getReader();

    // Start reading in background (required for Deno's Web Compression API)
    const readPromise = (async () => {
      const chunks: Uint8Array[] = [];
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);

        this._totalOutput += value.length;
        if (this._totalOutput > MAX_OUTPUT_LENGTH) {
          throw new Error(`Output length exceeded maximum of ${MAX_OUTPUT_LENGTH}`);
        }
      }
      return chunks;
    })();

    // Write data (convert to ArrayBuffer for compatibility), close, and read every chunk.
    // Data that is no deflate stream rejects all three, and a rejection nobody awaits
    // would end the process.
    const [chunks] = await Promise.all([
      readPromise,
      writer.write(new Uint8Array(data)),
      writer.close(),
    ]);

    // Concatenate chunks
    if (chunks.length === 0) {
      return allocBytes(0);
    }
    if (chunks.length === 1) {
      return chunks[0];
    }

    return concatBytes(chunks);
  }

  /**
   * Clean up resources
   */
  cleanup(): void {
    // Web Compression API doesn't require explicit cleanup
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
