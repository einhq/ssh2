/**
 * Compression of the packets of one direction (RFC 4253 6.2), and the packet
 * reader and writer.
 */

import { assertEquals, assertLess, assertRejects } from '@std/assert';
import { createDeflateRaw, deflateSync, inflateSync } from 'node:zlib';
import {
  MAX_DECOMPRESSED_LENGTH,
  PacketReader,
  PacketWriter,
  ZlibCompressor,
  ZlibDecompressor,
} from '../src/protocol/zlib.ts';
import { allocBytes, concatBytes, fromString } from '../src/utils/binary.ts';

/** `n` bytes that compress to more than half their size. */
function letters(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n)).map((b) => 97 + b % 26);
}

Deno.test('zlib: packets of any size come out as they went in', async () => {
  const compressor = new ZlibCompressor();
  const decompressor = new ZlibDecompressor();
  const packets = [
    new Uint8Array([98]),
    letters(32768),
    new Uint8Array(32768),
    crypto.getRandomValues(new Uint8Array(32768)),
    new Uint8Array(MAX_DECOMPRESSED_LENGTH),
    fromString('hello'),
  ];
  for (const packet of packets) {
    const payload = await decompressor.decompress(await compressor.compress(packet));
    assertEquals(payload.constructor, Uint8Array);
    assertEquals(payload, packet);
  }
  compressor.cleanup();
  decompressor.cleanup();
});

Deno.test('zlib: the packets are one zlib stream, and refer to those before them', async () => {
  const compressor = new ZlibCompressor();
  const packet = letters(4000);
  const first = await compressor.compress(packet);
  const second = await compressor.compress(packet);
  assertLess(second.length, first.length / 10);
  compressor.cleanup();

  // The zlib header is on the first alone
  assertEquals(first[0], 0x78);
  const whole = inflateSync(concatBytes([first, second]), { finishFlush: 2 });
  assertEquals(new Uint8Array(whole), concatBytes([packet, packet]));
});

Deno.test('zlib: what is no zlib stream is refused, and leaves nothing unhandled', async () => {
  const raw = createDeflateRaw();
  raw.end(fromString('hello hello hello'));
  const chunks: Uint8Array[] = [];
  for await (const chunk of raw) chunks.push(chunk);

  for (const data of [concatBytes(chunks), new Uint8Array([1, 2, 3, 4, 5, 6, 7])]) {
    const decompressor = new ZlibDecompressor();
    await assertRejects(() => decompressor.decompress(data), Error, 'incorrect header check');
    await assertRejects(() => decompressor.decompress(data), Error);
    decompressor.cleanup();
  }
  // A rejection that nobody awaits would end the process here
  await new Promise((resolve) => setTimeout(resolve, 0));
});

Deno.test('zlib: a packet that gives nothing is refused, as one after the stream has ended', async () => {
  const decompressor = new ZlibDecompressor();
  const ended = new Uint8Array(deflateSync(fromString('the end')));
  assertEquals(await decompressor.decompress(ended), fromString('the end'));
  await assertRejects(() => decompressor.decompress(ended), Error, 'decompresses to nothing');
  decompressor.cleanup();
});

Deno.test('zlib: a packet that expands past the limit is refused', async () => {
  const compressor = new ZlibCompressor();
  const bomb = await compressor.compress(new Uint8Array(20 * 1024 * 1024));
  assertLess(bomb.length, 35000);
  compressor.cleanup();

  const decompressor = new ZlibDecompressor();
  await assertRejects(() => decompressor.decompress(bomb), Error, 'decompresses to more than');
  decompressor.cleanup();
});

Deno.test('zlib: a stream that was cleaned up refuses packets', async () => {
  const compressor = new ZlibCompressor();
  const decompressor = new ZlibDecompressor();
  const packet = await compressor.compress(fromString('hello'));
  compressor.cleanup();
  decompressor.cleanup();
  await assertRejects(() => compressor.compress(fromString('hello')));
  await assertRejects(() => decompressor.decompress(packet));
});

Deno.test('PacketReader read returns data as-is', () => {
  const reader = new PacketReader();
  const data = fromString('test data');
  assertEquals(reader.read(data), data);
});

Deno.test('PacketReader cleanup does not throw', () => {
  const reader = new PacketReader();
  reader.cleanup();
});

Deno.test('PacketWriter alloc returns cipher packet when no kexinit', () => {
  const protocol = {
    _kexinit: undefined,
    _cipher: {
      allocPacket(size: number) {
        return allocBytes(size + 5);
      },
    },
  };
  const writer = new PacketWriter(protocol);
  const packet = writer.alloc(10);
  assertEquals(packet.length, 15); // 10 + 5
});

Deno.test('PacketWriter alloc returns plain buffer during kex', () => {
  const protocol = {
    _kexinit: {}, // non-undefined = kex in progress
    _cipher: {
      allocPacket(size: number) {
        return allocBytes(size + 5);
      },
    },
  };
  const writer = new PacketWriter(protocol);
  const packet = writer.alloc(10);
  assertEquals(packet.length, 10); // plain buffer, no cipher
});

Deno.test('PacketWriter alloc with force bypasses kex check', () => {
  const protocol = {
    _kexinit: {}, // kex in progress
    _cipher: {
      allocPacket(size: number) {
        return allocBytes(size + 5);
      },
    },
  };
  const writer = new PacketWriter(protocol);
  const packet = writer.alloc(10, true);
  assertEquals(packet.length, 15); // force = true, uses cipher
});

Deno.test('PacketWriter finalize returns packet as-is', () => {
  const protocol = {
    _kexinit: undefined,
    _cipher: {
      allocPacket(size: number) {
        return allocBytes(size + 5);
      },
    },
  };
  const writer = new PacketWriter(protocol);
  const packet = fromString('test');
  assertEquals(writer.finalize(packet), packet);
});

Deno.test('PacketWriter cleanup does not throw', () => {
  const protocol = {
    _kexinit: undefined,
    _cipher: { allocPacket: (s: number) => allocBytes(s) },
  };
  const writer = new PacketWriter(protocol);
  writer.cleanup();
});

Deno.test('PacketWriter allocStart constants', () => {
  const protocol = {
    _kexinit: undefined,
    _cipher: { allocPacket: (s: number) => allocBytes(s) },
  };
  const writer = new PacketWriter(protocol);
  assertEquals(writer.allocStart, 5);
  assertEquals(writer.allocStartKEX, 5);
});
