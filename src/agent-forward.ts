/**
 * Agent forwarding: answers what the server's programs ask of the agent, over the
 * channel the server opens for each of them.
 */

import { type Agent, type AgentInboundRequest, AgentProtocol } from './agent.ts';
import type { Channel } from './Channel.ts';
import { concatBytes, readUInt32BE } from './utils/binary.ts';

/** The longest agent message taken, as in OpenSSH's agent */
const MAX_MESSAGE = 256 * 1024;

/**
 * Answer the requests on `channel` from `agent`, one at a time in the order they came,
 * until the server ends it. The server can list the keys and have data signed; anything
 * else, such as adding a key, is refused. A message that is empty or too long closes the
 * channel.
 */
export async function serveAgent(
  agent: Agent,
  channel: Channel,
  debug?: (msg: string) => void,
): Promise<void> {
  try {
    for await (const message of agentMessages(channel.readable)) {
      await channel.write(await answer(agent, message, debug));
    }
    channel.end();
  } catch (err) {
    debug?.(`Agent forwarding error: ${(err as Error).message}`);
    channel.close();
  }
}

/** The messages in `stream`, each whole and with its length before it */
async function* agentMessages(stream: ReadableStream<Uint8Array>): AsyncGenerator<Uint8Array> {
  let buffer: Uint8Array = new Uint8Array(0);
  // A cancelled stream could not take the data still on its way from the server
  for await (const chunk of stream.values({ preventCancel: true })) {
    buffer = concatBytes([buffer, chunk]);
    while (buffer.length >= 4) {
      const length = readUInt32BE(buffer, 0);
      if (length === 0 || length > MAX_MESSAGE) {
        throw new Error(`An agent message of ${length} bytes`);
      }
      if (buffer.length < 4 + length) break;
      yield buffer.slice(0, 4 + length);
      buffer = buffer.subarray(4 + length);
    }
  }
}

/** The answer to one request: a refusal when the agent fails or does not know the request */
function answer(
  agent: Agent,
  message: Uint8Array,
  debug?: (msg: string) => void,
): Promise<Uint8Array> {
  return new Promise((resolve) => {
    const protocol = new AgentProtocol(false);
    const reply = (req: AgentInboundRequest, make: () => Promise<Uint8Array>) => {
      make().then(resolve, (err) => {
        debug?.(`Forwarded agent request failed: ${(err as Error).message}`);
        resolve(protocol.createFailureResponse(req));
      });
    };
    protocol.on('identities', (req) =>
      reply(
        req,
        async () => protocol.createIdentitiesResponse(req, await agent.getIdentities()),
      ));
    protocol.on('sign', (req, key, data, options) =>
      reply(
        req,
        async () => protocol.createSignResponse(req, await agent.sign(key, data, options)),
      ));
    for (const refusal of protocol.processData(message)) resolve(refusal);
  });
}
