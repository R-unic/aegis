import Cryptography from "@rbxts/cryptography";

import type { EncryptedMessage } from "./structs";

const { AEAD } = Cryptography.Encryption;

export function concatenateBuffers(...buffers: buffer[]): buffer {
  let length = 0;
  for (const buf of buffers) {
    length += buffer.len(buf);
  }

  const result = buffer.create(length);
  let offset = 0;
  for (const buf of buffers) {
    const length = buffer.len(buf);
    buffer.copy(result, offset, buf, 0, length);
    offset += length;
  }

  return result;
}

export function decryptPacket(sessionKey: buffer, { ciphertext, tag, nonce }: EncryptedMessage): LuaTuple<[message: number, data: buffer]> {
  const packet = AEAD.Decrypt(ciphertext, sessionKey, nonce, tag);
  const message = buffer.readu8(packet, 0);
  const dataLength = buffer.len(packet) - 1;
  const data = buffer.create(dataLength);
  buffer.copy(data, 0, packet, 1, dataLength);

  return $tuple(message, data);
}

export function validateNonce(nonce: buffer, expected: number): boolean {
  const nonceCount = buffer.readu32(nonce, 0);
  if (nonceCount !== expected) {
    warn(`Aegis: Packet replay detected!`);
    return false;
  }
  return true;
}