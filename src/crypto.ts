import Cryptography from "@rbxts/cryptography";

const { HKDF, SHA2 } = Cryptography.Hashing;

function deriveKey(sharedSecret: buffer, purpose: string, length = 32): buffer {
  return HKDF(
    sharedSecret,
    undefined,
    buffer.fromstring(purpose),
    length,
    SHA2.SHA256 as never,
    64,
    32,
    false
  );
}

export function createSessionKey(sharedSecret: buffer): buffer {
  return deriveKey(sharedSecret, "chacha20-poly1305:plr-session-key");
}

export function createNonce(counter: number): buffer {
  const nonce = buffer.create(12);
  buffer.writeu32(nonce, 0, counter);

  return nonce;
}