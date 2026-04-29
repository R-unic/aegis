export interface HandshakeResponse {
  readonly ciphertext: buffer;
  readonly signature: buffer;
  readonly publicSigningKey: buffer;
}

export interface EncryptedMessage {
  readonly nonce: buffer;
  readonly ciphertext: buffer;
  readonly tag: buffer;
}

export type HandshakeCallback = (publicKey: buffer) => HandshakeResponse;
export type RemoteCallback = (message?: EncryptedMessage, blobs?: defined[]) => void;