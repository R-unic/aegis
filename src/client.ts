import { Players, ReplicatedStorage } from "@rbxts/services";
import type { Modding } from "@flamework/core";
import type { SerializerMetadata } from "@rbxts/serio";
import Cryptography from "@rbxts/cryptography";
import Signal from "@rbxts/lemon-signal";

import { concatenateBuffers } from "./utility";
import { createSessionKey } from "./crypto";
import { BaseAegis } from "./base-aegis";
import type { EncryptedMessage, HandshakeCallback, RemoteCallback } from "./structs";

const { AEAD } = Cryptography.Encryption;
const { SHA2 } = Cryptography.Hashing;
const { EdDSA } = Cryptography.Verification;
const MlKEM = Cryptography.Verification.MlKEM.MLKEM_512;

export class AegisClient<MessageData extends {}> extends BaseAegis<MessageData> {
  public readonly handshakeCompleted = new Signal<() => void>;

  protected readonly handshakeRemote: RemoteFunction<HandshakeCallback>;
  protected readonly remote: RemoteEvent<RemoteCallback>;
  protected readonly unreliableRemote: UnreliableRemoteEvent<RemoteCallback>;

  private readonly sessionKey: buffer;
  private handshakeComplete = false;
  private expectedNonce = 0;

  public constructor() {
    super();
    const remoteStorage = ReplicatedStorage.WaitForChild("AegisRemotes");
    this.handshakeRemote = remoteStorage.WaitForChild("Handshake") as RemoteFunction;
    this.remote = remoteStorage.WaitForChild("Remote") as RemoteEvent;
    this.unreliableRemote = remoteStorage.WaitForChild("UnreliableRemote") as UnreliableRemoteEvent;
    this.sessionKey = this.handshake();
  }

  /** @metadata macro */
  public dispatch<K extends keyof MessageData>(
    message: K & number,
    data: MessageData[K],
    unreliable = false,
    meta?: Modding.Many<SerializerMetadata<MessageData[K]>>
  ): void {
    if (!this.handshakeComplete) {
      return warn("Aegis: Cannot send message before handshake is complete!");
    }

    const serializer = this.getSerializer<K>(message, meta);
    if (!serializer) return;

    const serializedData = serializer.serialize(data);
    if (!serializedData.buf) {
      if (serializedData.blobs === undefined) return;
      return this.fireRemote(unreliable, undefined, serializedData.blobs);
    }

    const encryptedMessage = this.encryptMessage(this.sessionKey, message, serializedData.buf);
    this.fireRemote(unreliable, encryptedMessage, serializedData.blobs);
  }

  /** @metadata macro */
  public on<K extends keyof MessageData>(
    message: K & number,
    callback: (data: MessageData[K]) => void,
    meta?: Modding.Many<SerializerMetadata<MessageData[K]>>
  ): () => void {
    const serializer = this.getSerializer<K>(message, meta);
    if (!serializer) {
      return () => { };
    }

    const conn = this.remote.OnClientEvent.Connect((encrypted, blobs) => {
      if (!this.handshakeComplete) {
        return warn(`Aegis: Failed to receive message, client has not completed handshake!`);
      }

      const { ciphertext, tag, nonce } = encrypted as EncryptedMessage;
      const nonceCount = buffer.readu32(nonce, 0);
      const packet = AEAD.Decrypt(ciphertext, this.sessionKey, nonce, tag);
      const gotMessage = buffer.readu8(packet, 0);
      if (gotMessage !== message) return;

      if (nonceCount !== this.expectedNonce) {
        return warn(`Aegis: Player replayed a packet!`);
      }

      this.expectedNonce++;
      const dataLength = buffer.len(packet) - 1;
      const plaintext = buffer.create(dataLength);
      buffer.copy(plaintext, 0, packet, 1, dataLength);

      const plainData = serializer.deserialize({
        buf: plaintext,
        blobs: blobs as defined[]
      });
      callback(plainData);
    });

    return () => conn.Disconnect();
  }

  private handshake(): buffer {
    const [publicKey, privateKey] = MlKEM.GenerateKeys();
    const { ciphertext, signature, publicSigningKey } = this.handshakeRemote.InvokeServer(publicKey);
    const [_, hash] = SHA2.SHA256(concatenateBuffers(publicKey, ciphertext));
    const verified = EdDSA.Verify(hash, publicSigningKey, signature);
    if (!verified) {
      Players.LocalPlayer.Kick("Aegis: Handshake signature verification failed!");
    }

    this.handshakeComplete = true;
    this.handshakeCompleted.Fire();
    const sharedSecret = MlKEM.Decapsulate(ciphertext, privateKey);
    return createSessionKey(sharedSecret);
  }

  private fireRemote(unreliable: boolean, message?: EncryptedMessage, blobs?: defined[]): void {
    if (unreliable) {
      this.unreliableRemote.FireServer(message, blobs);
    } else {
      this.remote.FireServer(message, blobs);
    }
  }
}