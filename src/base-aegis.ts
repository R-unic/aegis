import type { SerializedData, Serializer, SerializerMetadata } from "@rbxts/serio";
import type { Modding } from "@flamework/core";
import Cryptography from "@rbxts/cryptography";
import createSerializer from "@rbxts/serio";

import { createNonce } from "./crypto";
import { concatenateBuffers } from "./utility";
import type { EncryptedMessage, HandshakeCallback, RemoteCallback } from "./structs";

const { AEAD } = Cryptography.Encryption;

export abstract class BaseAegis<MessageData extends {}> {
  protected abstract readonly handshakeRemote: RemoteFunction<HandshakeCallback>;
  protected abstract readonly remote: RemoteEvent<RemoteCallback>;
  protected abstract readonly unreliableRemote: UnreliableRemoteEvent<RemoteCallback>;
  protected readonly serializers = new Map<number, Serializer<any>>;
  protected sendNonce = 0;

  protected encryptMessage(sessionKey: buffer, message: number, serializedData: buffer): EncryptedMessage {
    const nonce = createNonce(this.sendNonce++);
    const messageBuf = buffer.create(1);
    buffer.writeu8(messageBuf, 0, message);

    const fullData = concatenateBuffers(messageBuf, serializedData);
    const [ciphertext, tag] = AEAD.Encrypt(fullData, sessionKey, nonce);
    return { ciphertext, tag, nonce };
  }

  protected getSerializer<K extends keyof MessageData>(message: number, meta?: Modding.Many<SerializerMetadata<MessageData[K]>>): Serializer<MessageData[K]> | void {
    if (!meta) {
      return warn("Aegis: Could not generate message metadata!");
    }

    if (!this.serializers.has(message)) {
      const serializer = createSerializer(meta);
      this.serializers.set(message, serializer);
    }

    return this.serializers.get(message)!;
  }
}