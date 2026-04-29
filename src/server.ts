import { Players, ReplicatedStorage } from "@rbxts/services";
import type { SerializerMetadata } from "@rbxts/serio";
import type { Modding } from "@flamework/core";
import Cryptography from "@rbxts/cryptography";
import Signal from "@rbxts/lemon-signal";

import { concatenateBuffers } from "./utility";
import { createSessionKey } from "./crypto";
import { BaseAegis } from "./base-aegis";
import type { EncryptedMessage, HandshakeCallback, HandshakeResponse, RemoteCallback } from "./structs";

const { AEAD } = Cryptography.Encryption;
const { SHA2 } = Cryptography.Hashing;
const { CSPRNG } = Cryptography.Utilities;
const { EdDSA } = Cryptography.Verification;
const MlKEM = Cryptography.Verification.MlKEM.MLKEM_512;

const privateSigningKey = CSPRNG.RandomBytes(32);
const publicSigningKey = EdDSA.PublicKey(privateSigningKey);

export class AegisServer<MessageData extends {}> extends BaseAegis<MessageData> {
  public readonly handshakeCompleted = new Signal<(player: Player) => void>;

  protected readonly handshakeRemote: RemoteFunction<HandshakeCallback>;
  protected readonly remote: RemoteEvent<RemoteCallback>;
  protected readonly unreliableRemote: UnreliableRemoteEvent;

  private readonly sessions = new Map<Player, buffer>;
  private readonly expectedNonces = new Map<Player, number>;

  public constructor() {
    super();
    const remoteStorage = new Instance("Folder");
    remoteStorage.Name = "AegisRemotes";
    remoteStorage.Parent = ReplicatedStorage;

    this.handshakeRemote = new Instance("RemoteFunction");
    this.handshakeRemote.Name = "Handshake";
    this.handshakeRemote.Parent = remoteStorage;

    this.remote = new Instance("RemoteEvent");
    this.remote.Name = "Remote";
    this.remote.Parent = remoteStorage;

    this.unreliableRemote = new Instance("UnreliableRemoteEvent");
    this.unreliableRemote.Name = "UnreliableRemote";
    this.unreliableRemote.Parent = remoteStorage;

    Players.PlayerAdded.Connect(player => this.expectedNonces.set(player, 0));
    Players.PlayerRemoving.Connect(player => this.sessions.delete(player));

    this.handshakeRemote.OnServerInvoke =
      (player, publicKey) => this.handleHandshake(player, publicKey as never);
  }

  /** @metadata macro */
  public dispatch<K extends keyof MessageData>(
    message: K & number,
    player: Player | Player[],
    data: MessageData[K],
    unreliable = false,
    meta?: Modding.Many<SerializerMetadata<MessageData[K]>>
  ): void {
    const players = typeOf(player) === "Instance" ? [player as Player] : player as Player[];
    for (const player of players) {
      const sessionKey = this.sessions.get(player);
      if (sessionKey === undefined) {
        return warn("Aegis: Cannot send message to client before handshake is complete!");
      }

      const serializer = this.getSerializer<K>(message, meta);
      if (!serializer) return;

      const serializedData = serializer.serialize(data);
      if (!serializedData.buf) {
        if (serializedData.blobs === undefined) return;
        return this.fireRemote(player, unreliable, undefined, serializedData.blobs);
      }

      const encryptedMessage = this.encryptMessage(sessionKey, message, serializedData.buf);
      this.fireRemote(player, unreliable, encryptedMessage, serializedData.blobs);
    }
  }
  /** @metadata macro */
  public dispatchAll<K extends keyof MessageData>(
    message: K & number,
    data: MessageData[K],
    unreliable = false,
    meta?: Modding.Many<SerializerMetadata<MessageData[K]>>
  ): void {
    this.dispatch(message, Players.GetPlayers(), data, unreliable, meta);
  }

  /** @metadata macro */
  public on<K extends keyof MessageData>(
    message: K & number,
    callback: (player: Player, data: MessageData[K]) => void,
    meta?: Modding.Many<SerializerMetadata<MessageData[K]>>
  ): () => void {
    const conn = this.remote.OnServerEvent.Connect((player, encrypted, blobs) => {
      const sessionKey = this.sessions.get(player);
      if (!sessionKey) {
        return warn(`Aegis: Player ${player} has not completed handshake!`);
      }

      const { ciphertext, tag, nonce } = encrypted as EncryptedMessage;
      const nonceCount = buffer.readu32(nonce, 0);
      const expectedNonce = this.expectedNonces.get(player)!;
      if (nonceCount !== expectedNonce) {
        return warn(`Aegis: Player ${player} replayed a packet!`);
      }

      const packet = AEAD.Decrypt(ciphertext, sessionKey, nonce, tag);
      const gotMessage = buffer.readu8(packet, 0);
      if (gotMessage !== message) return;

      this.expectedNonces.set(player, 1 + expectedNonce);
      const dataLength = buffer.len(packet) - 1;
      const plaintext = buffer.create(dataLength);
      buffer.copy(plaintext, 0, packet, 1, dataLength);

      const serializer = this.getSerializer<K>(message, meta);
      if (!serializer) return;

      const plainData = serializer.deserialize({
        buf: plaintext,
        blobs: blobs as defined[]
      });
      callback(player, plainData);
    });

    return () => conn.Disconnect();
  }

  private handleHandshake(player: Player, publicKey: buffer): HandshakeResponse {
    const message = CSPRNG.RandomBytes(32);
    const [ciphertext, sharedSecret] = MlKEM.Encapsulate(message, publicKey);
    assert(ciphertext !== undefined, "ciphertext is undefined");
    assert(sharedSecret !== undefined, "sharedSecret is undefined");

    const [_, hash] = SHA2.SHA256(concatenateBuffers(publicKey, ciphertext));
    const signature = EdDSA.Sign(hash, privateSigningKey, publicSigningKey);
    const sessionKey = createSessionKey(sharedSecret);
    this.sessions.set(player, sessionKey);
    this.handshakeCompleted.Fire(player);

    return { ciphertext, signature, publicSigningKey };
  }

  private fireRemote(player: Player | Player[], unreliable: boolean, message?: EncryptedMessage, blobs?: defined[]): void {
    const players = typeOf(player) === "Instance" ? [player as Player] : player as Player[];
    for (const player of players) {
      if (unreliable) {
        this.unreliableRemote.FireClient(player, message, blobs);
      } else {
        this.remote.FireClient(player, message, blobs);
      }
    }
  }
}