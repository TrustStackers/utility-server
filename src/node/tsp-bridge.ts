// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * Bridges the live libp2p/TSP transport into the database.
 *
 * Registers an inbound-message handler on the Libp2pTransport that:
 * 1. Detects TSP_RFI/TSP_RFA handshake messages (CESR-encoded) and
 *    processes them — establishing bidirectional relationships with agents.
 * 2. Routes transaction coordinator messages (tx_prepare, tx_commit, etc.)
 *    through the TransactionCoordinator's handleInboundTxMessage.
 * 3. Falls back to inserting unrecognized messages into the `messages`
 *    table for plain chat/relationship traffic.
 *
 * ## Relationship handshake (TSP_RFI / TSP_RFA)
 *
 * The utility server runs a persistent relationship handler on its TSP
 * transport so agents can establish a bidirectional relationship via the
 * standard RFI/RFA handshake.  Without this, the agent's
 * `TspBridge.connect()` call (which sends an RFI and waits for an RFA)
 * times out after 30 seconds — and name registration, identity push,
 * recovery, and all other TSP protocol operations are unreachable.
 *
 * The handshake is implemented directly against the DataSource (async)
 * rather than through the shared `RelationshipManager` (which is
 * synchronous SQLite-only).  The logic mirrors `RelationshipManager`'s
 * `processRfi()` / `processRfa()` but uses `DsRelationshipStore` and
 * `DsIdentityResolver` for YugabyteDB persistence.
 *
 * ## Protocol routing
 *
 * All protocol operations (identity_push, name_register, name_resolve,
 * identity_lookup) are now handled by
 * TransactionCoordinator Participants registered in the server's
 * bootstrap.  The TSP bridge routes tx_* messages to the coordinator
 * and stores unrecognized messages as raw chat traffic.
 */

import type { DataSource } from '@p2p-trust-stack/core/db/data-source.js';
import type { Libp2p } from 'libp2p';
import { Libp2pTransport } from '@p2p-trust-stack/core/transport/libp2p-transport.js';
import type { TransportAddress } from '@p2p-trust-stack/core/transport/types.js';
import * as messagesRepo from '@p2p-trust-stack/core/db/repositories/messages-repo.js';
import * as didDocumentsRepo from '@p2p-trust-stack/core/db/repositories/did-documents-repo.js';
import {
  decodeProtocolMessage,
  encodeProtocolMessage,
} from '@p2p-trust-stack/core/tsp-handlers/types.js';

import {
  DsIdentityResolver,
  DsRelationshipStore,
} from './relationship-store-ds.js';

import { isTxProtocol } from '@p2p-trust-stack/core/tx/wire-protocol.js';
import type { TxWireMessage } from '@p2p-trust-stack/core/tx/wire-protocol.js';
import { proofRefusalResponse } from '@p2p-trust-stack/core/tx/operation-proof.js';
import { resolveOperationVid } from '@p2p-trust-stack/core/services/vta.js';
import { shouldStoreUnrecognisedProtocol, describeUnrecognisedProtocolRefusal } from './protocol-rejection.js';
import type { DedupedTxInboundResult } from '@p2p-trust-stack/core/tx/tsp-participant-transport.js';

/**
 * The inbound 2PC entry point this bridge routes to (H7 / decision D-4a).
 *
 * Deliberately **structural, and required to be the DEDUPED one**: the bridge only
 * needs this single function, and typing the parameter as the deduped wrapper (rather
 * than a bare `TransactionCoordinator`) is what makes the H7 protection impossible to
 * wire around by accident — passing `coordinator` here is no longer assignable.
 *
 * A `parse`-time guarantee, not a convention: `BootstrapResult.handleInboundTxMessage`
 * is the only thing in the tree with this signature.
 */
export type InboundTxRouter = (msg: TxWireMessage) => Promise<DedupedTxInboundResult>;

import {
  tspSeal,
  tspOpen,
  peekEnvelope,
} from '@p2p-trust-stack/core/tsp/wire/message.js';
import { computeSaidDigest } from '@p2p-trust-stack/core/tsp/wire/payload.js';
import type {
  PeekedEnvelope,
  TspDigest,
  TspEnvelope,
  TspRfdPayload,
  TspRfiPayload,
  TspRfaPayload,
  TspSealTarget,
  Vid,
} from '@p2p-trust-stack/core/tsp/wire/types.js';
import {
  extractEd25519PublicKey,
  extractHybridKemPublicKey,
  extractX25519PublicKey,
  buildCleanPeer4FromDocument,
} from '@p2p-trust-stack/core/relationship/key-extract.js';
import { verifyRfiDigest, verifyRfaDigests } from '@p2p-trust-stack/core/relationship/handshake-verify.js';
import { deriveContactDid, isLongFormPeer4 } from '@p2p-trust-stack/core/relationship/contact-did.js';
import { resolveDidPeer4 } from '@p2p-trust-stack/core/did/resolve.js';
import { verifyDidPeer4 } from '@p2p-trust-stack/core/did/verify.js';
import type { DidDocument } from '@p2p-trust-stack/core/did/types.js';

// ---------------------------------------------------------------------------
// Server VTA identity (set by startTspBridge)
// ---------------------------------------------------------------------------

interface ServerIdentity {
  realDid: string;
  // NOTE: there is deliberately no `vid` field. Both boot paths used to set
  // `vid: vta.realDid`, i.e. a `vid`-named field holding a DID — the exact
  // inversion the G7g audit was about ("no *vid* name fed by a DID source") —
  // and it was a duplicate of `realDid`. The TSP VID slot on the wire carries
  // this DID (both runtimes build `vidSender` from the identity DID), so the
  // slot is filled from `realDid` at the two call sites instead.
  didDocument: DidDocument;
  signingSecretKey: Uint8Array;
  /**
   * The X25519 pair, not just the secret: opening a classical confidential
   * payload needs the public half too (the HPKE context carries it).
   */
  agreementKeyPair?: { publicKey: Uint8Array; secretKey: Uint8Array };
  /** Kept for existing callers; mirrors agreementKeyPair.secretKey. */
  agreementSecretKey: Uint8Array;
  /**
   * Post-quantum roots of trust, when the server identity was provisioned with
   * them (G7e). Undefined on an identity that predates PQ provisioning — the
   * DID document then publishes no #key-mldsa/#key-kem and traffic to this
   * server stays classical.
   */
  mlDsa65KeyPair?: { publicKey: Uint8Array; secretKey: Uint8Array };
  hybridKemKeyPair?: { publicKey: Uint8Array; secretKey: Uint8Array };
}

let serverIdentity: ServerIdentity | null = null;

/**
 * The VID this server advertises on the wire — a long-form `did:peer:4` built
 * from the server's OWN keys (`deriveContactDid`), not `realDid`.
 *
 * TSP 1.0 carries `VID_sndr` in the AAD and inside every self-addressing
 * digest, so the value an agent seals to must be resolvable *and* must hash to
 * the keys that sign the reply. `realDid` is a `did:scid:vh` whose resolution
 * needs a network round trip to this very server; the contact VID resolves
 * offline from the envelope itself. Agents therefore address the contact VID,
 * and the reply must be sealed from it — using `realDid` here produced
 * envelopes the agent could never open.
 */
let serverContactDid: string | null = null;

/** The VID to put in `vidSender` (contact VID once booted, else the real DID). */
function wireVid(): Vid {
  return serverContactDid ?? serverIdentity!.realDid;
}

/** Every VID that addresses THIS server (addressee checks accept all of them). */
function localVids(): Vid[] {
  const vids = serverIdentity ? [serverIdentity.realDid] : [];
  if (serverContactDid) vids.push(serverContactDid);
  return vids;
}

/**
 * The advertised contact VID, for the bootstrap registration payload and the
 * OOBI this server hands out. Null until `startTspBridge` has run.
 */
export function getServerContactDid(): string | null {
  return serverContactDid;
}

/**
 * Sealing target for a peer, derived from its DID document.
 *
 * Prefers the hybrid KEM when the peer publishes one (and this server holds the
 * matching pair is NOT required to seal — the hybrid key is the *peer's*), and
 * falls back to the classical X25519 agreement key. Returns `undefined` when
 * the document has neither, in which case the caller must send signed-only:
 * sealing to nothing is not an option, and guessing a key would produce an
 * envelope the peer cannot open.
 */
function sealTargetFor(document: DidDocument): TspSealTarget | undefined {
  const kem = extractHybridKemPublicKey(document);
  if (kem) return { recipientKemKey: kem };
  const agreement = extractX25519PublicKey(document);
  if (agreement) return { recipientAgreementKey: agreement };
  return undefined;
}

/**
 * Sealing target for an arbitrary peer VID, resolved offline.
 *
 * Only a long-form `did:peer:4` can be turned into keys without a lookup — it is
 * self-certifying. Any other VID yields `undefined`, which makes the caller send
 * signed-only rather than address a key it could not verify.
 */
export function sealingTargetForVid(vid: Vid): TspSealTarget | undefined {
  if (!isLongFormPeer4(vid)) return undefined;
  try {
    return sealTargetFor(resolveDidPeer4(vid));
  } catch {
    return undefined;
  }
}

/** This server's own decryption keys, for opening sealed inbound payloads. */
function decryptionKeysFor(expectHybrid: boolean): {
  agreementKeyPair?: { publicKey: Uint8Array; secretKey: Uint8Array };
  hybridKemKeyPair?: { publicKey: Uint8Array; secretKey: Uint8Array };
  expectHybrid?: boolean;
} {
  return {
    agreementKeyPair: serverIdentity!.agreementKeyPair,
    hybridKemKeyPair: serverIdentity!.hybridKemKeyPair,
    expectHybrid,
  };
}

// ---------------------------------------------------------------------------
// Build RFA (mirrors RelationshipManager.buildRfa)
// ---------------------------------------------------------------------------

async function buildRfa(params: {
  /** The inviting agent's wire VID (envelope `VID_sndr`). */
  remoteVid: Vid;
  /** Its DID document, as resolved from that VID — the sealing target. */
  remoteDocument: DidDocument;
  /** The invite's self-addressing digest, copied verbatim (code included). */
  rfiDigest: TspDigest;
}): Promise<{ sealed: Uint8Array; replyDigest: TspDigest }> {
  const { remoteVid, remoteDocument, rfiDigest } = params;
  const localWireVid = wireVid();
  const seal = sealTargetFor(remoteDocument);

  // Self-addressing digest of this accept (§7.2.1). The digest covers the
  // payload's OWN sender field: the real VID when sealed, NULL when signed-only.
  const replyDigest = computeSaidDigest({
    kind: 'RFA',
    vidSender: localWireVid,
    vidReceiver: remoteVid,
    payloadVidSender: seal ? localWireVid : null,
    requestDigest: rfiDigest,
  });

  const sealed = await tspSeal({
    vidSender: localWireVid,
    vidReceiver: remoteVid,
    payload: { type: 'TSP_RFA', digest: rfiDigest, replyDigest },
    signingSecretKey: serverIdentity!.signingSecretKey,
    seal,
  });

  return { sealed, replyDigest };
}

// ---------------------------------------------------------------------------
// Decline a message we refused (TSP XRFD)
// ---------------------------------------------------------------------------

/**
 * Send an `XRFD` decline carrying the digest of the message being declined.
 *
 * Without it, a refused invite produced NO wire signal: the agent's request
 * simply timed out after 30 s with no indication that it had been rejected. The
 * reason stays in this server's log; the digest lets the agent correlate the
 * decline with the exact invite it sent.
 *
 * Best-effort — a send failure must not break the inbound-message handler.
 */
async function sendRfd(
  transport: Libp2pTransport,
  toAddr: TransportAddress,
  remoteVid: Vid,
  remoteDocument: DidDocument,
  declinedDigest: TspDigest | undefined,
): Promise<void> {
  if (!serverIdentity || !declinedDigest) return;
  try {
    const sealed = await tspSeal({
      vidSender: wireVid(),
      vidReceiver: remoteVid,
      payload: { type: 'TSP_RFD', digest: declinedDigest },
      signingSecretKey: serverIdentity.signingSecretKey,
      // An `XRFD` is a control message: §6.4 requires it sealed, exactly like
      // the RFI/RFA pair. Sending it signed-only made the decline readable and,
      // worse, unopenable by a receiver that only decrypts control traffic.
      seal: sealTargetFor(remoteDocument),
    });
    await transport.send(sealed, toAddr);
    console.log(
      `[tsp-bridge] → XRFD sent to ${remoteVid.slice(0, 24)}... ` +
      `(declined=${Buffer.from(declinedDigest.bytes.subarray(0, 8)).toString('hex')})`,
    );
  } catch (err) {
    console.warn('[tsp-bridge] failed to send XRFD:', (err as Error)?.message ?? err);
  }
}

// ---------------------------------------------------------------------------
// Process TSP_RFI — handle an inbound relationship request from an agent
// ---------------------------------------------------------------------------

async function processRfi(
  db: DataSource,
  transport: Libp2pTransport,
  payload: TspRfiPayload,
  fromAddr: TransportAddress,
  senderDidDocument: DidDocument,
  /** Sender VID from the signature-verified envelope (the digest covers this). */
  senderVid: Vid,
  /** The VID the payload's OWN sender field carried (real VID, or NULL). */
  payloadVidSender: Vid | null,
  /** Receiver VID from the signature-verified envelope (the addressee check). */
  receiverVid: Vid | null,
): Promise<void> {
  if (!serverIdentity) {
    console.warn('[tsp-bridge] processRfi: server identity not loaded — cannot respond');
    return;
  }

  const resolver = new DsIdentityResolver(db);
  const store = new DsRelationshipStore(db, resolver);

  // The DID document's `id` is the agent's authoritative DID (the wire VID is a
  // long-form did:peer:4 derived from its keys). Derive the method from it rather
  // than hardcoding did:peer:4, which no longer matches did:scid:vh agents and
  // would leave the identity as an endpoint-less "TSP-bridge fake" stub that
  // collides with the real VTA.
  const realDid = senderDidDocument.id!;
  const realMethod = realDid.startsWith('did:scid:vh:') ? 'did:scid:vh' : 'did:peer:4';

  console.log(`[tsp-bridge] ← TSP_RFI from ${realDid.slice(0, 24)}... (vid ${senderVid.slice(0, 24)}...)`);

  // Verify the invite's self-addressing digest (spec 7.2.1) with the SAME shared
  // helper the agent uses. A failure is declined with an XRFD so the agent fails
  // fast with a correlation handle instead of timing out after 30 s.
  const rfiDigest = payload.digest;
  if (!rfiDigest) {
    console.warn(
      `[tsp-bridge] REJECT invite from ${realDid.slice(0, 24)}...: no digest to verify — dropping`,
    );
    return;
  }

  // Verify the invite's self-addressing digest (spec 7.2.1) with the SAME shared
  // helper the agent uses. A failure is declined with an XRFD so the agent fails
  // fast with a correlation handle instead of timing out after 30 s.
  const rfiCheck = verifyRfiDigest({
    vidSender: senderVid,
    localDid: wireVid(),
    payloadVidSender,
    nonce: payload.nonce,
    digest: rfiDigest,
    receiverVid,
  });
  if (!rfiCheck.ok) {
    console.error(
      `[tsp-bridge] REJECT ${rfiCheck.reason} (${rfiCheck.detail}) ` +
      `from=${realDid.slice(0, 24)}... → declining with XRFD`,
    );
    await sendRfd(transport, fromAddr, senderVid, senderDidDocument, rfiDigest);
    return;
  }

  // Ensure the remote identity exists in the database (idempotent), and record
  // the agent's live libp2p endpoint so `hasAnyEndpoint` sees it as a real VTA.
  await resolver.resolveRemoteIdentity({
    did: realDid,
    method: realMethod,
    didDocumentJson: JSON.stringify(buildCleanPeer4FromDocument(senderDidDocument)),
    isPrimary: false,
    recordedByNode: 'tsp-bridge',
    peerId: fromAddr.peerId,
  });

  // Upsert the inbound relationship record. The verdict matters: when BOTH ends
  // invited each other, only the lower digest survives (§7.2.2), and this side
  // must then stay silent instead of sending a second accept.
  const verdict = await store.upsertInbound({
    localDid: serverIdentity.realDid,
    localMethod: 'did:scid:vh',
    remoteDid: realDid,
    remoteMethod: realMethod,
    didDocument: senderDidDocument,
    remoteTransport: fromAddr,
    rfiDigest: rfiDigest.bytes,
    rfiDigestCode: rfiDigest.code,
  });
  if (verdict === 'rejected-lower-digest') {
    console.log(
      `[tsp-bridge] crossing invite: our digest sorts LOWER than ` +
      `${realDid.slice(0, 24)}...'s — keeping ours, not answering`,
    );
    return;
  }

  // Build and send TSP_RFA response
  const { sealed, replyDigest } = await buildRfa({
    remoteVid: senderVid,
    remoteDocument: senderDidDocument,
    rfiDigest,
  });

  await transport.send(sealed, fromAddr);
  console.log(`[tsp-bridge] → TSP_RFA sent to ${realDid.slice(0, 24)}...`);

  // Store the RFA reply digest
  await store.setRfaReplyDigest(serverIdentity.realDid, realDid, replyDigest.bytes);

  // Confirm bidirectional
  await store.confirmBidirectional({
    localDid: serverIdentity.realDid,
    remoteDid: realDid,
    remoteTransport: fromAddr,
    rfaReplyDigest: replyDigest.bytes,
  });

  console.log(`[tsp-bridge] ✓ bidirectional relationship established with ${realDid.slice(0, 24)}...`);
}

// ---------------------------------------------------------------------------
// Process TSP_RFA — handle an inbound relationship acceptance
// ---------------------------------------------------------------------------

async function processRfa(
  db: DataSource,
  payload: TspRfaPayload,
  fromAddr: TransportAddress,
  senderDidDocument: DidDocument,
  /** Sender VID from the signature-verified envelope (the digest covers this). */
  senderVid: Vid,
  /** The VID the payload's OWN sender field carried (real VID, or NULL). */
  payloadVidSender: Vid | null,
  /** Receiver VID from the signature-verified envelope (the addressee check). */
  receiverVid: Vid | null,
): Promise<void> {
  if (!serverIdentity) return;

  const resolver = new DsIdentityResolver(db);
  const store = new DsRelationshipStore(db, resolver);

  const realDid = senderDidDocument.id!;

  console.log(`[tsp-bridge] ← TSP_RFA from ${realDid.slice(0, 24)}...`);

  // Verify the accept's Reply_Digest (spec 7.2.1) — the same shared helper the
  // agent uses. The server never initiates, so there is no outbound RFI digest to
  // compare `digest` against; the Reply_Digest and the addressee are both
  // checkable from the accept alone.
  const rfaCheck = verifyRfaDigests({
    vidSender: senderVid,
    localDid: wireVid(),
    payloadVidSender,
    digest: payload.digest,
    replyDigest: payload.replyDigest,
    receiverVid,
  });
  if (!rfaCheck.ok) {
    console.error(
      `[tsp-bridge] REJECT ${rfaCheck.reason} (${rfaCheck.detail}) ` +
      `from=${realDid.slice(0, 24)}... — accept ignored, relationship NOT confirmed`,
    );
    return;
  }

  // Store the responder's DID document and its live endpoint.
  await store.storeRemoteDidDocument(serverIdentity.realDid, realDid, senderDidDocument);
  if (fromAddr?.peerId) {
    await resolver.resolveRemoteIdentity({
      did: realDid,
      method: realDid.startsWith('did:scid:vh:') ? 'did:scid:vh' : 'did:peer:4',
      didDocumentJson: JSON.stringify(buildCleanPeer4FromDocument(senderDidDocument)),
      isPrimary: false,
      recordedByNode: 'tsp-bridge',
      peerId: fromAddr.peerId,
    });
  }

  // Confirm bidirectional
  await store.confirmBidirectional({
    localDid: serverIdentity.realDid,
    remoteDid: realDid,
    remoteTransport: fromAddr,
    rfaReplyDigest: payload.replyDigest?.bytes,
  });

  console.log(`[tsp-bridge] ✓ bidirectional relationship confirmed with ${realDid.slice(0, 24)}...`);
}

// ---------------------------------------------------------------------------
// Send a TSP_GEN response back to the agent
// ---------------------------------------------------------------------------

async function sendTspGenResponse(
  transport: Libp2pTransport,
  fromAddr: TransportAddress,
  remoteVid: Vid,
  responseMsg: { protocol: string; correlationId?: string; payload: unknown },
  /** The peer's document, for the sealing target. Omitted ⇒ signed-only. */
  remoteDocument?: DidDocument,
): Promise<void> {
  if (!serverIdentity) {
    console.warn('[tsp-bridge] sendTspGenResponse: no serverIdentity, dropping response');
    return;
  }

  console.log(`[tsp-bridge] → sending TSP_GEN response: ${responseMsg.protocol} to ${remoteVid.slice(0, 12)}... at peerId=${fromAddr.peerId.slice(0, 12)}...`);
  const responseBytes = encodeProtocolMessage(responseMsg);
  const sealed = await tspSeal({
    vidSender: wireVid(),
    vidReceiver: remoteVid,
    payload: { type: 'TSP_GEN', body: responseBytes },
    signingSecretKey: serverIdentity.signingSecretKey,
    // Requests arrive sealed, so replies are sealed too: a protocol response can
    // carry credential material, and §6.4 treats TSP_GEN as confidential whenever
    // the relationship has keys.
    seal: remoteDocument ? sealTargetFor(remoteDocument) : undefined,
  });

  console.log(`[tsp-bridge] → sealed response: sealedBytes=${sealed.length}`);
  await transport.send(sealed, fromAddr);
  console.log(`[tsp-bridge] ✓ TSP_GEN response sent: ${responseMsg.protocol}`);
}

// ---------------------------------------------------------------------------
// Process TSP_RFD — a decline, or the cancellation of a relationship
// ---------------------------------------------------------------------------

/**
 * Act on a `TSP_RFD` (`XRFD`), but only when its digest is one we can place.
 *
 * An `XRFD` carries the digest of the message it declines, so it is actionable
 * in two cases and meaningless in every other:
 *
 * - it matches the invite we accepted → the peer withdrew it before/while we
 *   answered;
 * - it matches the accept we sent → the peer is cancelling the relationship.
 *
 * Both end with the relationship gone. An unmatched digest is dropped: acting on
 * it would let any peer delete a relationship by naming a random digest. The
 * server never initiates, so it sends no echo — the initiating agent owns the
 * correlation and this side's silence is what terminates the exchange.
 */
async function processRfd(
  db: DataSource,
  payload: TspRfdPayload,
  senderRealDid: string,
): Promise<void> {
  if (!serverIdentity) return;

  const store = new DsRelationshipStore(db, new DsIdentityResolver(db));
  const record = await store.get(serverIdentity.realDid, senderRealDid);
  const hex = Buffer.from(payload.digest.bytes.subarray(0, 8)).toString('hex');
  const short = senderRealDid.slice(0, 24);

  if (!record) {
    console.log(`[tsp-bridge] ← XRFD from ${short}... ignored — no relationship to cancel (${hex})`);
    return;
  }

  const matches = (known: Uint8Array | undefined): boolean =>
    !!known && Buffer.from(known).equals(Buffer.from(payload.digest.bytes));

  if (matches(record.rfiDigest)) {
    console.log(`[tsp-bridge] ← XRFD from ${short}...: invite withdrawn (${hex}) — relationship dropped`);
    await store.deleteRecord(serverIdentity.realDid, senderRealDid);
    return;
  }

  if (matches(record.rfaReplyDigest)) {
    console.log(`[tsp-bridge] ← XRFD from ${short}...: relationship cancelled (${hex}) — record dropped`);
    await store.deleteRecord(serverIdentity.realDid, senderRealDid);
    return;
  }

  console.log(
    `[tsp-bridge] ← XRFD from ${short}... with an unknown digest (${hex}) — ignored ` +
    '(would let any peer delete a relationship)',
  );
}

// ---------------------------------------------------------------------------
// Route a protocol message through the transaction coordinator
// ---------------------------------------------------------------------------

async function routeProtocolMessage(
  db: DataSource,
  transport: Libp2pTransport,
  fromAddr: TransportAddress,
  body: Uint8Array,
  remoteDid: Vid,
  inboundTx?: InboundTxRouter,
): Promise<void> {
  // Resolved LAZILY, on first use, and reused within the frame.
  //
  // This is a three-table join (did_documents × identities × peer_endpoints) and
  // it used to run on EVERY inbound frame — including the JSON fallback path,
  // which never reads the result. Two costs, both observed on 2026-10-29:
  //
  //  * load: it is the single most frequent query the bridge issues, once per
  //    frame, for data only the tx path and the two message-store branches use;
  //  * blast radius: being the FIRST statement in the function made it the first
  //    thing to fail when the tablet server stalled, so a transient DB error was
  //    raised before the message was even classified.
  //
  // Deliberately NOT a TTL cache. Caching a NEGATIVE result would turn a
  // just-connected agent's first `tx_prepare` into `senderVid=undefined`, i.e. a
  // silently indeterminate operation-proof binding instead of a real check —
  // trading a query for a security-relevant behaviour change. Lazy is the whole
  // win here, with identical semantics.
  let fromDocPromise: Promise<didDocumentsRepo.DidDocumentRow | null> | undefined;
  const fromDoc = (): Promise<didDocumentsRepo.DidDocumentRow | null> => {
    fromDocPromise ??= didDocumentsRepo.findByPeerId(db, fromAddr.peerId);
    return fromDocPromise;
  };

  let protocolMsg;
  try { protocolMsg = decodeProtocolMessage(body); }
  catch { /* Not a protocol message */ }

  if (protocolMsg && protocolMsg.protocol) {
    console.log(`[tsp-bridge] routeProtocolMessage: protocol=${protocolMsg.protocol} correlationId=${protocolMsg.correlationId?.slice(0, 8) ?? 'none'}`);

    // ── Transaction coordinator routing ──────────────────────────────
    // Route tx_prepare / tx_commit / tx_abort / tx_inquiry / tx_query
    // messages to the server's transaction coordinator, which dispatches
    // to the registered participants (identity_push, name_register,
    // name_resolve, identity_lookup, exchange:*).
    if (inboundTx && isTxProtocol(protocolMsg.protocol)) {
      try {
        const txMsg = protocolMsg.payload as TxWireMessage;

        // F-010 / R1: authority from a SIGNED operation document rather than from the
        // transport that carried it. `remoteDid` is the envelope sender here, so the
        // proof's actor must be that sender.
        //
        // BEFORE dedup, deliberately: a refused prepare must not consume its
        // (txId, messageId) key, or a corrected retry would be swallowed as a replay.
        // F-010 / R1: bind the proof's actor to the SENDER's published operation key. The
        // actor is a CESR VID — an agent's is the CESR encoding of its live Ed25519 keystore
        // key (`meta.vid`), which this node holds as the identity's current key. Passing
        // `remoteDid` compared a CESR key against a DID, which can never match: every prepare
        // was reported `invalid` (observed 2026-09-25) and `enforce` would have refused all
        // cross-node work. An unknown key yields `undefined`, and the binding is then
        // honestly `indeterminate` rather than a false substitution.
        const senderVid = await resolveOperationVid(db, (await fromDoc())?.uuid);
        const refusal = proofRefusalResponse(txMsg, { senderVid });
        if (refusal) {
          await sendTspGenResponse(transport, fromAddr, remoteDid, {
            protocol: refusal.kind,
            correlationId: protocolMsg.correlationId,
            payload: refusal,
          });
          return;
        }

        // H7: deduped entry point — a replayed tx_* message is recognised and dropped
        // WITHOUT re-invoking the coordinator, and must NOT fall through to the
        // "unrecognized protocol message" branch below (a replay is not unrecognised).
        const { duplicate, response } = await inboundTx(txMsg);
        if (duplicate) {
          console.log(`[tsp-bridge] duplicate ${protocolMsg.protocol} suppressed (not re-applied)`);
          return;
        }
        if (response) {
          await sendTspGenResponse(transport, fromAddr, remoteDid, {
            protocol: response.kind,
            correlationId: protocolMsg.correlationId,
            payload: response,
          });
          return;
        }
      } catch (err) {
        // A RECOGNISED tx message must NOT fall through to the F-029 "unrecognised
        // protocol" branch below. Falling through printed
        //   REJECTED unrecognised protocol message "tx_prepare" … (F-029 / Y5-reject)
        // for messages this bridge had just recognised and (usually) already delivered —
        // the failures seen in the field were `Cannot write to a stream that is closed` and
        // `connect ECONNREFUSED` while sending the RESPONSE, so the message was mislabelled
        // as foreign traffic. The same principle is already stated below for the duplicate
        // case ("a replay is not unrecognised"); it applies to the error case too.
        console.error(`[tsp-bridge] tx message handler error:`, (err as Error)?.message);
        return;
      }
    }

    // ── Unrecognised protocol message — REFUSED, not stored (F-029 / ruling Y5-reject) ──
    //
    // This used to be `messagesRepo.create({ type: `tsp-${protocolMsg.protocol}` })`. That
    // table is what the chat UI reads, so an unrecognised protocol message became
    // indistinguishable from real traffic — an unsolicited write into a peer's history.
    // The stack now says no to what it cannot interpret; `shouldStoreUnrecognisedProtocol()`
    // carries the policy, and the `tsp-raw` branch below is untouched because a plain
    // message between peers IS chat traffic.
    if (shouldStoreUnrecognisedProtocol(protocolMsg.protocol)) {
      await messagesRepo.create(db, {
        fromDidDocumentUuid: (await fromDoc())?.uuid ?? null,
        toDidDocumentUuid: null,
        type: `tsp-${protocolMsg.protocol}`,
        payload: new Uint8Array(body),
      });
      return;
    }
    console.warn(
      describeUnrecognisedProtocolRefusal(protocolMsg.protocol, {
        fromDidDocumentUuid: (await fromDoc())?.uuid ?? null,
        bodyLength: body.length,
      }),
    );
    return;
  } else {
    // ── Raw message — store for later inspection ─────────────────────
    await messagesRepo.create(db, {
      fromDidDocumentUuid: (await fromDoc())?.uuid ?? null,
      toDidDocumentUuid: null,
      type: 'tsp-raw',
      payload: new Uint8Array(body),
    });
  }
}

// ---------------------------------------------------------------------------
// Start the TSP bridge
// ---------------------------------------------------------------------------

/**
 * Start the TSP transport on the given libp2p node and wire inbound
 * messages into the transaction coordinator.
 *
 * @param db       YugabyteDB DataSource
 * @param node     Running libp2p node
 * @param identity Server VTA identity (keys, DID, DID document)
 * @param onInboundResponse Optional callback for matching inbound TSP_GEN
 *   responses to pending correlationIds (e.g. ServerTspRequestAdapter).
 *   When provided, it is called BEFORE the coordinator.  If it returns
 *   `true`, the message was consumed and no further routing occurs.
 * @param inboundTx The DEDUPED inbound 2PC entry point for routing
 *   tx_* messages to registered participants.
 */
/**
 * Resolve the DID document named by an envelope's `VID_sndr`.
 *
 * TSP 1.0 carries the sender's identity in the VID slot, so the receiver must
 * turn that VID into keys before it can verify anything — and it must do so
 * WITHOUT trusting the frame:
 *
 * 1. A long-form `did:peer:4` is self-certifying: decode it offline and check
 *    that the hash commits to the document we decoded (`verifyDidPeer4`).
 *    This is the path every agent uses (see `deriveContactDid`).
 * 2. Anything else (`did:scid:vh`, a short-form peer4) is only known if we
 *    already hold its document — take it from `did_documents`.
 *
 * There is deliberately no network fallback: resolving a VID by calling out to
 * the peer that sent the frame would let that peer nominate its own keys.
 */
async function resolveSenderDocument(
  db: DataSource,
  vid: Vid,
): Promise<DidDocument | undefined> {
  if (isLongFormPeer4(vid)) {
    try {
      const document = resolveDidPeer4(vid);
      if (!(await verifyDidPeer4(vid))) {
        console.warn(
          `[tsp-bridge] sender VID ${vid.slice(0, 24)}... does not hash to its own document — dropping`,
        );
        return undefined;
      }
      return document;
    } catch (err) {
      console.warn(
        `[tsp-bridge] cannot decode sender VID ${vid.slice(0, 24)}...: ${(err as Error)?.message ?? err}`,
      );
      return undefined;
    }
  }

  const row = await didDocumentsRepo.findByRealDid(db, vid);
  if (!row?.documentJson) {
    console.warn(
      `[tsp-bridge] sender VID ${vid.slice(0, 24)}... is not a peer4 DID and its document is not ` +
      'stored — dropping (cannot verify a signature without a key)',
    );
    return undefined;
  }
  return JSON.parse(row.documentJson) as DidDocument;
}

/** A frame whose signature has been verified and whose payload is decrypted. */
interface OpenedInbound {
  envelope: TspEnvelope;
  /** The sender's document, resolved from `VID_sndr`. */
  senderDocument: DidDocument;
  /** The sender's authoritative identity DID (the document's `id`). */
  senderRealDid: string;
}

/**
 * Verify and decrypt one inbound frame.
 *
 * Returns `undefined` — after logging the reason — for any frame we must not act
 * on. `TspDecryptError` is distinguished from a signature/parse failure so an
 * operator can tell "wrong keys" from "forged".
 */
async function openInbound(
  db: DataSource,
  message: Uint8Array,
  peek: PeekedEnvelope,
): Promise<OpenedInbound | undefined> {
  const senderDocument = await resolveSenderDocument(db, peek.vidSender);
  if (!senderDocument) return undefined;

  let senderPublicKey: Uint8Array;
  try {
    senderPublicKey = extractEd25519PublicKey(senderDocument);
  } catch {
    console.warn('[tsp-bridge] cannot extract an Ed25519 key from the sender document — dropping');
    return undefined;
  }

  const senderRealDid = senderDocument.id!;

  // Only offer decryption keys when the frame IS confidential, and hint the KEM
  // this server's stored view of the peer says was used — the AEAD decides, so
  // the hint only affects the order of the two attempts.
  let decryption;
  if (peek.confidential) {
    const store = new DsRelationshipStore(db, new DsIdentityResolver(db));
    const relRecord = await store.get(serverIdentity!.realDid, senderRealDid);
    decryption = decryptionKeysFor(!!relRecord?.remoteHybridKemKey);
  }

  try {
    const envelope = await tspOpen({ message, senderPublicKey, decryption });
    return { envelope, senderDocument, senderRealDid };
  } catch (err) {
    if ((err as Error)?.name === 'TspDecryptError') {
      console.warn(
        `[tsp-bridge] cannot OPEN ${peek.payloadType ?? 'confidential payload'} from ` +
        `${peek.vidSender.slice(0, 24)}... — no KEM of ours matches the sender's ` +
        `(this server holds #key-kem: ${!!serverIdentity?.hybridKemKeyPair}): ${(err as Error)?.message ?? err}`,
      );
    } else {
      console.warn(
        `[tsp-bridge] REJECT ${peek.payloadType ?? 'envelope'} from ${peek.vidSender.slice(0, 24)}... — ` +
        `signature/parse failure: ${(err as Error)?.message ?? err}`,
      );
    }
    return undefined;
  }
}

/**
 * Handle one CESR TSP frame: resolve → verify → open → dispatch.
 *
 * Dispatch is on the payload type found INSIDE the verified envelope, never on
 * the type `peekEnvelope` reported. A confidential frame's cleartext has no type
 * at all, so a peek-based dispatch routes every sealed control message down the
 * wrong path (that is how sealed `XRFD`s used to become silent no-ops).
 */
async function dispatchInbound(
  db: DataSource,
  transport: Libp2pTransport,
  message: Uint8Array,
  peek: PeekedEnvelope,
  fromAddr: TransportAddress,
  onInboundResponse?: (body: Uint8Array) => boolean,
  inboundTx?: InboundTxRouter,
): Promise<void> {
  if (!serverIdentity) return;

  const opened = await openInbound(db, message, peek);
  if (!opened) return;

  const { envelope, senderDocument, senderRealDid } = opened;
  const senderVid = envelope.vidSender;
  const payload = envelope.payload;

  // Addressee check (§6.4): a message sealed to someone else is not ours to act
  // on. Compared against BOTH of our VIDs — the contact VID agents address, and
  // the raw identity DID that same-host callers still use.
  if (envelope.vidReceiver !== null && !localVids().includes(envelope.vidReceiver)) {
    console.warn(
      `[tsp-bridge] ${payload.type} addressed to ${envelope.vidReceiver.slice(0, 24)}... ` +
      `— not us (ours: ${wireVid().slice(0, 24)}...) — dropping`,
    );
    return;
  }

  // Record the sender's live libp2p endpoint, now that its identity is verified.
  // Idempotent, and it never creates an identity: the handshake below does that.
  if (fromAddr?.peerId) {
    try {
      const resolved = await new DsIdentityResolver(db).resolveRemoteIdentity({
        did: senderRealDid,
        method: senderRealDid.startsWith('did:scid:vh:') ? 'did:scid:vh' : 'did:peer:4',
        isPrimary: false,
        recordedByNode: 'tsp-bridge',
        peerId: fromAddr.peerId,
        createIfMissing: false,
      });
      if (resolved) {
        console.log(
          `[tsp-bridge] recorded endpoint ${fromAddr.peerId.slice(0, 12)}… → ${senderRealDid.slice(0, 24)}…`,
        );
      }
    } catch (err) {
      console.warn('[tsp-bridge] failed to record sender endpoint:', (err as Error)?.message ?? err);
    }
  }

  switch (payload.type) {
    case 'TSP_RFI':
      await processRfi(
        db, transport, payload, fromAddr, senderDocument,
        senderVid, envelope.payloadVidSender, envelope.vidReceiver,
      );
      return;

    case 'TSP_RFA':
      await processRfa(
        db, payload, fromAddr, senderDocument,
        senderVid, envelope.payloadVidSender, envelope.vidReceiver,
      );
      return;

    case 'TSP_PAD':
      // Carries nothing by design (traffic shaping): always a no-op.
      return;

    case 'TSP_RFD':
      await processRfd(db, payload, senderRealDid);
      return;

    case 'TSP_GEN':
    case 'TSP_CTL': {
      const innerBody = payload.body;
      if (!innerBody || innerBody.length === 0) {
        console.warn(`[tsp-bridge] ${payload.type} from ${senderVid.slice(0, 12)}...: empty body — dropping`);
        return;
      }

      // An answer to something this process asked for is consumed by the caller
      // that asked, before protocol routing gets a chance to misinterpret it.
      if (onInboundResponse?.(innerBody)) {
        console.log('[tsp-bridge] ← TSP_GEN response matched pending correlationId — consumed by adapter');
        return;
      }

      await routeProtocolMessage(db, transport, fromAddr, innerBody, senderVid, inboundTx);
      return;
    }
  }
}

export async function startTspBridge(
  db: DataSource,
  node: Libp2p,
  /**
   * Server VTA identity. Typed as `ServerIdentity` (not duplicated inline) so the
   * module-level identity and this parameter cannot drift apart — the previous
   * inline copy is why adding the PQ pairs required a change in two places.
   */
  identity?: ServerIdentity,
  onInboundResponse?: (body: Uint8Array) => boolean,
  inboundTx?: InboundTxRouter,
): Promise<Libp2pTransport> {
  // Store the server identity for RFI/RFA processing
  if (identity) {
    serverIdentity = identity;
    console.log(`[tsp-bridge] server identity loaded: ${identity.realDid.slice(0, 30)}...`);

    // Derive the wire VID (see `serverContactDid`). Best-effort: on failure we
    // fall back to `realDid`, which keeps same-host agents working and makes the
    // failure visible in the handshake log rather than silent.
    try {
      const derived = await deriveContactDid({
        did: identity.realDid,
        didDocument: identity.didDocument,
      });
      serverContactDid = derived.did;
      console.log(`[tsp-bridge] contact VID: ${derived.did.slice(0, 48)}...`);
    } catch (err) {
      console.error(
        '[tsp-bridge] could not derive a contact VID — falling back to the raw DID, ' +
        `remote agents will not be able to address this server: ${(err as Error)?.message ?? err}`,
      );
    }
  } else {
    console.warn('[tsp-bridge] no server identity provided — RFI/RFA handshake disabled');
  }

  const transport = new Libp2pTransport(node);

  /**
   * Handle one inbound TSP frame.
   *
   * Extracted from the `onMessage` registration below so that registration can
   * hold ONE error boundary around the whole thing: the transport dispatches
   * this handler FIRE-AND-FORGET (Libp2pTransport.dispatchMessage()), so any
   * rejection that escapes here is an unhandled rejection — and under Node's
   * default `--unhandled-rejections=throw`, a fatal error.
   */
  const handleInboundMessage = async (
    message: Uint8Array,
    fromAddr: TransportAddress,
  ): Promise<void> => {
    console.log(`[tsp-bridge] ← inbound message peerId=${fromAddr.peerId.slice(0, 12)}... msgLen=${message.length}`);
    // ── Step 1: Try to detect TSP handshake messages (RFI/RFA) ──────────
    if (serverIdentity) {
      // Distinguishes "this frame is not a CESR TSP envelope" (fall through to the
      // JSON path below) from "this frame IS one and handling it failed" (drop it).
      // Conflating the two is what made a DB failure fatal: the catch fell through
      // to the JSON fallback, which re-ran the same failing DB call on the one line
      // of this handler that had no error boundary.
      let isCesrEnvelope = false;
      try {
        const peek = peekEnvelope(message);
        isCesrEnvelope = true;
        console.log(`[tsp-bridge] peekEnvelope: type=${peek.payloadType ?? '(confidential)'} vidSender=${peek.vidSender.slice(0, 12)}...`);

        // Resolve → verify → decrypt → dispatch, all inside dispatchInbound().
        //
        // The peek above only tells us the frame IS a CESR TSP envelope (so a
        // failure later must drop the frame rather than fall through to the JSON
        // path). It deliberately does NOT drive dispatch: a confidential payload
        // carries no type until it is opened, and every control message here
        // (RFI/RFA/RFD) is sealed, so the type that matters is the one inside the
        // verified envelope.
        await dispatchInbound(db, transport, message, peek, fromAddr, onInboundResponse, inboundTx);
        return;

        // ── Handshake + protocol messages ───────────────────────────────
        //
        // There is deliberately nothing left here: dispatchInbound() owns the
        // RFI/RFA/RFD/PAD/GEN/CTL paths. Keeping a second, peek-driven copy was
        // how this handler drifted from the agent's — it verified a document the
        // envelope no longer carries, dispatched sealed frames by their ciphertext
        // prefix, and answered invites the spec says must be refused.

        // (TSP_GEN / TSP_CTL are dispatched by dispatchInbound() too. The body it
        // routes is the DECRYPTED one: a confidential payload's cleartext is the
        // whole payload, not a `body` field, which is why reading `.body` off the
        // peeked envelope could never have worked for sealed traffic.)
      } catch (err) {
        if (isCesrEnvelope) {
          // The envelope PARSED, so the failure is DOWNSTREAM of framing — a DB or
          // routing error, not a CESR mismatch. Re-routing the same bytes down the
          // JSON path re-ran the same failing DB call on an unguarded line, which
          // is exactly how a transient tserver stall terminated the server on
          // 2026-10-29. Drop the frame; the sender's delivery queue retries it.
          console.error(
            `[tsp-bridge] TSP envelope handling failed (message dropped): ${(err as Error)?.message ?? err}`,
          );
          return;
        }
        console.log(`[tsp-bridge] peekEnvelope failed (not CESR?): ${(err as Error)?.message ?? err}`);
        // Genuinely not a CESR TSP message — fall through to the JSON path.
      }
    }

    // ── Step 2: Try JSON protocol messages (non-CESR, direct JSON) ─────
    await routeProtocolMessage(db, transport, fromAddr, message, '' as Vid, inboundTx);
  };

  transport.onMessage(async (message: Uint8Array, fromAddr: TransportAddress) => {
    // One error boundary for every path above. The transport calls this
    // fire-and-forget, so anything that escapes becomes an unhandled rejection —
    // fatal under Node's default. A transient DB failure must drop one frame,
    // never the server.
    try {
      await handleInboundMessage(message, fromAddr);
    } catch (err) {
      console.error(
        `[tsp-bridge] inbound message handler failed (message dropped) peerId=${fromAddr.peerId.slice(0, 12)}...: ` +
        ((err as Error)?.message ?? String(err)),
      );
    }
  });

  await transport.start();
  return transport;
}