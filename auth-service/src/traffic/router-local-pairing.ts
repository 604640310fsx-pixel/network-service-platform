import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { assertPeerSlot, canonicalRouterIp, routerManagementTarget, type RouterPairedPeer,
  type RouterPeerPairing, type RouterPeerPairingProof } from "./router-slot-leases.js";
import type { XuiNodeAuth } from "./xui-client.js";

type PeerAuthority = {
  readonly nodeId: number;
  readonly managementTarget: string;
  readonly peer: RouterPairedPeer;
};
type SealedLocalPairing = {
  readonly pairing: RouterPeerPairingProof;
  readonly nodes: readonly PeerAuthority[];
};

const roles = ["e1_business","e1_probe","e2_business"] as const;
const hex = /^[a-f0-9]{64}$/;
const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const positiveInteger = (value: number) => Number.isSafeInteger(value) && value > 0;

// This is an opt-in, operator-owned sealed input for the local candidate.
// Nothing from an unauthenticated device request can create this authority.
export function readSealedLocalPairing(directory: string | undefined, readAuth: (nodeId: number) => XuiNodeAuth) {
  if (!directory || !isAbsolute(directory) || realpathSync(directory) !== directory) throw new Error("Private router pairing directory required");
  const owner = process.getuid?.();
  const parent = lstatSync(directory);
  if (!parent.isDirectory() || parent.uid !== owner || (parent.mode & 0o777) !== 0o700) {
    throw new Error("Private router pairing directory invalid");
  }
  const fd = openSync(join(directory,"router_local_pairing"),constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let value: SealedLocalPairing;
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.uid !== owner || info.nlink !== 1 || (info.mode & 0o777) !== 0o600 ||
        info.size === 0 || info.size > 12_288) throw new Error("Private router pairing file invalid");
    value = JSON.parse(readFileSync(fd,"utf8")) as SealedLocalPairing;
  } finally {
    closeSync(fd);
  }
  const proof = value?.pairing;
  if (!proof || !positiveInteger(proof.generation) || !guid.test(proof.deviceId) || !guid.test(proof.deliveryId) ||
      !hex.test(proof.configurationVersion) || !hex.test(proof.bundleSha256) || !hex.test(proof.challengeSha256) ||
      !proof.keys || Object.keys(proof.keys).length !== 3 || !Array.isArray(value.nodes) || value.nodes.length !== 3) {
    throw new Error("Private router pairing scope invalid");
  }
  const keys = roles.map((role) => proof.keys[role]);
  if (new Set(keys).size !== 3 || keys.some((key) => typeof key !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(key) ||
        Buffer.from(key,"base64").toString("base64") !== key || Buffer.from(key,"base64").equals(Buffer.alloc(32)))) {
    throw new Error("Private router pairing public keys invalid");
  }
  for (const role of roles) {
    const matches = value.nodes.filter((entry) => entry?.peer?.role === role);
    const node = matches[0];
    if (matches.length !== 1 || !node || !positiveInteger(node.nodeId) || !hex.test(node.managementTarget) ||
        node.peer.devicePublicKey !== proof.keys[role] || !positiveInteger(node.peer.hostId) ||
        !positiveInteger(node.peer.carrierExitId) || canonicalRouterIp(node.peer.egressIp) !== node.peer.egressIp) {
      throw new Error("Private router pairing peer scope invalid");
    }
    assertPeerSlot(node.peer);
  }
  const {keys: _keys,...scope}=proof;
  return {
    async readPairedDeviceKeys(wanted: RouterPeerPairing) {
      return isDeepStrictEqual(scope,wanted) ? proof : null;
    },
    async localFixedPeerAuthority(generation: number,peer: RouterPairedPeer) {
      if (generation !== proof.generation) return null;
      const entry=value.nodes.find((candidate) => isDeepStrictEqual(candidate.peer,peer));
      if (!entry) return null;
      const auth=readAuth(entry.nodeId);
      if (routerManagementTarget(auth) !== entry.managementTarget) return null;
      return auth;
    },
  };
}
