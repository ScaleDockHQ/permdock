export { getPermDock, getPermDockSync } from "./create.ts";
export { federationTrust } from "./federation.ts";
export { openfga, spicedb } from "./relations.ts";
export { remotePdp } from "./remote.ts";
export type {
  FederationEntity,
  FederationTrust,
  FederationTrustOptions,
} from "./federation.ts";
export type {
  OpenFgaOptions,
  OpenFgaTuple,
  PdpFactory,
  PdpPermDock,
  RemotePdpAuth,
  RemotePdpCache,
  RemotePdpEndpoints,
  RemotePdpMapping,
  RemotePdpOptions,
  RelationMap,
  SpiceDbCheck,
  SpiceDbOptions,
} from "./types.ts";
