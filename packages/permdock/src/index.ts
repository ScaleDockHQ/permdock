export {
  claim,
  clock,
  context,
  principal,
  tenant,
} from "./conditions/index.ts";
export { opaque } from "./conditions/opaque.ts";
export { sqlFunction } from "./conditions/sql-function.ts";
export type {
  Condition,
  ConditionClock,
  ConditionRef,
  ConditionValue,
  MemberOfCondition,
  MemberOfParent,
  RelatedCondition,
  RelatedHop,
  RestrictedAncestors,
  SqlFunctionArg,
  SqlFunctionCondition,
} from "./conditions/ast.ts";
export {
  hasClockCondition,
  hasConditionOp,
  isCondition,
  isConditionClock,
  isConditionDate,
  isConditionRef,
  isSqlFunctionField,
} from "./conditions/ast.ts";
export { describe, requiredPlans } from "./core/describe.ts";
export type {
  DecisionDescription,
  DescribeMessages,
  DescribeOptions,
} from "./core/describe.ts";
export { describeConsent } from "./core/describe-consent.ts";
export type {
  ConsentDescription,
  ConsentEntry,
  ConsentGroup,
  ConsentOperation,
  DescribeConsentOptions,
} from "./core/describe-consent.ts";
export type { AppData, AppDataSchema } from "./core/app-data.ts";
export type {
  AppObligation,
  ApprovalRequiredDecision,
  Decision,
  Denial,
  DenialDetails,
  DenialReason,
  DeniedDecision,
  ExplainedDecision,
  GrantedDecision,
  LimitDetail,
  MatchedGrant,
  Obligation,
  Quota,
  Trace,
  TraceSkip,
  TraceSkipReason,
} from "./core/decision.ts";
export type { WireDecision, WireDenial } from "./core/wire-denial.ts";
export { accessOutcome } from "./core/access-outcome.ts";
export type { AccessOutcome } from "./core/access-outcome.ts";
export type {
  AccessCheck,
  CheckOptions,
  GrantedKeySets,
  GrantedKeySetsOptions,
} from "./core/check.ts";
export { isGlobalPermission } from "./core/granted-permissions.ts";
export type {
  GrantedPermissionSets,
  GrantedPermissionSetsOptions,
  GrantedPermissionsOptions,
} from "./core/granted-permissions.ts";
export type { MembershipFilter } from "./core/membership-filter.ts";
export {
  PermDockApprovalRequiredError,
  PermDockDeniedError,
  PermDockRevokedError,
  PermDockValidationError,
} from "./core/errors.ts";
export type { ProblemDetails, RevokedCode } from "./core/errors.ts";
export { parsePermDockDigest } from "./core/digest.ts";
export type { PermDockDigest } from "./core/digest.ts";
export { memoryRevocationFeed } from "./core/revocations.ts";
export { memoryConnectedClientSource } from "./core/connected-clients.ts";
export type {
  ConnectedClient,
  ConnectedClientQuery,
  ConnectedClientRecord,
  ConnectedClientSource,
  MemoryConnectedClientSource,
} from "./core/connected-clients.ts";
export type {
  RevocationEvent,
  RevocationFeed,
  RevocationListener,
} from "./core/revocations.ts";
export {
  memoryEntitlementSource,
  memoryMembershipSource,
  subjectMembershipSource,
  memoryCustomRoleSource,
  memorySnapshotSource,
  memorySettingsSource,
} from "./core/memory-sources.ts";
export { principalDisplay } from "./core/principal-display.ts";
export { memoryPrincipalSource } from "./core/principal-source.ts";
export type {
  PrincipalDisplay,
  PrincipalIdentity,
  PrincipalIdentityLink,
  PrincipalSource,
} from "./core/principal-source.ts";
export {
  decideAutomation,
  memoryAutomationSource,
  parseAutomation,
} from "./core/automation.ts";
export type {
  Automation,
  AutomationDecision,
  AutomationMode,
  AutomationRequest,
  AutomationSource,
  DecideAutomationOptions,
  MemoryAutomationSource,
} from "./core/automation.ts";
export {
  decideSupportSession,
  parseSupportSession,
} from "./core/support-session.ts";
export type {
  DecideSupportSessionOptions,
  SupportSession,
  SupportSessionDecision,
  SupportSessionPolicy,
  SupportSessionRequest,
} from "./core/support-session.ts";
export {
  approvalPolicies,
  memoryApprovalPolicySource,
  validateApprovalPolicy,
} from "./core/approval-policies.ts";
export { APPROVAL_POLICY_UNAVAILABLE } from "./core/approval-state.ts";
export type {
  ApprovalPolicies,
  ApprovalPolicy,
  ApprovalPolicyProblem,
  ApprovalPolicySource,
  ApprovalPolicyValidation,
} from "./core/approval-policies.ts";
export {
  claimsFirst,
  composeMemberships,
  countHolders,
  isExternallyManaged,
} from "./core/memberships.ts";
export { stripeEntitlementSource } from "./core/stripe-entitlements.ts";
export type { StripeEntitlementsClient } from "./core/stripe-entitlements.ts";
export { limits, memoryLimitStore } from "./core/limits.ts";
export type { Limits } from "./core/limits.ts";
export { memoryRelationSource } from "./core/memory-relations.ts";
export type {
  MemoryEdge,
  MemoryRelationSourceData,
} from "./core/memory-relations.ts";
export { accessSummary } from "./core/access-summary.ts";
export type { AccessSummary } from "./core/access-summary.ts";
export { whoCan } from "./core/who-can.ts";
export type { Holder, HoldingVia, WhoCan } from "./core/who-can.ts";
export {
  isPortableCondition,
  memoryPolicySource,
  hostedPolicies,
  mergeHostedGrants,
  parsePolicyDocument,
  policyDocumentFromClaims,
} from "./core/hosted.ts";
export { signPolicyDocument } from "./core/policy-sign.ts";
export type { SignPolicyDocumentOptions } from "./core/policy-sign.ts";
export {
  signSnapshot,
  snapshotClaims,
  snapshotFromClaims,
} from "./core/snapshot-sign.ts";
export type {
  SignSnapshotOptions,
  SnapshotClaims,
} from "./core/snapshot-sign.ts";
export type {
  HostedGrant,
  HostedGrantDropReason,
  HostedGrantDropped,
  PolicyDocument,
  PolicySource,
} from "./core/hosted.ts";
export type {
  CredentialVerifier,
  DecisionProvider,
  DecisionSink,
  LimitConsumeInput,
  LimitRemaining,
  LimitStore,
  EntitlementSource,
  CustomRoleContext,
  Intent,
  MemberEntry,
  MembershipSource,
  RelationChain,
  RelationGroup,
  RelationHolder,
  RelationScope,
  RelationSource,
  CustomRoleSource,
  CustomRoleSourceFactory,
  SettingsSource,
  SnapshotSource,
  SourceCall,
  SourceContext,
  SourceMemo,
  SubjectResolver,
  TenantSettings,
  TokenFailureCause,
  TokenSigner,
  TokenVerifier,
  VerificationFailure,
  VerifiedToken,
  VersionContext,
  VersionQuery,
  WhereCompiler,
} from "./core/interfaces.ts";
export { instanceCache } from "./core/instance-cache.ts";
export type {
  CustomRoleOwner,
  InstanceCache,
  InstanceCacheKey,
  InstanceCacheOptions,
  InstanceCacheStats,
} from "./core/instance-cache.ts";
export { memorySubjectCache } from "./core/subject-cache.ts";
export type {
  MemorySubjectCacheOptions,
  SubjectCache,
  SubjectRecord,
} from "./core/subject-cache.ts";
export { memoryVersionCache } from "./core/version-cache.ts";
export {
  postgresCacheVersionStore,
  runtimeCacheVersionStore,
} from "./core/version-stores.ts";
export type { QueryableLike, RuntimeCacheLike } from "./core/version-stores.ts";
export type {
  MemoryVersionCacheOptions,
  VersionCache,
  VersionCacheStats,
  VersionStore,
  VersionStoreEntry,
} from "./core/version-cache.ts";
export type {
  ClientBundle,
  ExpandedSnapshot,
  SnapshotGrantRef,
  SnapshotListRef,
  SnapshotCustom,
  SnapshotStatic,
  CustomRoleRecord,
  SnapshotWireAssignable,
  SnapshotWireCondition,
  SnapshotWireGrant,
  SnapshotWirePermission,
  SnapshotPermissionRef,
  SnapshotTermsHead,
  LocalCustomRoleTable,
  LocalMembershipRows,
  LocalRowColumn,
  LocalRowValue,
  LocalSnapshotManifest,
  LocalSnapshotRows,
  Snapshot,
  SnapshotAssignable,
  SnapshotGrant,
  SnapshotGrantTerms,
  SnapshotTenants,
  SnapshotNotEntitled,
  SnapshotScope,
} from "./core/snapshot-types.ts";
export type {
  AccessEvent,
  AuthEvent,
  AutomationEvent,
  CredentialEvent,
  DecisionEvent,
  DecisionToolCall,
  DeliveryChannel,
  DeliveryEvent,
  DeliveryFailureCause,
  DirectoryEvent,
  EmailCategory,
  MembershipEvent,
  SinkEvent,
} from "./core/event-types.ts";
export { deliveryEvent } from "./core/delivery-event.ts";
export { arazzoFindings, simulateArazzo } from "./core/arazzo.ts";
export type {
  ArazzoFinding,
  ArazzoPlan,
  ArazzoSimulateInput,
  ArazzoStepResult,
} from "./core/arazzo.ts";
export { decideActions } from "./core/decide-actions.ts";
export type {
  ActionOutcome,
  ActionSet,
  DecideActionsOptions,
  RowActions,
} from "./core/decide-actions.ts";
export { decidePlan } from "./core/decide-plan.ts";
export type {
  DecidePlanOptions,
  OperationPlan,
  OperationPlanCall,
  OperationPlanStep,
} from "./core/decide-plan.ts";
export { emptySnapshot, fromSnapshot } from "./core/from-snapshot.ts";
export { clientBundle } from "./core/client-bundle.ts";
export {
  RELATIONSHIPS,
  relationshipGrants,
  relationshipLevels,
} from "./core/relationship-levels.ts";
export type {
  RecordAccess,
  Relationship,
  RelationshipBinding,
  RelationshipGrantsInput,
  RelationshipLevels,
  RelationshipLevelsInput,
} from "./core/relationship-levels.ts";
export { customRoleRecord } from "./core/custom-role-record.ts";
export { readSnapshot } from "./core/snapshot-compact.ts";
export { localSnapshotManifest } from "./core/local-manifest.ts";
export { parseLocalSnapshotManifest } from "./core/parse-local-manifest.ts";
export {
  getPermDock,
  getPermDockSync,
  memoryTenantSettingsSource,
  type TenantSettingsLookup,
  parseSnapshot,
} from "./core/permdock.ts";
export { wrapPermDock } from "./core/wrap.ts";
export { shadowMode } from "./core/shadow.ts";
export type {
  LegacyCheck,
  ShadowMismatch,
  ShadowOptions,
} from "./core/shadow.ts";
export type { PermDockOverrides, PermDockWrap } from "./core/wrap.ts";
export type { RequestContext } from "./core/request-context.ts";
export { mayAccess } from "./core/may-access.ts";
export type {
  PermittedIdsOptions,
  PermittedScopeIdsOptions,
} from "./core/may-use.ts";
export {
  customRoleClaim,
  parseCustomRoleEntry,
  resolveCustomRole,
  validateCustomRole,
} from "./core/custom-roles.ts";
export { decideCustomRole } from "./core/decide-custom-role.ts";
export type {
  CustomRoleDecision,
  DecideCustomRoleOptions,
} from "./core/decide-custom-role.ts";
export { expandLeading, memoryQualifierSource } from "./core/qualifiers.ts";
export type {
  MemoryQualifierValues,
  QualifierCheck,
  QualifierQuery,
  QualifierSource,
} from "./core/qualifiers.ts";
export { customRoleSource } from "./core/custom-role-source.ts";
export type {
  CustomRoleReader,
  CustomRoleSourceOptions,
} from "./core/custom-role-source.ts";
export type {
  CustomRoleDrop,
  CustomRoleDropReason,
  CustomRoleRename,
  CustomRoleEntry,
  CustomRoleValidation,
  ResolvedCustomRole,
  ResolveCustomRoleOptions,
  ValidateCustomRoleOptions,
} from "./core/custom-roles.ts";
export type { InstanceOptions } from "./core/instance-options.ts";
export type { PermissionCheck, PermissionState } from "./core/checks.ts";
export { assignableFor } from "./core/assignable-for.ts";
export type { AssignableForOptions } from "./core/assignable-for.ts";
export { snapshotFor } from "./core/snapshot-for.ts";
export type { SnapshotForOptions } from "./core/snapshot-for.ts";
export type {
  PermDockOptions,
  DecideIdsOptions,
  DecideOptions,
  LoadedRows,
  DeriveOptions,
  PermDock,
  RowData,
  RowPair,
  SimulateOptions,
  UncheckedData,
  SnapshotOptions,
  WhereOptions,
  WhereResult,
} from "./core/permdock.ts";
export { definePermissions } from "./core/permissions.ts";
export { OPERATION_RISKS, isOperationRisk } from "./core/operation-risks.ts";
export type { OperationRisk } from "./core/operation-risks.ts";
export { defineOperations } from "./core/operations.ts";
export type {
  Operation,
  OperationData,
  OperationDefinition,
  OperationEffect,
  OperationExplanation,
  OperationInput,
  OperationMap,
  OperationMeta,
} from "./core/operations.ts";
export {
  findPermission,
  getResource,
  isPermission,
  listPermissions,
  mergePermissions,
} from "./core/permission-registry.ts";
export { formerKeys, resource } from "./core/permission-leaf.ts";
export { crud, readable, writable } from "./core/presets.ts";
export { ofClass, transitions } from "./core/transitions.ts";
export type { TransitionDefinition } from "./core/transitions.ts";
export type { MetaValue } from "./core/permissions.ts";
export type {
  ActionMeta,
  PermissionsOf,
  PermissionsOptions,
  Permission,
  PermissionKind,
  PermissionTree,
  ResourceInit,
  ResourceLevel,
  ResourceAudit,
  ResourceMeta,
  ResourceQualifier,
  ResourceXTree,
  ResourceNode,
  ResourceOptions,
  ArrayRelation,
  ArrayRelationGroup,
  ComputedRelation,
  EdgeGroup,
  EdgeGroups,
  EdgeMatch,
  EdgeRelation,
  FieldRelation,
  PrincipalRelation,
  ResourceLink,
  ResourceParent,
  ResourceRelation,
  ResourceRelationInput,
  ResourceRestricted,
  RowOf,
} from "./core/permission-types.ts";
export type {
  OperationNameOf,
  PermissionOf,
  PlanNameOf,
  ScopeNameOf,
  VocabularyOf,
} from "./core/type-helpers.ts";
export type {
  PERMISSION_ROW,
  POLICY_SCOPES,
  RESOURCE_NAME,
  RESOURCE_X,
} from "./core/brands.ts";
export {
  allOf,
  anyOf,
  definePolicy,
  holder,
  isRoleName,
  manager,
  requiresApproval,
  separationConflicts,
  user,
} from "./core/policy.ts";
export { normalizeAssurance, role } from "./core/role-builder.ts";
export { allow, deny } from "./core/grant-builders.ts";
export { normalizeApproval } from "./core/approval-normalize.ts";
export { approvalFingerprint } from "./core/token.ts";
export type {
  AnyOfApprover,
  Approver,
  ApproverInput,
  ManagerApprover,
  PermissionApprover,
  RoleNameOf,
  UserApprover,
} from "./core/policy.ts";
export type {
  ActivationOption,
  ApprovalEscalation,
  ApprovalCombine,
  ApprovalFallback,
  ApprovalMode,
  ApprovalOption,
  ApprovalRequirement,
  ApprovalStage,
  AssuranceRequirement,
  BreakGlassOptions,
  BreakGlassRequirements,
  BreakGlassSpec,
  ClosureContext,
  ClosureGrantFn,
  DelegationInput,
  DelegationTarget,
  PolicyOAuthScope,
  PolicySelfData,
  SelfDataInput,
  Grant,
  GrantCondition,
  GrantLimit,
  GrantMeta,
  GrantOptions,
  GrantScope,
  GrantValidity,
  HostedGrantRef,
  MembershipFixture,
  WireValidity,
  ObligationInput,
  Policy,
  PolicyAppDataSchemas,
  PolicyDelegation,
  SeparationConflict,
  PrincipalOf,
  PolicyScopes,
  RoleBinding,
  RoleOptions,
  RoleScope,
  SubjectOf,
  SupportAccessOptions,
  SupportConsent,
  ValidateMode,
  AdvisorAccessOptions,
  AdvisorSpec,
} from "./core/policy-types.ts";
export {
  advisorAccess,
  advisorTenants,
  decideAdvisorInvitation,
  decideAdvisorJoin,
} from "./core/advisor-access.ts";
export type {
  AdvisorInvitation,
  AdvisorInvitationDecision,
  AdvisorInvitationRequest,
  AdvisorJoinRequest,
  AdvisorTenant,
} from "./core/advisor-access.ts";
export { activate, breakGlass, supportAccess } from "./core/elevated.ts";
export type { ActivateInput } from "./core/elevated.ts";
export {
  actor,
  anyone,
  assurance,
  authenticated,
  bot,
  inherit,
  plan,
  relation,
} from "./core/grantee.ts";
export type {
  BotGrantee,
  Grantee,
  GranteeInput,
  InheritGrantee,
  RelationGrantee,
} from "./core/grantee.ts";
export type {
  PolicyScopesInput,
  Scope,
  ScopeDeclaration,
  ScopeNames,
  ScopeSupport,
  ScopeSupportInput,
} from "./core/scopes.ts";
export {
  normalizeMembership,
  normalizeMemberships,
  resolveScope,
} from "./core/scope-helpers.ts";
export {
  definePlans,
  defineRoles,
  findRole,
  isPlan,
  isRole,
  listPlans,
  listRoles,
} from "./core/vocabulary.ts";
export type {
  Plan,
  PlanTree,
  Role,
  RoleMeta,
  RoleTree,
  Vocabulary,
  VocabularyOptions,
} from "./core/vocabulary.ts";
export { checkRoleChange, decideRoleChange } from "./core/ownership.ts";
export type {
  RoleChange,
  RoleChangeCheck,
  RoleChangeCheckInput,
  RoleRules,
  RoleChangeDecision,
  RoleChangeOptions,
  RoleChangeTarget,
} from "./core/ownership.ts";
export { decideInvitation, decideJoin } from "./core/invitation.ts";
export type {
  Invitation,
  InvitationDecision,
  InvitationOptions,
  InvitationRequest,
  Invitee,
  JoinDecision,
  JoinOptions,
  JoinRequest,
  MembershipPolicy,
  MembershipPolicyViolation,
} from "./core/invitation.ts";
export { decideRoleReplacement, decideRoleSet } from "./core/role-set.ts";
export type {
  RoleReplacement,
  RoleSet,
  RoleSetDecision,
  RoleSetTarget,
} from "./core/role-set.ts";
export {
  CLOUDEVENTS_BATCH_CONTENT_TYPE,
  CLOUDEVENTS_CONTENT_TYPE,
  CLOUD_EVENT_TYPES,
  RESERVED_CLOUD_EVENT_TYPES,
  accessEvent,
  automationEvent,
  cloudEventType,
  credentialEvent,
  membershipEvent,
  memoryDecisionSink,
  signDecisionBatch,
  supportSessionEvent,
  toCloudEvent,
} from "./core/sink.ts";
export type {
  CatalogEventData,
  CatalogFinding,
  CatalogFindingCode,
  CloudEvent,
  CloudEventOptions,
  CloudEventType,
  MemoryDecisionSink,
  MemoryDecisionSinkOptions,
  SignDecisionBatchOptions,
} from "./core/sink.ts";
export {
  parseCatalogEventData,
  parseCloudEvent,
  parseCloudEventBatch,
  parseSinkEvent,
  parseSinkEvents,
} from "./core/parse-sink-events.ts";
export {
  ACCESS_EVENT_SCHEMA,
  AUTOMATION_EVENT_SCHEMA,
  CATALOG_EVENT_SCHEMA,
  CREDENTIAL_EVENT_SCHEMA,
  DECISION_EVENT_SCHEMA,
  DELIVERY_EVENT_SCHEMA,
  DIRECTORY_EVENT_SCHEMA,
  EVENT_SCHEMA_IDS,
  MEMBERSHIP_EVENT_SCHEMA,
  SINK_EVENT_SCHEMAS,
} from "./core/event-schemas.ts";
export type { JsonSchemaNode } from "./core/json-schema.ts";
export { OCSF_VERSION, accessToOcsf, toOcsf } from "./core/ocsf.ts";
export { CSV_COLUMNS, toCsvRow } from "./core/csv.ts";
export { catalogFingerprint } from "./core/catalog-fingerprint.ts";
export { canonicalJson } from "./core/canonical-json.ts";
export { sha256Digest } from "./core/sha256.ts";
export { attenuate } from "./core/attenuate.ts";
export {
  coveredByDelegation,
  delegatedPermissions,
} from "./core/delegation.ts";
export {
  capabilityFromClaims,
  linkPolicyViolation,
  parseCapability,
  parseCapabilityClaim,
  signCapability,
} from "./core/capability.ts";
export type {
  Capability,
  CapabilityClaim,
  CapabilityConfirmation,
  CapabilityInput,
  CapabilityPrincipal,
  CapabilityRedeemer,
  LinkPolicy,
  LinkPolicyViolation,
  CapabilityOptions,
} from "./core/capability.ts";
export {
  credentialDelegation,
  credentialPolicyViolation,
  decideCredential,
  isFeedId,
  parseCredential,
} from "./core/credential.ts";
export type {
  ApiKeyPrincipal,
  Credential,
  CredentialDecision,
  CredentialKind,
  CredentialPermission,
  CredentialPermissionInput,
  CredentialPolicy,
  CredentialPolicyViolation,
  CredentialRequest,
  DecideCredentialOptions,
} from "./core/credential.ts";
export { credentialPermissions } from "./core/credential-permissions.ts";
export type {
  CredentialPermissionPick,
  CredentialPermissionRefusal,
  CredentialPermissions,
  CredentialPermissionsOptions,
} from "./core/credential-permissions.ts";
export type { OcsfAuthorizeSession, OcsfUserManagement } from "./core/ocsf.ts";
export type { ActorKind, AdapterId, MembershipVia } from "./core/open-union.ts";
export type {
  Actor,
  AgentRun,
  Assurance,
  AuthorizationDetail,
  Binding,
  CustomRole,
  CustomRoleGrant,
  Delegation,
  GnapAccess,
  LeadingQualifier,
  Membership,
  Principal,
  PrincipalKind,
  SharedCustomRole,
  Subject,
  VerifiedClaims,
} from "./core/subject.ts";
export type { ClientNames } from "./core/clients.ts";
