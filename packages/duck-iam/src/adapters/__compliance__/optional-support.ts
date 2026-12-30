/**
 * Optional adapter methods; `OPTIONAL_SUPPORT` records which shipped adapter implements each.
 * NOTE: declared, not probed; `optional-method-matrix.test.ts` checks the table, so a lost method fails, not skips.
 */
export const OPTIONAL_METHODS = [
  'getSubjectScopedRoles',
  'updateAssignmentScope',
  'getSubjectGrantBoundary',
  'assignRoleMany',
  'revokeRoleMany',
  'withClient',
  'assertWritableId',
  'assertWritableRow',
  'assertWritableGrant',
  'idsKeptAsOne',
] as const

export type OptionalMethod = (typeof OPTIONAL_METHODS)[number]

/** `true` where the adapter implements the method itself. */
export type OptionalSupport = Readonly<Record<OptionalMethod, boolean>>

/**
 * Support matrix for the six shipped adapters; third-party adapters pass their own literal.
 * Gates adapter-level clauses only: `runEngineCapabilityCompliance` pins the engine-fallback methods on all six.
 */
export const OPTIONAL_SUPPORT = {
  // Only drizzle stores a validity window, so it and http, which reads the one its server sends, answer a grant
  // boundary. Drizzle and prisma have batch grants, and only drizzle batch revokes.
  IamDrizzleAdapter: {
    assertWritableId: true,
    assertWritableRow: true,
    assertWritableGrant: false,
    assignRoleMany: true,
    getSubjectGrantBoundary: true,
    getSubjectScopedRoles: true,
    idsKeptAsOne: true,
    revokeRoleMany: true,
    updateAssignmentScope: true,
    withClient: true,
  },
  IamFileAdapter: {
    assertWritableId: false,
    assertWritableRow: false,
    assertWritableGrant: false,
    assignRoleMany: false,
    getSubjectGrantBoundary: false,
    getSubjectScopedRoles: true,
    idsKeptAsOne: false,
    revokeRoleMany: false,
    updateAssignmentScope: true,
    withClient: false,
  },
  // http moves a grant in one PATCH since 6.1.0, so the engine no longer revokes and assigns, and refuses a grant it
  // could not send the revoke for, which the engine asks `assertWritableGrant` about. http, drizzle and prisma refuse
  // ids the validator takes, and drizzle and prisma rows too (a MySQL name over 191 characters), which `import` asks
  // `assertWritableId` and `assertWritableRow` about before its first write.
  IamHttpAdapter: {
    assertWritableId: true,
    assertWritableRow: false,
    assertWritableGrant: true,
    assignRoleMany: false,
    getSubjectGrantBoundary: true,
    getSubjectScopedRoles: true,
    idsKeptAsOne: false,
    revokeRoleMany: false,
    updateAssignmentScope: true,
    withClient: false,
  },
  IamMemoryAdapter: {
    assertWritableId: false,
    assertWritableRow: false,
    assertWritableGrant: false,
    assignRoleMany: false,
    getSubjectGrantBoundary: false,
    getSubjectScopedRoles: true,
    idsKeptAsOne: false,
    revokeRoleMany: false,
    updateAssignmentScope: true,
    withClient: false,
  },
  IamPrismaAdapter: {
    assertWritableId: true,
    assertWritableRow: true,
    assertWritableGrant: false,
    assignRoleMany: true,
    getSubjectGrantBoundary: false,
    getSubjectScopedRoles: true,
    idsKeptAsOne: true,
    revokeRoleMany: false,
    updateAssignmentScope: true,
    withClient: true,
  },
  IamRedisAdapter: {
    assertWritableId: false,
    assertWritableRow: false,
    assertWritableGrant: false,
    assignRoleMany: false,
    getSubjectGrantBoundary: false,
    getSubjectScopedRoles: true,
    idsKeptAsOne: false,
    revokeRoleMany: false,
    updateAssignmentScope: true,
    withClient: false,
  },
} as const satisfies Record<string, OptionalSupport>

export type ShippedAdapterName = keyof typeof OPTIONAL_SUPPORT
