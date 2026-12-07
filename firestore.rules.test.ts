/**
 * Phase 0 Security TDD Specification Tests for DEFECTVISION Firestore Rules.
 * Verifies the "Dirty Dozen" adversarial payloads against firestore.rules.
 * Run against the Firebase Rules Emulator when @firebase/rules-unit-testing is available.
 */

export interface AdversarialCase {
  id: number;
  name: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_CASES: AdversarialCase[] = [
  {
    id: 1,
    name: 'Unauthenticated read of user bookmark',
    operation: 'get',
    path: '/users/user_alpha/bookmarks/bm_1',
    auth: null,
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Cross-tenant get of another user profile',
    operation: 'get',
    path: '/users/user_alpha',
    auth: { uid: 'user_beta', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Cross-tenant list of another user bookmarks',
    operation: 'list',
    path: '/users/user_alpha/bookmarks',
    auth: { uid: 'user_beta', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Unverified email creating user profile',
    operation: 'create',
    path: '/users/user_alpha',
    auth: { uid: 'user_alpha', email_verified: false },
    payload: {
      uid: 'user_alpha',
      displayName: 'Unverified User',
      department: 'QA',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Identity spoofing ownerId on bookmark creation',
    operation: 'create',
    path: '/users/user_alpha/bookmarks/bm_spoof',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      ownerId: 'user_beta',
      reportId: 'rep_1',
      reportCode: 'DV-2026-1001',
      productName: 'PCB Module',
      note: 'Spoofed owner',
      priority: 'high',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Shadow ghost field injection (isAdmin)',
    operation: 'create',
    path: '/users/user_alpha/bookmarks/bm_ghost',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      ownerId: 'user_alpha',
      reportId: 'rep_1',
      reportCode: 'DV-2026-1001',
      productName: 'PCB Module',
      note: 'Valid note',
      priority: 'low',
      isAdmin: true,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Path ID poisoning with invalid characters',
    operation: 'create',
    path: '/users/user_alpha/bookmarks/bad$id!../poison',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      ownerId: 'user_alpha',
      reportId: 'rep_1',
      reportCode: 'DV-2026-1001',
      productName: 'PCB Module',
      note: 'Poisoned ID',
      priority: 'medium',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Volumetric overflow exceeding 600-char note limit',
    operation: 'create',
    path: '/users/user_alpha/bookmarks/bm_overflow',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      ownerId: 'user_alpha',
      reportId: 'rep_1',
      reportCode: 'DV-2026-1001',
      productName: 'PCB Module',
      note: 'X'.repeat(605),
      priority: 'high',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Forged client timestamp not matching request.time',
    operation: 'create',
    path: '/users/user_alpha/savedSites/site_1',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      ownerId: 'user_alpha',
      placeId: 'ChIJN1t_tDeuEmsRUsoyG83frY4',
      label: 'Metrology Lab',
      siteType: 'calibration_lab',
      notes: 'ISO-17025 certified',
      createdAt: '2020-01-01T00:00:00Z',
      updatedAt: '2020-01-01T00:00:00Z',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Mutation of immutable ownerId field on update',
    operation: 'update',
    path: '/users/user_alpha/bookmarks/bm_1',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      ownerId: 'user_gamma',
      note: 'Hijacked',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Value poisoning with out-of-enum priority on update',
    operation: 'update',
    path: '/users/user_alpha/bookmarks/bm_1',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      priority: 'super_critical_invalid',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Score tampering update on immutable gameRun record',
    operation: 'update',
    path: '/users/user_alpha/gameRuns/run_1',
    auth: { uid: 'user_alpha', email_verified: true },
    payload: {
      score: 9999999,
    },
    expected: 'PERMISSION_DENIED',
  },
];
