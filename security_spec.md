# DEFECTVISION Firestore Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Strict Owner Isolation**: Every collection lives under `/users/{userId}` and is readable/writable exclusively by the verified owner (`request.auth.uid == userId && request.auth.token.email_verified == true`).
2. **Parent Existence (Master Gate)**: All subcollection writes (`gameRuns`, `batchSummaries`) verify that the parent `/users/{userId}` document exists via `exists(...)`.
3. **Immutable Ownership & Creation Time**: `ownerId` / `uid` and `createdAt` can never be altered after creation. `createdAt` and `updatedAt` must strictly equal `request.time`.
4. **Immutable Terminal Records (`gameRuns`, `batchSummaries`)**: Once recorded, `gameRuns` and `batchSummaries` documents cannot be modified (`allow update: if false;`) to preserve audit integrity.
5. **Strict Volumetric & Schema Bounds**: Every string and numeric field enforces exact limits synchronized verbatim with `firebase-blueprint.json`; no undeclared ghost fields are permitted.
6. **Zero PII Exposure**: User profiles omit email/phone/address fields and disallow all non-owner reads.

## 2. Adversarial Payloads (Must All Be Denied)
1. **Unauthenticated Read**: `GET /users/uid_a/batchSummaries/bat_1` with `auth == null`.
2. **Cross-Tenant Read**: User B (`uid_b`) attempting `GET /users/uid_a/batchSummaries/bat_1`.
3. **Cross-Tenant List**: User B attempting `LIST /users/uid_a/batchSummaries` without owning `resource.data.ownerId`.
4. **Unverified Email Write**: Authenticated user with `email_verified: false` creating `/users/uid_a`.
5. **Identity Spoofing**: User A creating `/users/uid_a/batchSummaries/bat_1` with `ownerId: "uid_b"`.
6. **Shadow / Ghost Field Injection**: Creating a batch summary with extra field `isAdmin: true`.
7. **ID Poisoning**: Creating `/users/uid_a/batchSummaries/invalid$id!with..badchars` or >128 chars.
8. **Denial-of-Wallet String Overflow**: Creating a batch summary with `productName` > 120 chars.
9. **Client Timestamp Forgery**: Creating a batch summary with `createdAt: Timestamp(2020-01-01)` instead of `request.time`.
10. **Immutable Record Mutation**: Updating `passCount` or `score` on existing `batchSummaries` or `gameRuns` documents.
