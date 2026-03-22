# Essence

Fragrance Formula Trade Secret Vault on the Stacks Blockchain

Essence is a Clarity smart contract that enables fragrance houses, independent perfumers, and chemical suppliers to register, protect, and share scent compositions under fine-grained cryptographic access control. Ingredient ratios, commitment hashes, and supplier sourcing details are stored off-chain in encrypted blobs (IPFS or Gaia); only content-addressed hashes and non-sensitive metadata are written to the chain. On-chain access grants and key envelopes allow authorized parties to retrieve wrapped decryption keys so they can unlock the off-chain payload without exposing trade secrets to unauthorized observers.

---

## Table of Contents

- [Features](#features)
- [Architecture Overview](#architecture-overview)
- [Access Tier Model](#access-tier-model)
- [Contract Functions Reference](#contract-functions-reference)
  - [Admin Functions](#admin-functions)
  - [Supplier Management](#supplier-management)
  - [Formula Registration](#formula-registration)
  - [Ingredient Slot Management](#ingredient-slot-management)
  - [Formula Lifecycle](#formula-lifecycle)
  - [Access Control](#access-control)
  - [Key Envelope Management](#key-envelope-management)
  - [Ownership Transfer](#ownership-transfer)
  - [Read-Only Functions](#read-only-functions)
- [Error Codes](#error-codes)
- [Data Maps Reference](#data-maps-reference)
- [Audit Log](#audit-log)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Security Considerations](#security-considerations)

---

## Features

- **Tiered access control** — Four granular permission levels govern what callers can see, from a basic pointer to the encrypted blob up to full composition details.
- **Formula registry** — Each formula is stored with a SHA-256 content hash and an off-chain URI, providing on-chain integrity verification without revealing proprietary data.
- **Ingredient commitment scheme** — Per-slot commitment hashes (`hash(ratio || salt)`) allow a chemist-tier holder to verify ingredient ratios without those ratios being stored in plain text on-chain.
- **Supplier registry** — A curated, permissioned registry of ingredient suppliers with confidential contact details protected behind a contract-owner check.
- **Key envelope system** — Formula owners wrap a per-formula AES key with each grantee's public key and deposit the ciphertext on-chain. Grantees retrieve their envelope to decrypt the off-chain payload locally.
- **Formula lifecycle** — Formulas progress through active, archived, and locked states. The locked state is permanent and prevents any further modifications.
- **Ownership transfer** — A two-step initiate-and-accept flow for transferring formula ownership between principals, with the option to mark a formula as non-transferable at registration time.
- **Append-only audit log** — Every significant state change is recorded in a capped audit log (500 entries) that persists block heights and actor principals.
- **Vault-level emergency lock** — The contract owner can freeze all write operations globally with a single call.

---

## Architecture Overview

```
Off-chain (IPFS / Gaia)             On-chain (Stacks / Clarity)
─────────────────────────           ─────────────────────────────────────
Encrypted formula blob   <───URI─── formulas map
  - ingredient ratios               formula-ingredients map (commitments)
  - full composition                access-grants map
  - sourcing notes                  key-envelopes map (wrapped AES keys)
                                    suppliers map
                                    audit-log map
                                    transfer-requests map
```

The contract never stores plain-text ratios or confidential supplier contact data. It acts as an access registry and key distribution mechanism that enables off-chain decryption by authorized parties.

---

## Access Tier Model

| Constant | Value | Permissions |
|---|---|---|
| `TIER-NONE` | 0 | No access; all guarded calls blocked |
| `TIER-VIEWER` | 1 | Can retrieve the encrypted payload URI and key envelope |
| `TIER-ANALYST` | 2 | Can view ingredient codes, note classes, and synthetic flags (no ratios or supplier IDs) |
| `TIER-CHEMIST` | 3 | Can view full ingredient records including commitment hashes and supplier IDs |
| `TIER-OWNER` | 4 | Full control: grant, revoke, update, archive, lock, initiate transfers |

The formula owner always resolves to `TIER-OWNER` regardless of whether an explicit grant exists. Grants can carry an optional block-height expiry (`expires-at`); setting this to `u0` creates a non-expiring grant.

---

## Contract Functions Reference

### Admin Functions

#### `set-vault-lock`

```
(set-vault-lock (locked bool)) -> (response bool uint)
```

Enables or disables the global vault lock. When locked, no new formulas, suppliers, or ingredients can be registered. Only the contract owner (`CONTRACT-OWNER`) can call this function.

| Parameter | Type | Description |
|---|---|---|
| `locked` | `bool` | `true` to freeze all writes, `false` to resume normal operation |

---

#### `add-supplier-registrar`

```
(add-supplier-registrar (registrar principal)) -> (response bool uint)
```

Grants a principal permission to register new suppliers. Only the contract owner can call this.

| Parameter | Type | Description |
|---|---|---|
| `registrar` | `principal` | The principal to authorize as a supplier registrar |

---

#### `remove-supplier-registrar`

```
(remove-supplier-registrar (registrar principal)) -> (response bool uint)
```

Revokes a principal's supplier registrar permission. Only the contract owner can call this.

| Parameter | Type | Description |
|---|---|---|
| `registrar` | `principal` | The principal whose registrar status should be removed |

---

### Supplier Management

#### `register-supplier`

```
(register-supplier (name (string-ascii 64)) (country-code (string-ascii 4)) (contact-hash (string-ascii 64))) -> (response uint uint)
```

Registers a new ingredient supplier. Returns the assigned `supplier-id` (uint). The vault must not be locked. Only the contract owner or an authorized supplier registrar may call this. Supplier names must be unique.

| Parameter | Type | Description |
|---|---|---|
| `name` | `string-ascii 64` | Human-readable supplier name; must be unique |
| `country-code` | `string-ascii 4` | ISO 3166-1 country code (e.g., `"FR"`, `"US"`) |
| `contact-hash` | `string-ascii 64` | SHA-256 of confidential contact information stored off-chain |

---

#### `deactivate-supplier`

```
(deactivate-supplier (supplier-id uint)) -> (response bool uint)
```

Marks a supplier as inactive. Only the contract owner can call this. The supplier record is retained; it is not deleted.

| Parameter | Type | Description |
|---|---|---|
| `supplier-id` | `uint` | Numeric ID of the supplier to deactivate |

---

### Formula Registration

#### `register-formula`

```
(register-formula
  (name (string-ascii 64))
  (tier-required uint)
  (payload-hash (string-ascii 64))
  (payload-uri (string-ascii 128))
  (ingredient-count uint)
  (transferable bool)) -> (response uint uint)
```

Registers a new formula and assigns the caller as owner. Returns the assigned `formula-id`. The caller automatically receives an active `TIER-OWNER` grant. The vault must not be locked.

| Parameter | Type | Description |
|---|---|---|
| `name` | `string-ascii 64` | Human-readable formula name |
| `tier-required` | `uint` | Minimum tier required to retrieve the payload URI; must be between `TIER-VIEWER` (1) and `TIER-OWNER` (4) |
| `payload-hash` | `string-ascii 64` | SHA-256 hash of the encrypted off-chain blob |
| `payload-uri` | `string-ascii 128` | URI (IPFS CID, Gaia URL, etc.) pointing to the encrypted blob |
| `ingredient-count` | `uint` | Expected number of ingredient slots; informational |
| `transferable` | `bool` | Whether the formula can later be transferred to a new owner |

---

### Ingredient Slot Management

#### `add-ingredient`

```
(add-ingredient
  (formula-id uint)
  (slot uint)
  (ingredient-code (string-ascii 32))
  (commitment-hash (string-ascii 64))
  (supplier-id uint)
  (note-class (string-ascii 16))
  (is-synthetic bool)) -> (response bool uint)
```

Adds or overwrites an ingredient in a specific slot. Only the formula owner can call this. The formula must be in active status (not locked or archived). The referenced supplier must exist.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `slot` | `uint` | Zero-based slot index for the ingredient |
| `ingredient-code` | `string-ascii 32` | Internal ingredient code (e.g., `"ISO-E-SUPER"`, `"HEDIONE"`) |
| `commitment-hash` | `string-ascii 64` | `hash(ratio || salt)` commitment for off-chain ratio verification |
| `supplier-id` | `uint` | ID of the registered supplier for this ingredient |
| `note-class` | `string-ascii 16` | Fragrance note classification: `"top"`, `"heart"`, `"base"`, or `"modifier"` |
| `is-synthetic` | `bool` | `true` if the ingredient is synthetically derived |

---

#### `remove-ingredient`

```
(remove-ingredient (formula-id uint) (slot uint)) -> (response bool uint)
```

Removes an ingredient from a slot. Only the formula owner can call this. The formula must not be locked.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `slot` | `uint` | Slot index to clear |

---

### Formula Lifecycle

#### `update-formula-payload`

```
(update-formula-payload
  (formula-id uint)
  (payload-hash (string-ascii 64))
  (payload-uri (string-ascii 128))) -> (response bool uint)
```

Replaces the off-chain payload pointer and hash, incrementing the formula version counter. Only the formula owner can call this. The formula must not be locked.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `payload-hash` | `string-ascii 64` | SHA-256 of the new encrypted blob |
| `payload-uri` | `string-ascii 128` | URI of the new encrypted blob |

---

#### `archive-formula`

```
(archive-formula (formula-id uint)) -> (response bool uint)
```

Transitions a formula from active to archived status. Only the formula owner can call this. Archived formulas can still be read but cannot be modified. A formula must be active before it can be archived.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |

---

#### `lock-formula`

```
(lock-formula (formula-id uint)) -> (response bool uint)
```

Permanently freezes a formula. Once locked, no payload updates, ingredient changes, or status transitions are possible. This action is irreversible. Only the formula owner can call this.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |

---

### Access Control

#### `grant-access`

```
(grant-access
  (formula-id uint)
  (grantee principal)
  (tier uint)
  (expires-at uint)) -> (response bool uint)
```

Issues or updates an access grant for a principal. Only the formula owner can call this. The tier must be between `TIER-VIEWER` (1) and `TIER-CHEMIST` (3); the owner cannot grant `TIER-OWNER` to others through this function. The owner cannot grant access to themselves.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `grantee` | `principal` | Principal receiving the grant |
| `tier` | `uint` | Access tier: 1 (viewer), 2 (analyst), or 3 (chemist) |
| `expires-at` | `uint` | Block height at which the grant expires; `u0` for no expiry |

---

#### `revoke-access`

```
(revoke-access (formula-id uint) (grantee principal)) -> (response bool uint)
```

Sets a grant's status to revoked and deletes the associated key envelope (if any). Only the formula owner can call this.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `grantee` | `principal` | Principal whose access should be revoked |

---

#### `request-access`

```
(request-access (formula-id uint) (requested-tier uint)) -> (response bool uint)
```

Allows any principal to submit an access request for a formula. The request is stored with `GRANT-PENDING` status. The formula owner reviews it and calls `grant-access` to approve, or takes no action to deny. A principal cannot request access if a grant (including a pending one) already exists for them.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `requested-tier` | `uint` | Desired tier: 1 (viewer), 2 (analyst), or 3 (chemist) |

---

### Key Envelope Management

#### `deposit-key-envelope`

```
(deposit-key-envelope
  (formula-id uint)
  (grantee principal)
  (wrapped-key (string-ascii 256))
  (key-version uint)) -> (response bool uint)
```

Stores a grantee-specific wrapped decryption key on-chain. The formula owner encrypts the formula's AES key with the grantee's public key and deposits the ciphertext here. The grantee must already hold an active grant of at least `TIER-VIEWER` before a key can be deposited. Only the formula owner can call this.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `grantee` | `principal` | Principal for whom the key is being wrapped |
| `wrapped-key` | `string-ascii 256` | Base64 or hex-encoded AES key ciphertext wrapped with the grantee's public key |
| `key-version` | `uint` | Version identifier corresponding to the formula payload version |

---

#### `retrieve-key-envelope`

```
(retrieve-key-envelope (formula-id uint)) -> (response (string-ascii 256) uint)
```

Returns the caller's wrapped key for a formula and increments their access counter. The caller must hold an active grant of at least `TIER-VIEWER`.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |

---

### Ownership Transfer

#### `initiate-transfer`

```
(initiate-transfer (formula-id uint) (new-owner principal)) -> (response bool uint)
```

Opens a pending ownership transfer request. The formula must be marked as transferable and must not be locked. Only the current formula owner can call this. The new owner must accept the transfer by calling `accept-transfer`.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula |
| `new-owner` | `principal` | The principal intended to receive ownership |

---

#### `accept-transfer`

```
(accept-transfer (formula-id uint)) -> (response bool uint)
```

Accepts a pending ownership transfer. Must be called by the principal named as `to` in the transfer request. On success: the formula's `owner` field is updated, the previous owner's `TIER-OWNER` grant is deleted, and the new owner receives a fresh `TIER-OWNER` grant.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula with an open transfer request |

---

#### `cancel-transfer`

```
(cancel-transfer (formula-id uint)) -> (response bool uint)
```

Cancels a pending ownership transfer. Can be called by the current formula owner or the contract owner. The transfer request is deleted.

| Parameter | Type | Description |
|---|---|---|
| `formula-id` | `uint` | Target formula with an open transfer request |

---

### Read-Only Functions

#### `get-formula-public`

```
(get-formula-public (formula-id uint)) -> (response { ... } uint)
```

Returns non-sensitive formula metadata visible to any caller: `formula-id`, `name`, `owner`, `status`, `tier-required`, `ingredient-count`, `created-at`, `updated-at`, `version`, and `transferable`. The payload URI and hash are not included.

---

#### `get-formula-payload-uri`

```
(get-formula-payload-uri (formula-id uint)) -> (response { uri: (string-ascii 128), hash: (string-ascii 64) } uint)
```

Returns the payload URI and integrity hash. The caller must hold at least `TIER-VIEWER`.

---

#### `get-ingredient`

```
(get-ingredient (formula-id uint) (slot uint)) -> (response { ... } uint)
```

Returns the full ingredient record for a slot, including `commitment-hash` and `supplier-id`. Requires `TIER-CHEMIST`.

---

#### `get-ingredient-metadata`

```
(get-ingredient-metadata (formula-id uint) (slot uint)) -> (response { ingredient-code, note-class, is-synthetic } uint)
```

Returns ingredient code, note class, and synthetic flag without the commitment hash or supplier ID. Requires `TIER-ANALYST`.

---

#### `get-my-grant`

```
(get-my-grant (formula-id uint)) -> (response { tier, status, granted-by, granted-at, expires-at, access-count } uint)
```

Returns the caller's grant record for a formula.

---

#### `get-my-effective-tier`

```
(get-my-effective-tier (formula-id uint)) -> (response uint uint)
```

Returns the caller's computed effective tier, accounting for ownership and grant expiry.

---

#### `get-supplier`

```
(get-supplier (supplier-id uint)) -> (response { ... } uint)
```

Returns the full supplier record including the confidential `contact-hash`. Only the contract owner can call this.

---

#### `get-supplier-public`

```
(get-supplier-public (supplier-id uint)) -> (response { supplier-id, name, country-code, active } uint)
```

Returns non-sensitive supplier information visible to all callers.

---

#### `get-audit-entry`

```
(get-audit-entry (entry-id uint)) -> (response { formula-id, actor, action, detail, block-height } uint)
```

Returns a single audit log entry by its sequential ID.

---

#### `get-audit-nonce`

```
(get-audit-nonce) -> (response uint uint)
```

Returns the current audit log entry count (next entry ID).

---

#### `get-formula-nonce`

```
(get-formula-nonce) -> (response uint uint)
```

Returns the total number of formulas registered (next formula ID).

---

#### `get-supplier-nonce`

```
(get-supplier-nonce) -> (response uint uint)
```

Returns the total number of suppliers registered (next supplier ID).

---

#### `get-vault-locked`

```
(get-vault-locked) -> (response bool uint)
```

Returns the current vault lock state.

---

#### `get-transfer-request`

```
(get-transfer-request (formula-id uint)) -> (response { from, to, requested-at, accepted } uint)
```

Returns the pending transfer request for a formula. Only the formula owner can call this.

---

#### `has-active-access`

```
(has-active-access (formula-id uint) (grantee principal)) -> (response bool uint)
```

Returns `true` if the specified principal holds an active, non-expired grant of at least `TIER-VIEWER`.

---

#### `get-key-envelope-info`

```
(get-key-envelope-info (formula-id uint)) -> (response { key-version, issued-at, issuer } uint)
```

Returns metadata about the caller's key envelope without exposing the wrapped key itself. Requires `TIER-VIEWER`.

---

## Error Codes

| Constant | Code | Meaning |
|---|---|---|
| `ERR-NOT-AUTHORIZED` | u100 | Caller does not have permission for this operation |
| `ERR-FORMULA-NOT-FOUND` | u101 | No formula exists with the given ID |
| `ERR-FORMULA-EXISTS` | u102 | Formula already exists (reserved for future use) |
| `ERR-ACCESS-DENIED` | u103 | Caller's tier is insufficient for this read operation |
| `ERR-INVALID-PARAMS` | u104 | One or more parameters failed validation |
| `ERR-KEY-NOT-FOUND` | u105 | No key envelope exists for this formula/grantee pair |
| `ERR-GRANT-NOT-FOUND` | u106 | No access grant or transfer request found |
| `ERR-GRANT-EXPIRED` | u107 | Grant exists but has passed its expiry block height |
| `ERR-NOT-PENDING` | u108 | Operation requires a pending grant but none was found |
| `ERR-ALREADY-GRANTED` | u109 | A grant (including pending) already exists for this principal |
| `ERR-SUPPLIER-NOT-FOUND` | u110 | No supplier exists with the given ID |
| `ERR-SUPPLIER-EXISTS` | u111 | A supplier with this name is already registered |
| `ERR-AUDIT-OVERFLOW` | u112 | Audit log has reached the 500-entry cap |
| `ERR-FORMULA-LOCKED` | u113 | Formula is in locked status; no further modifications allowed |
| `ERR-TRANSFER-DENIED` | u114 | Formula was registered with `transferable: false` |

---

## Data Maps Reference

| Map | Key | Purpose |
|---|---|---|
| `formulas` | `formula-id` | Core formula registry with status, URI, and hash |
| `formula-ingredients` | `formula-id, slot` | Per-slot ingredient commitment records |
| `suppliers` | `supplier-id` | Supplier details including confidential contact hash |
| `supplier-name-index` | `name` | Reverse lookup from supplier name to supplier ID |
| `access-grants` | `formula-id, grantee` | Per-formula access tier assignments |
| `key-envelopes` | `formula-id, grantee` | Wrapped AES key ciphertexts for grantees |
| `audit-log` | `entry-id` | Append-only event log capped at 500 entries |
| `transfer-requests` | `formula-id` | Pending or completed ownership transfer records |
| `supplier-registrars` | `registrar` | Whitelist of principals authorized to register suppliers |

---

## Audit Log

Every state-changing operation appends a record to `audit-log` containing:

- `formula-id` — affected formula (or `u0` for supplier-level actions)
- `actor` — `tx-sender` at the time of the call
- `action` — short string identifying the operation (e.g., `"formula-registered"`, `"access-granted"`, `"key-retrieved"`)
- `detail` — supplementary information (e.g., formula name, hash prefix)
- `block-height` — Stacks block height at which the event occurred

The log is capped at `AUDIT-LOG-CAP` (500 entries). When the cap is reached, `ERR-AUDIT-OVERFLOW` is returned by `log-audit`. Callers should monitor this and, if required, deploy an upgraded contract or companion contract to extend audit capacity before the cap is reached.

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2 or later
- [Node.js](https://nodejs.org/) 18 or later (for Clarinet test runner)
- A Stacks wallet and STX for mainnet/testnet deployment

### Clone and Initialize

```bash
git clone https://github.com/your-org/essence.git
cd essence
clarinet check
```

`clarinet check` parses and type-checks the contract. A clean run produces no errors.

### Project Structure

```
essence/
  contracts/
    essence.clar          # Main contract
  tests/
    essence.test.ts       # Clarinet unit tests
  Clarinet.toml           # Project manifest
  settings/
    Devnet.toml
    Testnet.toml
    Mainnet.toml
```

---

## Running Tests

```bash
clarinet test
```

To run a specific test file:

```bash
clarinet test tests/essence.test.ts
```

To open the interactive Clarinet console for manual exploration:

```bash
clarinet console
```

Example console session:

```clarity
;; Register a supplier
(contract-call? .essence register-supplier "Firmenich" "CH" "abc123...hash")

;; Register a formula
(contract-call? .essence register-formula "No.5 Classic" u1 "sha256hash..." "ipfs://Qm..." u12 true)

;; Grant analyst access to another principal
(contract-call? .essence grant-access u0 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM u2 u0)
```

---

## Deployment

### Devnet (local)

Start a local Stacks devnet and deploy all contracts:

```bash
clarinet integrate
```

This launches a local Bitcoin node, Stacks node, and Stacks API server. Contracts are deployed automatically according to `Clarinet.toml`.

### Testnet

1. Configure your deployer wallet in `settings/Testnet.toml`.
2. Ensure the account has sufficient STX from the [Stacks testnet faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).
3. Deploy:

```bash
clarinet deployments apply --testnet
```

4. Verify deployment on the [Hiro Explorer (testnet)](https://explorer.hiro.so/?chain=testnet).

### Mainnet

1. Configure your deployer wallet in `settings/Mainnet.toml`.
2. Review the deployment plan:

```bash
clarinet deployments generate --mainnet
```

3. Apply after confirming the transaction fee estimate:

```bash
clarinet deployments apply --mainnet
```

4. Record the deployed contract address. The `CONTRACT-OWNER` constant is bound to the `tx-sender` at deployment time and cannot be changed afterward.

---

## Security Considerations

**Off-chain encryption is the caller's responsibility.** The contract stores only hashes and encrypted ciphertext URIs. The security of the system depends entirely on the caller encrypting payloads with a strong algorithm (AES-256-GCM is recommended) before uploading to IPFS or Gaia, and on correctly wrapping the per-formula key with each grantee's public key before depositing the envelope.

**The contract owner is a privileged role.** `CONTRACT-OWNER` is set at deployment to `tx-sender` and cannot be rotated. Deploy from a multi-sig or hardware-wallet-controlled principal.

**Audit log overflow.** The audit log is capped at 500 entries. Monitor `get-audit-nonce` and plan for a contract upgrade or companion logging contract before capacity is exhausted.

**Grant expiry is enforced at read time.** The contract does not proactively expire grants. `expires-at` is checked on every guarded call. If the block height has passed, `TIER-NONE` is returned and access is denied, but the grant record remains in the map until explicitly revoked.

**Locked formulas are immutable.** Calling `lock-formula` is a permanent, irreversible action. There is no unlock function. Verify the payload hash, URI, and all ingredient slots are correct before locking.

**Key envelope access is logged but not rate-limited.** Each `retrieve-key-envelope` call increments the `access-count` on the grant and appends an audit entry. There is no built-in throttle. Monitors should watch the audit log for anomalous retrieval patterns.