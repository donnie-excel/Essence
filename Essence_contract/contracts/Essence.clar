;; Essence - Fragrance Formula Trade Secret Vault
;; Scent compositions, ingredient ratios, and supplier sourcing
;; protected under cryptographic access control on the Stacks blockchain.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED         (err u100))
(define-constant ERR-FORMULA-NOT-FOUND      (err u101))
(define-constant ERR-FORMULA-EXISTS         (err u102))
(define-constant ERR-ACCESS-DENIED          (err u103))
(define-constant ERR-INVALID-PARAMS         (err u104))
(define-constant ERR-KEY-NOT-FOUND          (err u105))
(define-constant ERR-GRANT-NOT-FOUND        (err u106))
(define-constant ERR-GRANT-EXPIRED          (err u107))
(define-constant ERR-NOT-PENDING            (err u108))
(define-constant ERR-ALREADY-GRANTED        (err u109))
(define-constant ERR-SUPPLIER-NOT-FOUND     (err u110))
(define-constant ERR-SUPPLIER-EXISTS        (err u111))
(define-constant ERR-AUDIT-OVERFLOW         (err u112))
(define-constant ERR-FORMULA-LOCKED         (err u113))
(define-constant ERR-TRANSFER-DENIED        (err u114))

;; Access tiers
(define-constant TIER-NONE        u0)
(define-constant TIER-VIEWER      u1)  ;; can read encrypted blob URI only
(define-constant TIER-ANALYST     u2)  ;; can read metadata + ingredient note classes
(define-constant TIER-CHEMIST     u3)  ;; can read full composition details
(define-constant TIER-OWNER       u4)  ;; full control, can grant/revoke

;; Formula status flags
(define-constant STATUS-ACTIVE    u1)
(define-constant STATUS-ARCHIVED  u2)
(define-constant STATUS-LOCKED    u3)  ;; immutable - no further edits

;; Access grant status
(define-constant GRANT-PENDING    u0)
(define-constant GRANT-ACTIVE     u1)
(define-constant GRANT-REVOKED    u2)

;; Audit log capacity
(define-constant AUDIT-LOG-CAP    u500)

;; ============================================================
;; DATA VARS
;; ============================================================

(define-data-var formula-nonce     uint u0)
(define-data-var supplier-nonce    uint u0)
(define-data-var audit-nonce       uint u0)
(define-data-var vault-locked      bool false)

;; ============================================================
;; MAPS
;; ============================================================

;; Core formula registry.
;; Encrypted payload stored off-chain (IPFS/Gaia); only hash + metadata on-chain.
(define-map formulas
  { formula-id: uint }
  {
    name:              (string-ascii 64),
    owner:             principal,
    status:            uint,
    tier-required:     uint,            ;; minimum tier to access payload URI
    payload-hash:      (string-ascii 64),   ;; SHA-256 of encrypted blob
    payload-uri:       (string-ascii 128),  ;; pointer to encrypted blob
    ingredient-count:  uint,            ;; number of scent ingredient slots
    created-at:        uint,            ;; stacks-block-height at creation
    updated-at:        uint,
    version:           uint,
    transferable:      bool             ;; whether ownership can be transferred
  }
)

;; Ingredient composition.
;; Ratio data stored as encrypted blobs off-chain; on-chain holds code + commitment.
(define-map formula-ingredients
  { formula-id: uint, slot: uint }
  {
    ingredient-code:   (string-ascii 32),  ;; internal code e.g. "ISO-E-SUPER"
    commitment-hash:   (string-ascii 64),  ;; hash(ratio || salt) commitment
    supplier-id:       uint,
    note-class:        (string-ascii 16),  ;; "top" / "heart" / "base" / "modifier"
    is-synthetic:      bool
  }
)

;; Supplier registry
(define-map suppliers
  { supplier-id: uint }
  {
    name:         (string-ascii 64),
    country-code: (string-ascii 4),
    contact-hash: (string-ascii 64),  ;; hash of confidential contact details
    active:       bool,
    added-by:     principal,
    added-at:     uint
  }
)

;; Reverse lookup: supplier name -> id
(define-map supplier-name-index
  { name: (string-ascii 64) }
  { supplier-id: uint }
)

;; Per-formula, per-principal access grants
(define-map access-grants
  { formula-id: uint, grantee: principal }
  {
    tier:         uint,
    status:       uint,           ;; GRANT-PENDING / GRANT-ACTIVE / GRANT-REVOKED
    granted-by:   principal,
    granted-at:   uint,
    expires-at:   uint,           ;; 0 = never expires
    access-count: uint            ;; number of times key envelope was retrieved
  }
)

;; Cryptographic key envelopes.
;; Each grantee receives an AES key wrapped with their public key
;; so they can decrypt the formula payload off-chain.
(define-map key-envelopes
  { formula-id: uint, grantee: principal }
  {
    wrapped-key:  (string-ascii 256),  ;; AES key wrapped with grantee public key
    key-version:  uint,
    issued-at:    uint,
    issuer:       principal
  }
)

;; Audit log (append-only, capped at AUDIT-LOG-CAP entries)
(define-map audit-log
  { entry-id: uint }
  {
    formula-id:   uint,
    actor:        principal,
    action:       (string-ascii 32),
    detail:       (string-ascii 64),
    block-height: uint
  }
)

;; Pending ownership transfer requests
(define-map transfer-requests
  { formula-id: uint }
  {
    from:         principal,
    to:           principal,
    requested-at: uint,
    accepted:     bool
  }
)

;; Whitelist of principals allowed to register suppliers
(define-map supplier-registrars
  { registrar: principal }
  { active: bool }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-formula-owner (formula-id uint))
  (match (map-get? formulas { formula-id: formula-id })
    formula (is-eq tx-sender (get owner formula))
    false
  )
)

(define-private (get-grant-tier (formula-id uint) (grantee principal))
  (match (map-get? access-grants { formula-id: formula-id, grantee: grantee })
    grant
      (if (and
            (is-eq (get status grant) GRANT-ACTIVE)
            (or
              (is-eq (get expires-at grant) u0)
              (< stacks-block-height (get expires-at grant))
            )
          )
          (get tier grant)
          TIER-NONE
      )
    TIER-NONE
  )
)

(define-private (effective-tier (formula-id uint) (viewer principal))
  ;; Formula owner always has TIER-OWNER regardless of stored grant
  (if (match (map-get? formulas { formula-id: formula-id })
        formula (is-eq viewer (get owner formula))
        false
      )
      TIER-OWNER
      (get-grant-tier formula-id viewer)
  )
)

(define-private (log-audit
  (formula-id uint)
  (action     (string-ascii 32))
  (detail     (string-ascii 64)))
  (let ((eid (var-get audit-nonce)))
    (if (>= eid AUDIT-LOG-CAP)
        ERR-AUDIT-OVERFLOW
        (begin
          (map-set audit-log
            { entry-id: eid }
            {
              formula-id:   formula-id,
              actor:        tx-sender,
              action:       action,
              detail:       detail,
              block-height: stacks-block-height
            }
          )
          (var-set audit-nonce (+ eid u1))
          (ok eid)
        )
    )
  )
)

(define-private (is-supplier-registrar)
  (match (map-get? supplier-registrars { registrar: tx-sender })
    entry (get active entry)
    false
  )
)

;; ============================================================
;; ADMIN FUNCTIONS
;; ============================================================

(define-public (set-vault-lock (locked bool))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (var-set vault-locked locked)
    (ok true)
  )
)

(define-public (add-supplier-registrar (registrar principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (map-set supplier-registrars { registrar: registrar } { active: true })
    (ok true)
  )
)

(define-public (remove-supplier-registrar (registrar principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (map-set supplier-registrars { registrar: registrar } { active: false })
    (ok true)
  )
)

;; ============================================================
;; SUPPLIER MANAGEMENT
;; ============================================================

(define-public (register-supplier
  (name         (string-ascii 64))
  (country-code (string-ascii 4))
  (contact-hash (string-ascii 64)))
  (begin
    (asserts! (not (var-get vault-locked)) ERR-NOT-AUTHORIZED)
    (asserts! (or (is-contract-owner) (is-supplier-registrar)) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? supplier-name-index { name: name })) ERR-SUPPLIER-EXISTS)
    (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
    (asserts! (> (len contact-hash) u0) ERR-INVALID-PARAMS)
    (let ((sid (var-get supplier-nonce)))
      (map-set suppliers
        { supplier-id: sid }
        {
          name:         name,
          country-code: country-code,
          contact-hash: contact-hash,
          active:       true,
          added-by:     tx-sender,
          added-at:     stacks-block-height
        }
      )
      (map-set supplier-name-index { name: name } { supplier-id: sid })
      (var-set supplier-nonce (+ sid u1))
      (unwrap-panic (log-audit u0 "supplier-registered" name))
      (ok sid)
    )
  )
)

(define-public (deactivate-supplier (supplier-id uint))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (match (map-get? suppliers { supplier-id: supplier-id })
      supplier
        (begin
          (map-set suppliers
            { supplier-id: supplier-id }
            (merge supplier { active: false })
          )
          (ok true)
        )
      ERR-SUPPLIER-NOT-FOUND
    )
  )
)

;; ============================================================
;; FORMULA REGISTRATION
;; ============================================================

(define-public (register-formula
  (name             (string-ascii 64))
  (tier-required    uint)
  (payload-hash     (string-ascii 64))
  (payload-uri      (string-ascii 128))
  (ingredient-count uint)
  (transferable     bool))
  (begin
    (asserts! (not (var-get vault-locked)) ERR-NOT-AUTHORIZED)
    (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
    (asserts! (> (len payload-hash) u0) ERR-INVALID-PARAMS)
    (asserts! (> (len payload-uri) u0) ERR-INVALID-PARAMS)
    (asserts! (and (>= tier-required TIER-VIEWER) (<= tier-required TIER-OWNER)) ERR-INVALID-PARAMS)
    (let ((fid (var-get formula-nonce)))
      (map-set formulas
        { formula-id: fid }
        {
          name:             name,
          owner:            tx-sender,
          status:           STATUS-ACTIVE,
          tier-required:    tier-required,
          payload-hash:     payload-hash,
          payload-uri:      payload-uri,
          ingredient-count: ingredient-count,
          created-at:       stacks-block-height,
          updated-at:       stacks-block-height,
          version:          u1,
          transferable:     transferable
        }
      )
      (var-set formula-nonce (+ fid u1))
      ;; Owner receives an automatic TIER-OWNER grant
      (map-set access-grants
        { formula-id: fid, grantee: tx-sender }
        {
          tier:         TIER-OWNER,
          status:       GRANT-ACTIVE,
          granted-by:   tx-sender,
          granted-at:   stacks-block-height,
          expires-at:   u0,
          access-count: u0
        }
      )
      (unwrap-panic (log-audit fid "formula-registered" name))
      (ok fid)
    )
  )
)

;; ============================================================
;; INGREDIENT SLOT MANAGEMENT
;; ============================================================

(define-public (add-ingredient
  (formula-id      uint)
  (slot            uint)
  (ingredient-code (string-ascii 32))
  (commitment-hash (string-ascii 64))
  (supplier-id     uint)
  (note-class      (string-ascii 16))
  (is-synthetic    bool))
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (asserts! (> (len ingredient-code) u0) ERR-INVALID-PARAMS)
    (asserts! (> (len commitment-hash) u0) ERR-INVALID-PARAMS)
    (match (map-get? formulas { formula-id: formula-id })
      formula
        (begin
          (asserts! (not (is-eq (get status formula) STATUS-LOCKED)) ERR-FORMULA-LOCKED)
          (asserts! (is-some (map-get? suppliers { supplier-id: supplier-id })) ERR-SUPPLIER-NOT-FOUND)
          (map-set formula-ingredients
            { formula-id: formula-id, slot: slot }
            {
              ingredient-code: ingredient-code,
              commitment-hash: commitment-hash,
              supplier-id:     supplier-id,
              note-class:      note-class,
              is-synthetic:    is-synthetic
            }
          )
          (unwrap-panic (log-audit formula-id "ingredient-added" ingredient-code))
          (ok true)
        )
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-public (remove-ingredient (formula-id uint) (slot uint))
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (match (map-get? formulas { formula-id: formula-id })
      formula
        (begin
          (asserts! (not (is-eq (get status formula) STATUS-LOCKED)) ERR-FORMULA-LOCKED)
          (asserts! (is-some (map-get? formula-ingredients { formula-id: formula-id, slot: slot })) ERR-INVALID-PARAMS)
          (map-delete formula-ingredients { formula-id: formula-id, slot: slot })
          (unwrap-panic (log-audit formula-id "ingredient-removed" "slot-cleared"))
          (ok true)
        )
      ERR-FORMULA-NOT-FOUND
    )
  )
)

;; ============================================================
;; FORMULA LIFECYCLE
;; ============================================================

(define-public (update-formula-payload
  (formula-id   uint)
  (payload-hash (string-ascii 64))
  (payload-uri  (string-ascii 128)))
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (asserts! (> (len payload-hash) u0) ERR-INVALID-PARAMS)
    (asserts! (> (len payload-uri) u0) ERR-INVALID-PARAMS)
    (match (map-get? formulas { formula-id: formula-id })
      formula
        (begin
          (asserts! (not (is-eq (get status formula) STATUS-LOCKED)) ERR-FORMULA-LOCKED)
          (map-set formulas
            { formula-id: formula-id }
            (merge formula {
              payload-hash: payload-hash,
              payload-uri:  payload-uri,
              updated-at:   stacks-block-height,
              version:      (+ (get version formula) u1)
            })
          )
          (unwrap-panic (log-audit formula-id "payload-updated" payload-hash))
          (ok true)
        )
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-public (archive-formula (formula-id uint))
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (match (map-get? formulas { formula-id: formula-id })
      formula
        (begin
          (asserts! (is-eq (get status formula) STATUS-ACTIVE) ERR-INVALID-PARAMS)
          (map-set formulas
            { formula-id: formula-id }
            (merge formula { status: STATUS-ARCHIVED, updated-at: stacks-block-height })
          )
          (unwrap-panic (log-audit formula-id "formula-archived" "status-archived"))
          (ok true)
        )
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-public (lock-formula (formula-id uint))
  ;; Permanently freezes the formula record - no further edits are possible.
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (match (map-get? formulas { formula-id: formula-id })
      formula
        (begin
          (map-set formulas
            { formula-id: formula-id }
            (merge formula { status: STATUS-LOCKED, updated-at: stacks-block-height })
          )
          (unwrap-panic (log-audit formula-id "formula-locked" "immutable"))
          (ok true)
        )
      ERR-FORMULA-NOT-FOUND
    )
  )
)

;; ============================================================
;; ACCESS CONTROL
;; ============================================================

(define-public (grant-access
  (formula-id uint)
  (grantee    principal)
  (tier       uint)
  (expires-at uint))
  ;; expires-at = 0 means the grant never expires
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (asserts! (and (>= tier TIER-VIEWER) (<= tier TIER-CHEMIST)) ERR-INVALID-PARAMS)
    (asserts! (not (is-eq grantee tx-sender)) ERR-INVALID-PARAMS)
    (match (map-get? formulas { formula-id: formula-id })
      formula
        (begin
          (map-set access-grants
            { formula-id: formula-id, grantee: grantee }
            {
              tier:         tier,
              status:       GRANT-ACTIVE,
              granted-by:   tx-sender,
              granted-at:   stacks-block-height,
              expires-at:   expires-at,
              access-count: u0
            }
          )
          (unwrap-panic (log-audit formula-id "access-granted" "grant-issued"))
          (ok true)
        )
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-public (revoke-access (formula-id uint) (grantee principal))
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (match (map-get? access-grants { formula-id: formula-id, grantee: grantee })
      grant
        (begin
          (map-set access-grants
            { formula-id: formula-id, grantee: grantee }
            (merge grant { status: GRANT-REVOKED })
          )
          ;; Also remove any deposited key envelope for that grantee
          (map-delete key-envelopes { formula-id: formula-id, grantee: grantee })
          (unwrap-panic (log-audit formula-id "access-revoked" "grant-revoked"))
          (ok true)
        )
      ERR-GRANT-NOT-FOUND
    )
  )
)

;; Grantee initiates an access request; owner approves via grant-access
(define-public (request-access (formula-id uint) (requested-tier uint))
  (begin
    (asserts! (is-some (map-get? formulas { formula-id: formula-id })) ERR-FORMULA-NOT-FOUND)
    (asserts! (and (>= requested-tier TIER-VIEWER) (<= requested-tier TIER-CHEMIST)) ERR-INVALID-PARAMS)
    (asserts! (is-none (map-get? access-grants { formula-id: formula-id, grantee: tx-sender })) ERR-ALREADY-GRANTED)
    (map-set access-grants
      { formula-id: formula-id, grantee: tx-sender }
      {
        tier:         requested-tier,
        status:       GRANT-PENDING,
        granted-by:   tx-sender,
        granted-at:   stacks-block-height,
        expires-at:   u0,
        access-count: u0
      }
    )
    (unwrap-panic (log-audit formula-id "access-requested" "pending-review"))
    (ok true)
  )
)

;; ============================================================
;; KEY ENVELOPE MANAGEMENT
;; ============================================================

;; Formula owner deposits a wrapped decryption key for a grantee.
;; The grantee can then retrieve it and decrypt the off-chain payload.
(define-public (deposit-key-envelope
  (formula-id  uint)
  (grantee     principal)
  (wrapped-key (string-ascii 256))
  (key-version uint))
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (asserts! (> (len wrapped-key) u0) ERR-INVALID-PARAMS)
    ;; Grantee must hold an active grant before a key is deposited
    (asserts! (>= (get-grant-tier formula-id grantee) TIER-VIEWER) ERR-ACCESS-DENIED)
    (map-set key-envelopes
      { formula-id: formula-id, grantee: grantee }
      {
        wrapped-key:  wrapped-key,
        key-version:  key-version,
        issued-at:    stacks-block-height,
        issuer:       tx-sender
      }
    )
    (unwrap-panic (log-audit formula-id "key-deposited" "envelope-stored"))
    (ok true)
  )
)

;; Grantee retrieves their key envelope and increments the access counter
(define-public (retrieve-key-envelope (formula-id uint))
  (begin
    (asserts! (>= (effective-tier formula-id tx-sender) TIER-VIEWER) ERR-ACCESS-DENIED)
    (match (map-get? key-envelopes { formula-id: formula-id, grantee: tx-sender })
      envelope
        (begin
          (match (map-get? access-grants { formula-id: formula-id, grantee: tx-sender })
            grant
              (map-set access-grants
                { formula-id: formula-id, grantee: tx-sender }
                (merge grant { access-count: (+ (get access-count grant) u1) })
              )
            true
          )
          (unwrap-panic (log-audit formula-id "key-retrieved" "envelope-accessed"))
          (ok (get wrapped-key envelope))
        )
      ERR-KEY-NOT-FOUND
    )
  )
)

;; ============================================================
;; OWNERSHIP TRANSFER
;; ============================================================

(define-public (initiate-transfer (formula-id uint) (new-owner principal))
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR-INVALID-PARAMS)
    (match (map-get? formulas { formula-id: formula-id })
      formula
        (begin
          (asserts! (get transferable formula) ERR-TRANSFER-DENIED)
          (asserts! (not (is-eq (get status formula) STATUS-LOCKED)) ERR-FORMULA-LOCKED)
          (map-set transfer-requests
            { formula-id: formula-id }
            {
              from:         tx-sender,
              to:           new-owner,
              requested-at: stacks-block-height,
              accepted:     false
            }
          )
          (unwrap-panic (log-audit formula-id "transfer-initiated" "awaiting-acceptance"))
          (ok true)
        )
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-public (accept-transfer (formula-id uint))
  (begin
    (match (map-get? transfer-requests { formula-id: formula-id })
      req
        (begin
          (asserts! (is-eq tx-sender (get to req)) ERR-NOT-AUTHORIZED)
          (asserts! (not (get accepted req)) ERR-INVALID-PARAMS)
          (match (map-get? formulas { formula-id: formula-id })
            formula
              (begin
                (map-set formulas
                  { formula-id: formula-id }
                  (merge formula { owner: tx-sender, updated-at: stacks-block-height })
                )
                ;; Remove previous owner's TIER-OWNER grant and issue one for new owner
                (map-delete access-grants { formula-id: formula-id, grantee: (get from req) })
                (map-set access-grants
                  { formula-id: formula-id, grantee: tx-sender }
                  {
                    tier:         TIER-OWNER,
                    status:       GRANT-ACTIVE,
                    granted-by:   tx-sender,
                    granted-at:   stacks-block-height,
                    expires-at:   u0,
                    access-count: u0
                  }
                )
                (map-set transfer-requests
                  { formula-id: formula-id }
                  (merge req { accepted: true })
                )
                (unwrap-panic (log-audit formula-id "transfer-accepted" "ownership-transferred"))
                (ok true)
              )
            ERR-FORMULA-NOT-FOUND
          )
        )
      ERR-GRANT-NOT-FOUND
    )
  )
)

(define-public (cancel-transfer (formula-id uint))
  (begin
    (match (map-get? transfer-requests { formula-id: formula-id })
      req
        (begin
          (asserts! (or (is-eq tx-sender (get from req)) (is-contract-owner)) ERR-NOT-AUTHORIZED)
          (asserts! (not (get accepted req)) ERR-INVALID-PARAMS)
          (map-delete transfer-requests { formula-id: formula-id })
          (unwrap-panic (log-audit formula-id "transfer-cancelled" "request-removed"))
          (ok true)
        )
      ERR-GRANT-NOT-FOUND
    )
  )
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

(define-read-only (get-formula-public (formula-id uint))
  ;; Returns non-sensitive metadata visible to any caller
  (match (map-get? formulas { formula-id: formula-id })
    formula
      (ok {
        formula-id:       formula-id,
        name:             (get name formula),
        owner:            (get owner formula),
        status:           (get status formula),
        tier-required:    (get tier-required formula),
        ingredient-count: (get ingredient-count formula),
        created-at:       (get created-at formula),
        updated-at:       (get updated-at formula),
        version:          (get version formula),
        transferable:     (get transferable formula)
      })
    ERR-FORMULA-NOT-FOUND
  )
)

(define-read-only (get-formula-payload-uri (formula-id uint))
  ;; Caller must hold at least TIER-VIEWER to retrieve the payload URI
  (begin
    (asserts! (>= (effective-tier formula-id tx-sender) TIER-VIEWER) ERR-ACCESS-DENIED)
    (match (map-get? formulas { formula-id: formula-id })
      formula (ok { uri: (get payload-uri formula), hash: (get payload-hash formula) })
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-read-only (get-ingredient (formula-id uint) (slot uint))
  ;; Full ingredient details require TIER-CHEMIST
  (begin
    (asserts! (>= (effective-tier formula-id tx-sender) TIER-CHEMIST) ERR-ACCESS-DENIED)
    (match (map-get? formula-ingredients { formula-id: formula-id, slot: slot })
      ing (ok ing)
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-read-only (get-ingredient-metadata (formula-id uint) (slot uint))
  ;; TIER-ANALYST can view ingredient code and note-class but not the commitment hash or supplier
  (begin
    (asserts! (>= (effective-tier formula-id tx-sender) TIER-ANALYST) ERR-ACCESS-DENIED)
    (match (map-get? formula-ingredients { formula-id: formula-id, slot: slot })
      ing (ok {
        ingredient-code: (get ingredient-code ing),
        note-class:      (get note-class ing),
        is-synthetic:    (get is-synthetic ing)
      })
      ERR-FORMULA-NOT-FOUND
    )
  )
)

(define-read-only (get-my-grant (formula-id uint))
  (match (map-get? access-grants { formula-id: formula-id, grantee: tx-sender })
    grant (ok grant)
    ERR-GRANT-NOT-FOUND
  )
)

(define-read-only (get-my-effective-tier (formula-id uint))
  (ok (effective-tier formula-id tx-sender))
)

(define-read-only (get-supplier (supplier-id uint))
  ;; Full supplier record (including contact-hash) visible to contract owner only
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (match (map-get? suppliers { supplier-id: supplier-id })
      s (ok s)
      ERR-SUPPLIER-NOT-FOUND
    )
  )
)

(define-read-only (get-supplier-public (supplier-id uint))
  ;; Non-sensitive supplier info visible to all callers
  (match (map-get? suppliers { supplier-id: supplier-id })
    s (ok {
        supplier-id:  supplier-id,
        name:         (get name s),
        country-code: (get country-code s),
        active:       (get active s)
      })
    ERR-SUPPLIER-NOT-FOUND
  )
)

(define-read-only (get-audit-entry (entry-id uint))
  (match (map-get? audit-log { entry-id: entry-id })
    entry (ok entry)
    ERR-FORMULA-NOT-FOUND
  )
)

(define-read-only (get-audit-nonce)
  (ok (var-get audit-nonce))
)

(define-read-only (get-formula-nonce)
  (ok (var-get formula-nonce))
)

(define-read-only (get-supplier-nonce)
  (ok (var-get supplier-nonce))
)

(define-read-only (get-vault-locked)
  (ok (var-get vault-locked))
)

(define-read-only (get-transfer-request (formula-id uint))
  ;; Only the formula owner can view a pending transfer request
  (begin
    (asserts! (is-formula-owner formula-id) ERR-NOT-AUTHORIZED)
    (match (map-get? transfer-requests { formula-id: formula-id })
      req (ok req)
      ERR-GRANT-NOT-FOUND
    )
  )
)

(define-read-only (has-active-access (formula-id uint) (grantee principal))
  (ok (>= (get-grant-tier formula-id grantee) TIER-VIEWER))
)

(define-read-only (get-key-envelope-info (formula-id uint))
  ;; Returns envelope metadata (not the wrapped key itself) for the caller
  (begin
    (asserts! (>= (effective-tier formula-id tx-sender) TIER-VIEWER) ERR-ACCESS-DENIED)
    (match (map-get? key-envelopes { formula-id: formula-id, grantee: tx-sender })
      env (ok {
        key-version: (get key-version env),
        issued-at:   (get issued-at env),
        issuer:      (get issuer env)
      })
      ERR-KEY-NOT-FOUND
    )
  )
)
