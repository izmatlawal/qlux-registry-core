;; Qlux-Registry-Core

;; Increment trackers for various registry operations
(define-data-var schedule-registration-id uint u0)
(define-data-var approval-checkpoint-id uint u0)
(define-data-var alert-sequence-id uint u0)
(define-data-var trail-marker-id uint u0)
(define-data-var item-enrollment-id uint u0)
(define-data-var archive-snapshot-id uint u0)

;; System error codes
(define-constant ERR_UNAUTHORIZED_ACCESS (err u300))
(define-constant ERR_NOT_FOUND (err u301))
(define-constant ERR_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_FORMAT (err u303))
(define-constant ERR_LIMIT_EXCEEDED (err u304))
(define-constant ERR_INVALID_STATE (err u305))
(define-constant ERR_OWNER_MISMATCH (err u306))
(define-constant ERR_INVALID_STRUCTURE (err u307))
(define-constant ERR_OPERATION_BLOCKED (err u308))

;; Contract deployer authority
(define-constant registry-administrator tx-sender)

;; Primary item storage map
(define-map primary-registry-items
  { item-id: uint }
  {
    item-label: (string-ascii 64),
    owner-principal: principal,
    weight-factor: uint,
    creation-block: uint,
    metadata-string: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Access control mapping
(define-map owner-access-map
  { item-id: uint, owner-principal: principal }
  { has-access: bool }
)

;; Time-based restriction records
(define-map time-restriction-records
  { restriction-id: uint }
  {
    linked-item: uint,
    restriction-creator: principal,
    start-block: uint,
    end-block: uint,
    reason-text: (string-ascii 64),
    is-active: bool,
    created-at-block: uint
  }
)

;; Approval checkpoint storage
(define-map approval-checkpoint-records
  { checkpoint-id: uint }
  {
    checkpoint-creator: principal,
    checkpoint-type: (string-ascii 32),
    target-item: uint,
    checkpoint-block: uint,
    is-verified: bool,
    hash-value: (string-ascii 128)
  }
)

;; Security alert tracking
(define-map security-alert-records
  { alert-id: uint }
  {
    flagged-principal: principal,
    reporter-principal: principal,
    alert-category: (string-ascii 32),
    severity-level: uint,
    detected-at-block: uint,
    evidence-hash: (string-ascii 64),
    under-investigation: bool
  }
)

;; Audit trail logging
(define-map audit-trail-records
  { trail-id: uint }
  {
    audited-item: uint,
    auditor-principal: principal,
    audit-type: (string-ascii 32),
    audit-block: uint,
    audit-result: bool,
    recorded-at-block: uint
  }
)

;; Backup snapshot management
(define-map backup-snapshot-records
  { snapshot-id: uint }
  {
    source-item: uint,
    snapshot-creator: principal,
    encryption-hash: (string-ascii 64),
    location-uri: (string-ascii 128),
    recovery-principal: principal,
    snapshot-block: uint,
    verified-integrity: bool,
    integrity-score: uint
  }
)

;; Emergency freeze records
(define-map emergency-freeze-records
  { item-id: uint }
  {
    freeze-initiator: principal,
    freeze-block: uint,
    freeze-reason: (string-ascii 64),
    freeze-active: bool
  }
)

;; Public function to modify existing item
(define-public (modify-item-data 
  (item-id uint)
  (updated-label (string-ascii 64))
  (updated-weight uint)
  (updated-metadata (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-item (unwrap! (map-get? primary-registry-items { item-id: item-id }) ERR_NOT_FOUND))
    )
    (asserts! (does-item-exist item-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal existing-item) tx-sender) ERR_INVALID_STATE)
    (asserts! (is-valid-label updated-label item-id) ERR_INVALID_FORMAT)
    (asserts! (> updated-weight u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< updated-weight u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (is-valid-metadata updated-metadata) ERR_INVALID_FORMAT)
    (asserts! (is-valid-tag-list updated-tags) ERR_INVALID_STRUCTURE)

    (map-set primary-registry-items
      { item-id: item-id }
      (merge existing-item { 
        item-label: updated-label, 
        weight-factor: updated-weight, 
        metadata-string: updated-metadata, 
        tag-list: updated-tags 
      })
    )
    (ok true)
  )
)

;; Public function to create time-based restriction
(define-public (create-time-restriction 
  (item-id uint)
  (start-block uint)
  (end-block uint)
  (reason-text (string-ascii 64))
)
  (let
    (
      (target-item (unwrap! (map-get? primary-registry-items { item-id: item-id }) ERR_NOT_FOUND))
      (current-block block-height)
      (new-restriction-id (+ (var-get schedule-registration-id) u1))
    )
    (asserts! (does-item-exist item-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal target-item) tx-sender) ERR_OWNER_MISMATCH)
    (asserts! (< start-block end-block) ERR_LIMIT_EXCEEDED)
    (asserts! (> start-block current-block) ERR_INVALID_STATE)
    (asserts! (> (len reason-text) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len reason-text) u65) ERR_INVALID_FORMAT)

    (map-insert time-restriction-records
      { restriction-id: new-restriction-id }
      {
        linked-item: item-id,
        restriction-creator: tx-sender,
        start-block: start-block,
        end-block: end-block,
        reason-text: reason-text,
        is-active: true,
        created-at-block: current-block
      }
    )

    (var-set schedule-registration-id new-restriction-id)
    (ok new-restriction-id)
  )
)

;; Public function to perform approval checkpoint
(define-public (perform-approval-checkpoint 
  (checkpoint-type (string-ascii 32))
  (target-item uint)
  (verification-code uint)
  (hash-value (string-ascii 128))
)
  (let
    (
      (new-checkpoint-id (+ (var-get approval-checkpoint-id) u1))
      (current-block block-height)
      (required-code u123456)
    )
    (asserts! (does-item-exist target-item) ERR_NOT_FOUND)
    (asserts! (> (len checkpoint-type) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len checkpoint-type) u33) ERR_INVALID_FORMAT)
    (asserts! (is-eq verification-code required-code) ERR_OWNER_MISMATCH)
    (asserts! (> (len hash-value) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len hash-value) u129) ERR_INVALID_FORMAT)

    (map-insert approval-checkpoint-records
      { checkpoint-id: new-checkpoint-id }
      {
        checkpoint-creator: tx-sender,
        checkpoint-type: checkpoint-type,
        target-item: target-item,
        checkpoint-block: current-block,
        is-verified: true,
        hash-value: hash-value
      }
    )

    (var-set approval-checkpoint-id new-checkpoint-id)
    (ok new-checkpoint-id)
  )
)

;; Public function to log security alert
(define-public (log-security-alert 
  (flagged-principal principal)
  (alert-category (string-ascii 32))
  (severity-level uint)
  (evidence-hash (string-ascii 64))
)
  (let
    (
      (new-alert-id (+ (var-get alert-sequence-id) u1))
      (current-block block-height)
      (max-severity u10)
    )
    (asserts! (> (len alert-category) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len alert-category) u33) ERR_INVALID_FORMAT)
    (asserts! (> severity-level u0) ERR_LIMIT_EXCEEDED)
    (asserts! (<= severity-level max-severity) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len evidence-hash) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len evidence-hash) u65) ERR_INVALID_FORMAT)

    (var-set alert-sequence-id new-alert-id)
    (ok new-alert-id)
  )
)

;; Public function to record audit trail
(define-public (record-audit-trail 
  (item-id uint) 
  (audit-type (string-ascii 32))
  (audit-result bool)
)
  (let
    (
      (new-trail-id (+ (var-get trail-marker-id) u1))
      (current-block block-height)
    )
    (asserts! (does-item-exist item-id) ERR_NOT_FOUND)
    (asserts! (> (len audit-type) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len audit-type) u33) ERR_INVALID_FORMAT)

    (var-set trail-marker-id new-trail-id)
    (ok new-trail-id)
  )
)

;; Public function to create backup snapshot
(define-public (create-backup-snapshot 
  (item-id uint)
  (encryption-hash (string-ascii 64))
  (location-uri (string-ascii 128))
  (recovery-principal principal)
)
  (let
    (
      (target-item (unwrap! (map-get? primary-registry-items { item-id: item-id }) ERR_NOT_FOUND))
      (new-snapshot-id (+ (var-get archive-snapshot-id) u1))
      (current-block block-height)
    )
    (asserts! (does-item-exist item-id) ERR_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-principal target-item) tx-sender)
      (is-eq tx-sender registry-administrator)
    ) ERR_OWNER_MISMATCH)
    (asserts! (> (len encryption-hash) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len encryption-hash) u65) ERR_INVALID_FORMAT)
    (asserts! (> (len location-uri) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len location-uri) u129) ERR_INVALID_FORMAT)

    (var-set archive-snapshot-id new-snapshot-id)
    (ok new-snapshot-id)
  )
)

;; Public function to initiate emergency freeze
(define-public (initiate-emergency-freeze (item-id uint) (freeze-reason (string-ascii 64)))
  (let
    (
      (target-item (unwrap! (map-get? primary-registry-items { item-id: item-id }) ERR_NOT_FOUND))
      (current-block block-height)
    )
    (asserts! (does-item-exist item-id) ERR_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender registry-administrator)
      (is-eq (get owner-principal target-item) tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len freeze-reason) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len freeze-reason) u65) ERR_INVALID_FORMAT)

    (map-insert emergency-freeze-records
      { item-id: item-id }
      {
        freeze-initiator: tx-sender,
        freeze-block: current-block,
        freeze-reason: freeze-reason,
        freeze-active: true
      }
    )
    (ok true)
  )
)


;; Read-only function to check item existence
(define-private (does-item-exist (item-id uint))
  (is-some (map-get? primary-registry-items { item-id: item-id }))
)

;; Read-only function to verify ownership
(define-private (is-item-owner (item-id uint) (owner-principal principal))
  (match (map-get? primary-registry-items { item-id: item-id })
    item-data (is-eq (get owner-principal item-data) owner-principal)
    false
  )
)

;; Read-only function to get weight factor
(define-private (get-item-weight (item-id uint))
  (default-to u0
    (get weight-factor
      (map-get? primary-registry-items { item-id: item-id })
    )
  )
)

;; Read-only function to validate single tag
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Read-only function to validate tag list
(define-private (is-valid-tag-list (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter is-valid-tag tag-collection)) (len tag-collection))
  )
)

;; Read-only function to compute weight difference
(define-private (weights-within-range (weight-a uint) (weight-b uint))
  (let
    (
      (difference (if (> weight-a weight-b)
                         (- weight-a weight-b)
                         (- weight-b weight-a)))
      (max-difference u50)
    )
    (< difference max-difference)
  )
)

;; Read-only function to validate label format
(define-private (is-valid-label (item-label (string-ascii 64)) (item-id uint))
  (and
    (> (len item-label) u0)
    (< (len item-label) u65)
  )
)

;; Read-only function to validate metadata format
(define-private (is-valid-metadata (metadata-string (string-ascii 128)))
  (and
    (> (len metadata-string) u0)
    (< (len metadata-string) u129)
  )
)

;; Public function to register new item
(define-public (register-new-item 
  (item-label (string-ascii 64))
  (weight-factor uint)
  (metadata-string (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (new-item-id (+ (var-get item-enrollment-id) u1))
    )
    (asserts! (is-valid-label item-label new-item-id) ERR_INVALID_FORMAT)
    (asserts! (> weight-factor u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< weight-factor u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (is-valid-metadata metadata-string) ERR_INVALID_FORMAT)
    (asserts! (is-valid-tag-list tag-list) ERR_INVALID_STRUCTURE)

    (map-insert primary-registry-items
      { item-id: new-item-id }
      {
        item-label: item-label,
        owner-principal: tx-sender,
        weight-factor: weight-factor,
        creation-block: block-height,
        metadata-string: metadata-string,
        tag-list: tag-list
      }
    )

    (map-insert owner-access-map
      { item-id: new-item-id, owner-principal: tx-sender }
      { has-access: true }
    )

    (var-set item-enrollment-id new-item-id)
    (ok new-item-id)
  )
)


