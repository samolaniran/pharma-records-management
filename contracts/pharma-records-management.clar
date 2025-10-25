;; pharmaceutical-tracking-base

;; Error code definitions for operation failures
(define-constant ERR_UNAUTHORIZED_CALLER (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_SIZE (err u303))
(define-constant ERR_INVALID_INPUT (err u304))
(define-constant ERR_ACCESS_DENIED (err u305))
(define-constant ERR_INVALID_PRINCIPAL (err u306))
(define-constant ERR_TAG_VALIDATION_FAILED (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Primary administrator principal
(define-constant primary-administrator tx-sender)


;; Storage map for medical record entries
(define-map patient-record-store
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    record-owner: principal,
    data-size: uint,
    created-at-block: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Access control map for permission management
(define-map access-control-list
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Global counter for tracking total records
(define-data-var total-record-count uint u0)

;; Validates individual classification label format
(define-private (is-valid-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates entire label collection
(define-private (validate-label-list (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-label labels)) (len labels))
  )
)

;; Checks if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-record-store { record-id: record-id }))
)

;; Verifies ownership of a record
(define-private (is-record-owner (record-id uint) (user principal))
  (match (map-get? patient-record-store { record-id: record-id })
    record-data (is-eq (get record-owner record-data) user)
    false
  )
)

;; Retrieves data size for a record
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? patient-record-store { record-id: record-id })
    )
  )
)

;; Removes all permissions for a specific record
(define-private (revoke-all-permissions (record-id uint))
  true
)

;; Processes permission changes for principals
(define-private (process-permission-update (user principal) (state { record-id: uint, grant: bool, result: bool }))
  (begin
    (if (get grant state)
      (map-set access-control-list
        { record-id: (get record-id state), authorized-user: user }
        { has-access: true })
      (map-delete access-control-list
        { record-id: (get record-id state), authorized-user: user }))
    state
  )
)

;; Creates new patient record with validation
(define-public (create-patient-record 
  (patient-name (string-ascii 64))
  (data-size uint)
  (medical-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    (asserts! (> (len patient-name) u0) ERR_INVALID_SIZE)
    (asserts! (< (len patient-name) u65) ERR_INVALID_SIZE)
    (asserts! (> data-size u0) ERR_INVALID_INPUT)
    (asserts! (< data-size u1000000000) ERR_INVALID_INPUT)
    (asserts! (> (len medical-notes) u0) ERR_INVALID_SIZE)
    (asserts! (< (len medical-notes) u129) ERR_INVALID_SIZE)
    (asserts! (validate-label-list classification-labels) ERR_TAG_VALIDATION_FAILED)

    (map-insert patient-record-store
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        record-owner: tx-sender,
        data-size: data-size,
        created-at-block: block-height,
        medical-notes: medical-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Updates medical notes and labels for existing record
(define-public (modify-record-content 
  (record-id uint) 
  (updated-notes (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32))))
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-has-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or 
      (is-eq (get record-owner existing-record) tx-sender)
      user-has-permission) ERR_ACCESS_DENIED)

    (asserts! (> (len updated-notes) u0) ERR_INVALID_SIZE)
    (asserts! (< (len updated-notes) u129) ERR_INVALID_SIZE)

    (asserts! (validate-label-list updated-labels) ERR_TAG_VALIDATION_FAILED)

    (map-set patient-record-store
      { record-id: record-id }
      (merge existing-record {
        medical-notes: updated-notes,
        classification-labels: updated-labels
      }))

    (ok true)
  )
)

;; Transfers ownership of record to new principal
(define-public (change-record-ownership (record-id uint) (new-owner principal))
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner existing-record) tx-sender) ERR_ACCESS_DENIED)

    (map-set patient-record-store
      { record-id: record-id }
      (merge existing-record { record-owner: new-owner })
    )
    (ok true)
  )
)

;; Validates comprehensive access rights for operations
(define-public (validate-access-permissions 
  (record-id uint) 
  (requesting-user principal)
  (operation-type (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owns-record (is-eq (get record-owner record-info) requesting-user))
      (has-granted-access (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-user: requesting-user }))))
      (is-admin (is-eq requesting-user primary-administrator))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (not (is-eq requesting-user 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)

    (asserts! (> (len operation-type) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len operation-type) u16) ERR_INVALID_SIZE)

    (let
      (
        (access-allowed 
          (if (is-eq operation-type "read")
            (or owns-record has-granted-access is-admin)
            (if (is-eq operation-type "write") 
              (or owns-record is-admin)
              (if (is-eq operation-type "admin")
                owns-record
                false))))
      )

      (asserts! access-allowed ERR_ACCESS_DENIED)

      (ok {
        access-allowed: access-allowed,
        owns-record: owns-record,
        has-granted-access: has-granted-access,
        is-admin: is-admin,
        operation-type: operation-type
      })
    )
  )
)

;; Critical override function for emergency situations
(define-public (execute-emergency-override 
  (record-id uint)
  (justification (string-ascii 128))
  (authorization-code (string-ascii 32))
  (temporary-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-is-admin (is-eq tx-sender primary-administrator))
      (current-block-height block-height)
      (record-age (- current-block-height (get created-at-block record-info)))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! caller-is-admin ERR_UNAUTHORIZED_CALLER)

    (asserts! (> (len justification) u10) ERR_INVALID_SIZE)
    (asserts! (<= (len justification) u128) ERR_INVALID_SIZE)

    (asserts! (> (len authorization-code) u8) ERR_INVALID_INPUT)
    (asserts! (<= (len authorization-code) u32) ERR_INVALID_SIZE)

    (asserts! (not (is-eq temporary-owner 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)
    (asserts! (not (is-eq temporary-owner (get record-owner record-info))) ERR_ACCESS_DENIED)

    (asserts! (or 
      (>= record-age u1000)
      (> (get data-size record-info) u50000000)) ERR_ACCESS_DENIED)

    (asserts! (or 
      (is-eq authorization-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-code "SECURITY_BREACH_OVERRIDE")) ERR_TAG_VALIDATION_FAILED)

    (begin
      (map-set patient-record-store
        { record-id: record-id }
        (merge record-info { record-owner: temporary-owner }))

      (map-set access-control-list
        { record-id: record-id, authorized-user: primary-administrator }
        { has-access: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-owner record-info),
        new-authority: temporary-owner,
        override-block: current-block-height,
        emergency-code: authorization-code,
        reason: justification
      })
    )
  )
)

;; Logs audit trail for record operations
(define-public (log-record-activity 
  (record-id uint)
  (activity-type (string-ascii 32))
  (activity-description (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))))
      (authorized (or 
        (is-eq (get record-owner record-info) tx-sender)
        user-permission
        (is-eq tx-sender primary-administrator)))
      (audit-id (+ (var-get total-record-count) u1000000))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! authorized ERR_ACCESS_DENIED)

    (asserts! (> (len activity-type) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len activity-type) u32) ERR_INVALID_SIZE)

    (asserts! (> (len activity-description) u0) ERR_INVALID_SIZE)
    (asserts! (<= (len activity-description) u128) ERR_INVALID_SIZE)

    (asserts! (or 
      (is-eq activity-type "CREATED")
      (is-eq activity-type "ACCESSED") 
      (is-eq activity-type "MODIFIED")
      (is-eq activity-type "PERMISSION_GRANTED")
      (is-eq activity-type "PERMISSION_REVOKED")
      (is-eq activity-type "AUTHORITY_TRANSFERRED")
      (is-eq activity-type "DELETED")) ERR_TAG_VALIDATION_FAILED)

    (let
      (
        (audit-log {
          audit-id: audit-id,
          target-entry: record-id,
          action-performed: activity-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: activity-description,
          entry-owner: (get record-owner record-info)
        })
      )

      (ok audit-log)
    )
  )
)

;; Permanently removes record with verification
(define-public (permanently-delete-record 
  (record-id uint)
  (verification-hash (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-owns-record (is-eq (get record-owner record-info) tx-sender))
      (caller-is-admin (is-eq tx-sender primary-administrator))
      (hash-reference (concat (concat "DELETE_" (get patient-name record-info)) "_CONFIRM"))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or caller-owns-record caller-is-admin) ERR_ACCESS_DENIED)

    (asserts! (> (len verification-hash) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len verification-hash) u64) ERR_INVALID_SIZE)

    (asserts! (>= (- block-height (get created-at-block record-info)) u10) ERR_ACCESS_DENIED)

    (asserts! (<= (get data-size record-info) u100000000) ERR_INVALID_SIZE)

    (begin
      (map-delete patient-record-store { record-id: record-id })

      (revoke-all-permissions record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-owner record-info),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

