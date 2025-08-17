;; Trade Secret Protection Smart Contract with Homomorphic Encryption
;; Implements secure storage and controlled access to encrypted trade secrets

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_PARAMS (err u103))
(define-constant ERR_ACCESS_DENIED (err u104))
(define-constant ERR_COMPUTATION_FAILED (err u105))

;; Operation type constants as buffers
(define-constant OP_ADD 0x414444) ;; "ADD" in hex
(define-constant OP_MUL 0x4d554c) ;; "MUL" in hex
(define-constant OP_CMP 0x434d50) ;; "CMP" in hex

;; Data structures
(define-map trade-secrets 
  { secret-id: uint }
  {
    owner: principal,
    encrypted-data: (buff 2048),
    public-key: (buff 256),
    metadata-hash: (buff 32),
    access-level: uint,
    created-at: uint,
    expires-at: uint,
    computation-allowed: bool
  }
)

(define-map access-permissions
  { secret-id: uint, accessor: principal }
  {
    permission-type: uint, ;; 1: read, 2: compute, 3: both
    granted-at: uint,
    expires-at: uint,
    granted-by: principal
  }
)

(define-map homomorphic-operations
  { operation-id: uint }
  {
    secret-id: uint,
    operator: principal,
    operation-type: uint, ;; 1: addition, 2: multiplication, 3: comparison
    encrypted-result: (buff 2048),
    timestamp: uint,
    verified: bool
  }
)

;; Data variables
(define-data-var next-secret-id uint u1)
(define-data-var next-operation-id uint u1)
(define-data-var contract-paused bool false)
(define-data-var global-timestamp uint u1)

;; Public functions

;; Register a new trade secret with homomorphic encryption
(define-public (register-trade-secret 
  (encrypted-data (buff 2048))
  (public-key (buff 256))
  (metadata-hash (buff 32))
  (access-level uint)
  (expires-at uint)
  (computation-allowed bool))
  (let ((secret-id (var-get next-secret-id)))
    (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
    (asserts! (> (len encrypted-data) u0) ERR_INVALID_PARAMS)
    (asserts! (> (len public-key) u0) ERR_INVALID_PARAMS)
    (asserts! (> expires-at (get-current-block)) ERR_INVALID_PARAMS)
    (asserts! (<= access-level u3) ERR_INVALID_PARAMS)
    
    (map-set trade-secrets
      { secret-id: secret-id }
      {
        owner: tx-sender,
        encrypted-data: encrypted-data,
        public-key: public-key,
        metadata-hash: metadata-hash,
        access-level: access-level,
        created-at: (get-current-block),
        expires-at: expires-at,
        computation-allowed: computation-allowed
      }
    )
    
    (var-set next-secret-id (+ secret-id u1))
    (ok secret-id)
  )
)

;; Grant access permission to another user
(define-public (grant-access
  (secret-id uint)
  (accessor principal)
  (permission-type uint)
  (expires-at uint))
  (let ((secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) ERR_NOT_FOUND)))
    (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
    (asserts! (is-eq (get owner secret) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> expires-at (get-current-block)) ERR_INVALID_PARAMS)
    (asserts! (<= permission-type u3) ERR_INVALID_PARAMS)
    (asserts! (>= permission-type u1) ERR_INVALID_PARAMS)
    
    (map-set access-permissions
      { secret-id: secret-id, accessor: accessor }
      {
        permission-type: permission-type,
        granted-at: (get-current-block),
        expires-at: expires-at,
        granted-by: tx-sender
      }
    )
    (ok true)
  )
)

;; Perform homomorphic computation on encrypted trade secret
(define-public (perform-homomorphic-operation
  (secret-id uint)
  (operation-type uint)
  (encrypted-operand (buff 2048)))
  (let (
    (secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) ERR_NOT_FOUND))
    (permission (map-get? access-permissions { secret-id: secret-id, accessor: tx-sender }))
    (operation-id (var-get next-operation-id))
  )
    (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
    (asserts! (get computation-allowed secret) ERR_ACCESS_DENIED)
    (asserts! (> (get expires-at secret) (get-current-block)) ERR_ACCESS_DENIED)
    
    ;; Check if user has permission or is owner
    (asserts! (or 
      (is-eq (get owner secret) tx-sender)
      (and 
        (is-some permission)
        (let ((perm (unwrap-panic permission)))
          (and 
            (or (is-eq (get permission-type perm) u2) (is-eq (get permission-type perm) u3))
            (> (get expires-at perm) (get-current-block))
          )
        )
      )
    ) ERR_ACCESS_DENIED)
    
    ;; Simulate homomorphic operation (in real implementation, this would use actual HE)
    (let ((encrypted-result (perform-he-operation 
                              (get encrypted-data secret) 
                              encrypted-operand 
                              operation-type)))
      (map-set homomorphic-operations
        { operation-id: operation-id }
        {
          secret-id: secret-id,
          operator: tx-sender,
          operation-type: operation-type,
          encrypted-result: encrypted-result,
          timestamp: (get-current-block),
          verified: false
        }
      )
      
      (var-set next-operation-id (+ operation-id u1))
      (ok operation-id)
    )
  )
)

;; Verify homomorphic computation result
(define-public (verify-operation-result
  (operation-id uint)
  (verification-proof (buff 512)))
  (let ((operation (unwrap! (map-get? homomorphic-operations { operation-id: operation-id }) ERR_NOT_FOUND)))
    (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
    (asserts! (is-eq (get operator operation) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (get verified operation)) ERR_INVALID_PARAMS)
    
    ;; Simulate verification (in real implementation, would verify ZK proof)
    (asserts! (verify-computation-proof verification-proof) ERR_COMPUTATION_FAILED)
    
    (map-set homomorphic-operations
      { operation-id: operation-id }
      (merge operation { verified: true })
    )
    (ok true)
  )
)

;; Revoke access permission
(define-public (revoke-access
  (secret-id uint)
  (accessor principal))
  (let ((secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) ERR_NOT_FOUND)))
    (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
    (asserts! (is-eq (get owner secret) tx-sender) ERR_UNAUTHORIZED)
    
    (map-delete access-permissions { secret-id: secret-id, accessor: accessor })
    (ok true)
  )
)

;; Update trade secret metadata
(define-public (update-secret-metadata
  (secret-id uint)
  (new-metadata-hash (buff 32)))
  (let ((secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) ERR_NOT_FOUND)))
    (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
    (asserts! (is-eq (get owner secret) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (get expires-at secret) (get-current-block)) ERR_ACCESS_DENIED)
    
    (map-set trade-secrets
      { secret-id: secret-id }
      (merge secret { metadata-hash: new-metadata-hash })
    )
    (ok true)
  )
)

;; Emergency pause/unpause (owner only)
(define-public (toggle-contract-pause)
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (var-set contract-paused (not (var-get contract-paused)))
    (ok (var-get contract-paused))
  )
)

;; Advance global timestamp (for testing and manual time control)
(define-public (advance-timestamp (increment uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (> increment u0) ERR_INVALID_PARAMS)
    (var-set global-timestamp (+ (var-get global-timestamp) increment))
    (ok (var-get global-timestamp))
  )
)

;; Read-only functions

;; Check if user can access encrypted data (read-only version)
(define-read-only (can-access-encrypted-data (secret-id uint) (requester principal))
  (match (map-get? trade-secrets { secret-id: secret-id })
    secret (let ((permission (map-get? access-permissions { secret-id: secret-id, accessor: requester })))
      (ok (or
        (is-eq (get owner secret) requester)
        (and 
          (is-some permission)
          (let ((perm (unwrap-panic permission)))
            (or (is-eq (get permission-type perm) u1) (is-eq (get permission-type perm) u3))
          )
        )
      ))
    )
    ERR_NOT_FOUND
  )
)

;; Get trade secret info (without encrypted data)
(define-read-only (get-trade-secret-info (secret-id uint))
  (match (map-get? trade-secrets { secret-id: secret-id })
    secret (ok {
      owner: (get owner secret),
      public-key: (get public-key secret),
      metadata-hash: (get metadata-hash secret),
      access-level: (get access-level secret),
      created-at: (get created-at secret),
      expires-at: (get expires-at secret),
      computation-allowed: (get computation-allowed secret)
    })
    ERR_NOT_FOUND
  )
)

;; Get encrypted data (only for authorized users)
(define-public (get-encrypted-data (secret-id uint))
  (let (
    (secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) ERR_NOT_FOUND))
    (permission (map-get? access-permissions { secret-id: secret-id, accessor: tx-sender }))
    (current-time (get-current-block))
  )
    (asserts! (> (get expires-at secret) current-time) ERR_ACCESS_DENIED)
    (asserts! (or
      (is-eq (get owner secret) tx-sender)
      (and 
        (is-some permission)
        (let ((perm (unwrap-panic permission)))
          (and 
            (or (is-eq (get permission-type perm) u1) (is-eq (get permission-type perm) u3))
            (> (get expires-at perm) current-time)
          )
        )
      )
    ) ERR_ACCESS_DENIED)
    
    (ok (get encrypted-data secret))
  )
)

;; Get operation result
(define-read-only (get-operation-result (operation-id uint))
  (map-get? homomorphic-operations { operation-id: operation-id })
)

;; Check access permission
(define-read-only (check-access (secret-id uint) (accessor principal))
  (map-get? access-permissions { secret-id: secret-id, accessor: accessor })
)

;; Get contract status
(define-read-only (get-contract-status)
  {
    paused: (var-get contract-paused),
    next-secret-id: (var-get next-secret-id),
    next-operation-id: (var-get next-operation-id),
    current-timestamp: (var-get global-timestamp)
  }
)

;; Private functions

;; Get current block height (compatible with older Clarinet versions)
(define-private (get-current-block)
  ;; Use manual timestamp counter for compatibility
  (let ((current-time (var-get global-timestamp)))
    (var-set global-timestamp (+ current-time u1))
    current-time
  )
)

;; Simulate homomorphic encryption operation
(define-private (perform-he-operation 
  (encrypted-data1 (buff 2048))
  (encrypted-data2 (buff 2048))
  (operation-type uint))
  ;; In a real implementation, this would perform actual homomorphic operations
  ;; For simulation, we combine the data with operation type using buffer constants
  (let ((combined-data (concat encrypted-data1 encrypted-data2)))
    (if (is-eq operation-type u1)
        ;; Addition operation
        (sha512 (concat combined-data OP_ADD))
        (if (is-eq operation-type u2)
            ;; Multiplication operation
            (sha512 (concat combined-data OP_MUL))
            ;; Comparison operation
            (sha512 (concat combined-data OP_CMP))
        )
    )
  )
)

;; Simulate proof verification
(define-private (verify-computation-proof (proof (buff 512)))
  ;; In a real implementation, this would verify zero-knowledge proofs
  ;; For simulation, check if proof is not empty
  (> (len proof) u0)
)

;; Get trade secret owner
(define-private (get-secret-owner (secret-id uint))
  (match (map-get? trade-secrets { secret-id: secret-id })
    secret (some (get owner secret))
    none
  )
)