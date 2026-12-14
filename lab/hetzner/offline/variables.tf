variable "run_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{2,23}$", var.run_id))
    error_message = "Use a bounded lowercase lab run identifier."
  }
}

variable "image_id" {
  type = string
  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.image_id))
    error_message = "An explicit numeric image ID is required, not a rolling image alias."
  }
}

variable "lease" {
  type = object({
    created_at = string
    expires_at = string
  })
  validation {
    condition = try(
      can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.lease.created_at)) &&
      can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.lease.expires_at)) &&
      timecmp(var.lease.expires_at, var.lease.created_at) > 0 &&
      timecmp(var.lease.expires_at, timeadd(var.lease.created_at, "2h")) <= 0,
      false
    )
    error_message = "Lease must be valid UTC timestamps with a positive TTL of at most two hours."
  }
}

variable "public_keys" {
  type = object({
    admin = string
    audit = string
  })
  validation {
    condition = (
      var.public_keys.admin != var.public_keys.audit &&
      alltrue([for k in values(var.public_keys) : can(regex("^ssh-ed25519 [A-Za-z0-9+/=]+$", k))])
    )
    error_message = "Separate single-line Ed25519 public keys without comments are required."
  }
}
