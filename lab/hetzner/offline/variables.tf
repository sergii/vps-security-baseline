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

variable "expires_at" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{8}t[0-9]{6}z$", var.expires_at))
    error_message = "Use a label-safe UTC expiry in YYYYMMDDtHHMMSSz format."
  }
}
