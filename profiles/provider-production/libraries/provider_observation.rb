# frozen_string_literal: true
# The pinned offline verifier mounts the trusted checkout at /repo.
require '/repo/scripts/production_provider_profile'

class ProductionProviderObservation < Inspec.resource(1)
  name 'vps_production_provider_observation'

  def snapshot(nonce = '')
    return ProductionProviderProfile.snapshot('/provider-input') if nonce == ''
    ProductionProviderProfile.bound_snapshot('/provider-input', nonce: nonce)
  end
end
