# frozen_string_literal: true
require '/repo/scripts/production_metadata_context'

class MetadataObservation < Inspec.resource(1)
  name 'vps_metadata_observation'

  def snapshot
    context = ProductionMetadataContext.read('/identity-input/context.json')
    bound, state = ProductionMetadataContext.observe(context: context, command: ->(cmd) { inspec.command(cmd) })
    [context.fetch('challenge'), bound, state]
  end
end
