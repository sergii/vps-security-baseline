# frozen_string_literal: true
layer = input('observation_layer')
raise ArgumentError, 'unknown observation layer' unless %w[docker provider network].include?(layer)
state, satisfied = vps_bound_observation.read(layer)
integrity = "#{layer}-bound-integrity"
available = "#{layer}-bound-available"
control integrity do
  impact 1.0
  describe "#{layer} bound observation integrity" do
    it('has no contradiction') { expect(state != :error).to eq true }
  end
end
control available do
  impact 1.0
  only_if("GATE:#{integrity}") { state != :error }
  describe "#{layer} bound observation availability" do
    it('matches the trusted target') { expect(state == :valid).to eq true }
  end
end
blocker = state == :error ? integrity : available
control "#{layer}-bound-policy" do
  impact 1.0
  only_if("GATE:#{blocker}") { state == :valid }
  describe "#{layer} private laboratory policy" do
    it('is satisfied') { expect(satisfied).to eq true }
  end
end
