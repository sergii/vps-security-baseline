# frozen_string_literal: true
challenge, bound, state = vps_metadata_observation.snapshot
consistent = state != :error
blocker = bound ? 'metadata-integrity' : 'metadata-ssh-binding'

control 'metadata-ssh-binding' do
  impact 1.0
  describe 'metadata SSH binding' do
    it("observed #{challenge}") { expect(bound).to eq true }
  end
end
control 'metadata-integrity' do
  impact 1.0
  only_if('GATE:metadata-ssh-binding') { bound }
  describe 'metadata observation' do
    it('is consistent') { expect(consistent).to eq true }
  end
end
control 'metadata-available' do
  impact 1.0
  only_if("GATE:#{blocker}") { bound && consistent }
  describe 'metadata observation' do
    it('is complete') { expect(state == :valid).to eq true }
  end
end
