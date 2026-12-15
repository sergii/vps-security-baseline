# frozen_string_literal: true
binding = vps_target_binding
valid = binding.descriptor_valid
control 'target-descriptor-integrity' do
  impact 1.0
  describe 'trusted target descriptor' do
    it('is valid for private laboratory scope') { expect(valid).to eq true }
  end
end
%w[ssh docker provider network].each do |layer|
  state = binding.state(layer)
  integrity = "#{layer}-identity-integrity"
  control integrity do
    impact 1.0
    only_if('GATE:target-descriptor-integrity') { valid }
    describe "#{layer} identity integrity" do
      it('has no contradiction') { expect(state != :error).to eq true }
    end
  end
  gate = valid ? integrity : 'target-descriptor-integrity'
  control "#{layer}-identity-available" do
    impact 1.0
    only_if("GATE:#{gate}") { valid && state != :error }
    describe "#{layer} identity availability" do
      it('is independently bound to this run and target') { expect(state == :valid).to eq true }
    end
  end
end
