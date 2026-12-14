# frozen_string_literal: true

# Synthetic acceptance only. These paths are mounted by the trusted test harness.
# No live collectors or production credentials are used.
context = JSON.parse(File.read('/fixture/context.json'))
state = vps_evidence_contract('/fixture/evidence.json', context).state

control 'evidence-integrity' do
  impact 1.0
  title 'Evidence structure and identity are not contradictory'
  describe 'integrity gate' do
    it('is valid') { expect(state != :error).to eq true }
  end
end

control 'evidence-available' do
  impact 1.0
  title 'Required current and complete evidence is available'
  only_if('GATE:evidence-integrity') { state != :error }
  describe 'availability gate' do
    it('is satisfied') { expect(state == :valid).to eq true }
  end
end

control 'network-listener-policy' do
  impact 1.0
  title 'Synthetic listener is not exposed'
  blocked_by = state == :error ? 'evidence-integrity' : 'evidence-available'
  only_if("GATE:#{blocked_by}") { state == :valid }
  describe 'listener policy' do
    it('is satisfied') do
      expect(JSON.parse(File.read('/fixture/evidence.json')).fetch('data').fetch('listener_exposed')).to eq false
    end
  end
end

control 'privilege-gate' do
  impact 1.0
  title 'Required read operation is authorized'
  describe 'synthetic privilege observation' do
    it('is authorized') { expect(context.fetch('privilege_ok')).to eq true }
  end
end

control 'privileged-observation' do
  impact 1.0
  title 'Synthetic privileged observation'
  only_if('GATE:privilege-gate') { context.fetch('privilege_ok') == true }
  describe 'privileged observation' do
    it('is satisfied') { expect(true).to eq true }
  end
end

control 'feature-applicability' do
  impact 1.0
  title 'Feature applicability is determined'
  # A successful, named assertion proves either condition, not a failed security check.
  describe 'feature applicability' do
    if context.fetch('feature_enabled') == false
      it('is not applicable') { expect(context.fetch('feature_enabled')).to eq false }
    else
      it('is applicable') { expect(context.fetch('feature_enabled')).to eq true }
    end
  end
end

control 'feature-policy' do
  impact 1.0
  title 'Synthetic conditional policy'
  only_if('GATE:feature-applicability') { context.fetch('feature_enabled') != false }
  describe 'feature policy' do
    it('is satisfied') { expect(true).to eq true }
  end
end

control 'independent-host-policy' do
  impact 1.0
  title 'Independent synthetic violation is retained'
  describe 'independent policy' do
    it('is satisfied') { expect(context.fetch('independent_ok')).to eq true }
  end
end
