# frozen_string_literal: true
facts = vps_workload_observation.facts
control 'docker-observation-gate' do
  impact 1.0
  describe 'Docker configuration observation' do
    it('is complete') { expect(!facts.nil?).to eq true }
  end
end
control 'docker-privilege-policy' do
  impact 1.0
  only_if('GATE:docker-observation-gate') { !facts.nil? }
  describe 'Docker configured privilege policy' do
    it('disables privilege escalation and drops capabilities') do
      expect(!facts['privileged'] && facts['no_new_privileges'] && facts['cap_drop'].include?('ALL') && facts['cap_add'].empty?).to eq true
    end
  end
end
control 'docker-publishing-policy' do
  impact 1.0
  only_if('GATE:docker-observation-gate') { !facts.nil? }
  describe 'Docker configured publishing policy' do
    it('restricts requested host bindings to loopback') { expect(facts['bindings'].all? { |ip| %w[127.0.0.1 ::1].include?(ip) }).to eq true }
  end
end
