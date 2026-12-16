# frozen_string_literal: true
require 'set'

nonce = input('provider_binding_nonce')
state, data, ports, challenge = vps_production_provider_observation.snapshot(nonce)
bound_mode = nonce != ''
bound = !bound_mode || !challenge.nil?
integrity = bound && state != :error
ready = integrity && state == :valid
blocker = integrity ? 'provider-evidence-available' : 'provider-evidence-integrity'
firewalls = data.fetch('firewalls', [])
ingress = firewalls.flat_map { |firewall| firewall.fetch('rules') }.select { |rule| rule['direction'] == 'in' }
allowed = ports.to_set
# Compare intervals with the explicit port allowlist without expanding every
# range across all rules. Count covered allowed ports via a prefix sum.
counts = [0]
1.upto(65_535) { |port| counts << counts.last + (allowed.include?(port) ? 1 : 0) }

if bound_mode
  control 'provider-input-binding' do
    impact 1.0
    describe 'provider input binding' do
      it("observed #{challenge || 'unavailable'}") { expect(bound).to eq true }
    end
  end
end
control 'provider-evidence-integrity' do
  impact 1.0
  only_if('GATE:provider-input-binding') { bound } if bound_mode
  describe 'provider evidence integrity' do
    it('is valid') { expect(integrity).to eq true }
  end
end
control 'provider-evidence-available' do
  impact 1.0
  only_if('GATE:provider-evidence-integrity') { integrity }
  describe 'provider evidence availability' do
    it('is complete and current') { expect(ready).to eq true }
  end
end
control 'provider-firewall-attached' do
  impact 1.0
  only_if("GATE:#{blocker}") { ready }
  describe 'provider firewall attachment' do
    it('has an applied firewall') { expect(firewalls.any?).to eq true }
  end
end
control 'provider-inbound-tcp-policy' do
  impact 1.0
  only_if("GATE:#{blocker}") { ready }
  describe 'provider inbound TCP policy' do
    it('allows only explicitly listed ports across all rules') do
      covered = ingress.select { |rule| rule['protocol'] == 'tcp' }.all? do |rule|
        first, last = rule['port'] == 'any' ? [1, 65_535] : rule['port'].split('-').map { |p| Integer(p, 10) }.then { |ends| [ends.first, ends.last] }
        counts[last] - counts[first - 1] == last - first + 1
      end
      expect(covered).to eq true
    end
  end
end
control 'provider-inbound-protocol-policy' do
  impact 1.0
  only_if("GATE:#{blocker}") { ready }
  describe 'provider inbound protocol policy' do
    it('allows only TCP and ICMP') { expect(ingress.all? { |rule| %w[tcp icmp].include?(rule['protocol']) }).to eq true }
  end
end
