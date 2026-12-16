# frozen_string_literal: true
observations = vps_host_observations(input('ssh_contexts'), input('observation_mode'))
ssh = observations.ssh
mode = observations.ssh_mode
apt = observations.apt
listeners = observations.listeners

control 'ssh-effective-gate' do
  impact 1.0
  describe 'effective SSH observation' do
    it('is authorized and complete') { expect(!ssh.nil?).to eq true }
  end
end

control 'ssh-password-policy' do
  impact 1.0
  only_if('GATE:ssh-effective-gate') { !ssh.nil? }
  describe 'SSH password policy' do
    it('disables password and keyboard interactive authentication') do
      expect(ssh.all? { |s| s['passwordauthentication'] == 'no' && s['kbdinteractiveauthentication'] == 'no' }).to eq true
    end
  end
end

control 'ssh-root-policy' do
  impact 1.0
  only_if('GATE:ssh-effective-gate') { !ssh.nil? }
  describe 'SSH root policy' do
    it('disables root login') { expect(ssh.all? { |s| s['permitrootlogin'] == 'no' }).to eq true }
  end
end

control 'ssh-mode-gate' do
  impact 1.0
  describe 'SSH mode observation' do
    it('is complete') { expect(!mode.nil?).to eq true }
  end
end

control 'ssh-mode-policy' do
  impact 1.0
  only_if('GATE:ssh-mode-gate') { !mode.nil? }
  describe 'SSH config mode policy' do
    it('restricts permissions to owner') { expect((mode & 0o077).zero? && (mode & 0o7000).zero?).to eq true }
  end
end

control 'apt-gate' do
  impact 1.0
  describe 'APT observation' do
    it('is complete') { expect(!apt.nil?).to eq true }
  end
end

control 'apt-periodic-policy' do
  impact 1.0
  only_if('GATE:apt-gate') { !apt.nil? }
  describe 'APT periodic policy' do
    it('enables daily package list refresh and unattended upgrades') { expect(apt.values.all? { |n| n == 1 }).to eq true }
  end
end

control 'listener-gate' do
  impact 1.0
  describe 'TCP listener observation' do
    it('is complete') { expect(!listeners.nil?).to eq true }
  end
end

{ 'postgres-port-policy' => 5432, 'redis-port-policy' => 6379 }.each do |id, port|
  control id do
    impact 1.0
    only_if('GATE:listener-gate') { !listeners.nil? }
    describe id do
      it('has no non-loopback TCP listener on the policy port') do
        expect(listeners.none? { |l| l[:port] == port && !l[:loopback] }).to eq true
      end
    end
  end
end

firewall = observations.firewall
control 'firewall-gate' do
  impact 1.0
  describe 'nftables observation' do
    it('is authorized and complete') { expect(!firewall.nil?).to eq true }
  end
end

control 'firewall-default-policy' do
  impact 1.0
  only_if('GATE:firewall-gate') { !firewall.nil? }
  describe 'firewall input default policy' do
    it('has a drop base chain for both address families') { expect(firewall.values.all?).to eq true }
  end
end

%w[postgres redis].each do |service|
  bindings = observations.service_bindings(service)
  control "#{service}-config-gate" do
    impact 1.0
    describe "#{service} effective configuration observation" do
      it('is authorized and complete') { expect(!bindings.nil?).to eq true }
    end
  end
  control "#{service}-config-policy" do
    impact 1.0
    only_if("GATE:#{service}-config-gate") { !bindings.nil? }
    describe "#{service} effective binding policy" do
      it('restricts configured bind addresses to loopback') { expect(bindings.all?).to eq true }
    end
  end
end

# Optional only for the private production transport acceptance path.
# The pinned SSH connection must return this run's challenge. A label alone
# is not evidence, and a failed or skipped binding cannot admit a report.
binding_challenge = input('binding_challenge')
unless binding_challenge == ''
  raise ArgumentError, 'invalid binding challenge' unless input('observation_mode') == 'production' &&
    binding_challenge.is_a?(String) && binding_challenge.match?(/\A[0-9a-f]{64}\z/)
  control 'production-ssh-run-binding' do
    impact 1.0
    describe 'SSH run binding' do
      it("observed #{binding_challenge}") { expect(observations.run_binding(binding_challenge)).to eq true }
    end
  end
end
