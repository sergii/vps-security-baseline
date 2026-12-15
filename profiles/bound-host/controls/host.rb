# frozen_string_literal: true
expected = input('expected_instance_id')
marker = inspec.file('/etc/lab-instance-id')
matched = expected.is_a?(String) && expected.match?(/\A[0-9a-f]{64}\z/) &&
  marker.exist? && marker.content.to_s.strip == expected

control 'native-instance-integrity' do
  impact 1.0
  describe 'authenticated remote instance' do
    it('matches the trusted descriptor') { expect(matched).to eq true }
  end
end
control 'native-ssh-mode-policy' do
  impact 1.0
  only_if('GATE:native-instance-integrity') { matched }
  describe 'remote SSH configuration mode' do
    it('is owner-only') { expect(inspec.file('/etc/ssh/sshd_config').mode).to eq 0o600 }
  end
end
