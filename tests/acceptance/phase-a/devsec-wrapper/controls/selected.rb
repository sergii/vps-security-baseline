# frozen_string_literal: true
require_controls 'linux-baseline' do
  control 'os-01'
  control 'os-03'
end

require_controls 'ssh-baseline' do
  control 'sshd-04'
  control 'sshd-05'
end

control 'phase-a-remote-identity' do
  impact 1.0
  title 'Prove the command and file checks run on the SSH target'
  describe command('id -un') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/^audit$/) }
  end
  describe file('/etc/phase-a-target') do
    it { should exist }
    its('content') { should eq "phase-a-remote-fixture\n" }
  end
  describe os do
    its('name') { should eq 'ubuntu' }
  end
end
