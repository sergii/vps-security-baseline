control 'phase-a-resources' do
  impact 1.0
  title 'Synthetic resources scenario'
  describe command('printf fixture') do
    its('exit_status') { should eq 0 }
    its('stdout') { should eq 'fixture' }
  end
  describe file('/repo/tests/acceptance/phase-a/resource.json') do
    it { should exist }
  end
  describe json('/repo/tests/acceptance/phase-a/resource.json') do
    its('fixture') { should eq true }
  end
  describe xml('/repo/tests/acceptance/phase-a/resource.xml') do
    its(['fixture']) { should cmp 'ok' }
  end
end
