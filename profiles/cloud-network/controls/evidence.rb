# frozen_string_literal: true
consistent_run = vps_collector_evidence('provider').consistent_run?
control 'run-context-integrity' do
  impact 1.0
  describe 'cross-layer run context' do
    it('has one independently prepared run identity and start time') { expect(consistent_run).to eq true }
  end
end

%w[provider ipv4 ipv6].each do |name|
  state, data = vps_collector_evidence(name).read
  integrity = "#{name}-integrity"
  availability = "#{name}-available"
  control integrity do
    impact 1.0
    only_if('GATE:run-context-integrity') { consistent_run }
    describe "#{name} evidence integrity" do
      it('is valid') { expect(state != :error).to eq true }
    end
  end
  pending = name == 'provider' && state == :valid && data['attachments'].any? { |a| a['status'] == 'pending' }
  ready = consistent_run && state == :valid && !pending
  integrity_blocker = consistent_run ? integrity : 'run-context-integrity'
  control availability do
    impact 1.0
    only_if("GATE:#{integrity_blocker}") { consistent_run && state != :error }
    describe "#{name} evidence availability" do
      it('is complete') { expect(ready).to eq true }
    end
  end
  blocker = !consistent_run ? 'run-context-integrity' : state == :error ? integrity : availability
  if name == 'provider'
    control 'provider-guard-policy' do
      impact 1.0
      only_if("GATE:#{blocker}") { ready }
      describe 'provider guard policy' do
        it('has only the required applied guard with no ingress rules') do
          expected = JSON.parse(File.read('/fixture/provider.context.json')).fetch('scope').fetch('guard_id')
          expect(data['attachments'] == [{ 'id' => expected, 'status' => 'applied' }] && data['guard_ingress_count'] == 0).to eq true
        end
      end
    end
  else
    [18080, 18081].each do |port|
      gate = "#{name}-#{port}-observed"
      known = ready && %w[open closed].include?(data.fetch('ports', {})[port.to_s])
      control gate do
        impact 1.0
        only_if("GATE:#{blocker}") { ready }
        describe "#{name} port #{port} observation" do
          it('is definitive') { expect(known).to eq true }
        end
      end
      port_blocker = ready ? gate : blocker
      control "#{name}-#{port}-policy" do
        impact 1.0
        only_if("GATE:#{port_blocker}") { known }
        describe "#{name} port #{port} policy" do
          it('is closed') { expect(data['ports'][port.to_s] == 'closed').to eq true }
        end
      end
    end
  end
end
