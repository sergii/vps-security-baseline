control 'phase-a-waiver-run' do
  impact 1.0
  title 'Synthetic waiver-run scenario'
  File.write('/artifacts/waiver-run.marker', 'executed')
  describe 1 do
    it { should eq 2 }
  end
end
