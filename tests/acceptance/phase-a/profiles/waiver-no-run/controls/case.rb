control 'phase-a-waiver-no-run' do
  impact 1.0
  title 'Synthetic waiver-no-run scenario'
  File.write('/artifacts/waiver-no-run.marker', 'executed')
  describe 1 do
    it { should eq 2 }
  end
end
