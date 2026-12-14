control 'phase-a-fail' do
  impact 1.0
  title 'Synthetic fail scenario'
  describe 1 do
    it { should eq 2 }
  end
end
