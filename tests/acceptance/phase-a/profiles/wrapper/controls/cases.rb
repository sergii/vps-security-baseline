include_controls 'phase-a-dependency' do
  skip_control 'phase-a-dependency-excluded'
end

control 'phase-a-wrapper' do
  impact 1.0
  title 'Synthetic wrapper scenario'
  describe 1 do
    it { should eq 1 }
  end
end
