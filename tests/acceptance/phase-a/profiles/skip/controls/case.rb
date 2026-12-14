control 'phase-a-skip' do
  impact 1.0
  title 'Synthetic skip scenario'
  only_if('phase-a intentional unknown skip') { false }
  describe 1 do
    it { should eq 1 }
  end
end
