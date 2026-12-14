control 'phase-a-dependency-included' do
  impact 1.0
  title 'Selected dependency control'
  describe 1 do
    it { should eq 1 }
  end
end

control 'phase-a-dependency-excluded' do
  impact 1.0
  title 'Unselected dependency control'
  describe 1 do
    it { should eq 2 }
  end
end
