control 'phase-a-exception' do
  impact 1.0
  title 'Synthetic exception scenario'
  describe 'synthetic runtime exception' do
    it('raises during assertion') { raise 'phase-a synthetic error' }
  end
end
