# frozen_string_literal: true
require_relative '../../../scripts/private_plan_gate'
require_relative '../../../scripts/strict_json'

path = ARGV.fetch(0)
abort 'oversized plan stream' if File.size(path) > 32 * 1024 * 1024
plans = []
File.foreach(path) do |line|
  event = AuditStrictJSON.parse(line)
  plans << event.fetch('test_plan') if event['type'] == 'test_plan' && event['@testrun'] == 'private_pair'
end
abort 'expected exactly one private pair plan' unless plans.size == 1
plan = plans.first
request = {'run_id' => 'mock-run', 'project_id' => 42, 'image_id' => 123456,
  'server_type' => 'cx23', 'location' => 'hel1', 'counts' => {'server' => 2, 'network' => 2, 'subnet' => 2, 'firewall' => 2},
  'created_at' => '2026-12-14T12:00:00Z', 'expires_at' => '2026-12-14T13:00:00Z',
  'quote_expires_at' => '2026-12-14T13:00:00Z', 'estimated_cost_eur_micros' => 100_000,
  'public_ipv4' => false, 'public_ipv6' => false, 'external_probe' => false, 'backups' => false}
check = ->(p) { PrivatePlanGate.review(plan: p, request: request) }
abort 'actual mock plan rejected' unless check.call(plan) == 'private_plan_review_only'
puts 'PASS actual private pair mock JSON plan'

def server(plan)
  plan.fetch('resource_changes').find { |r| r['type'] == 'hcloud_server' }.fetch('change')
end

mutations = {
  'extra-resource' => ->(p) { p['resource_changes'] << p['resource_changes'].first.dup },
  'missing-resource' => ->(p) { p['resource_changes'].pop },
  'update-existing' => ->(p) { p['resource_changes'].first['change']['actions'] = ['update'] },
  'delete-existing' => ->(p) { p['resource_changes'].first['change']['actions'] = ['delete'] },
  'replace-existing' => ->(p) { p['resource_changes'].first['change']['actions'] = %w[delete create] },
  'import' => ->(p) { p['resource_changes'].first['change']['importing'] = {'id' => '123'} },
  'foreign-provider' => ->(p) { p['resource_changes'].first['provider_name'] = 'foreign' },
  'drift' => ->(p) { p['resource_drift'] = [{}] },
  'public-ipv4' => ->(p) { server(p)['after']['public_net'].first['ipv4_enabled'] = true },
  'public-ipv6' => ->(p) { server(p)['after']['public_net'].first['ipv6_enabled'] = true },
  'unknown-backups' => ->(p) { server(p)['after_unknown']['backups'] = true },
  'wrong-image' => ->(p) { server(p)['after']['image'] = 'rolling' },
  'backups' => ->(p) { server(p)['after']['backups'] = true },
  'wrong-owner' => ->(p) { server(p)['after']['labels']['owner'] = 'foreign' },
  'unguarded-firewall' => ->(p) { p['resource_changes'].find { |r| r['type'] == 'hcloud_firewall' }['change']['after']['rule'] = [{}] }
}
mutations.each do |name, mutation|
  copy = Marshal.load(Marshal.dump(plan))
  mutation.call(copy)
  abort "unexpected plan acceptance: #{name}" unless check.call(copy) == 'blocked'
  puts "PASS rejected #{name}"
end
