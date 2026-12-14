# frozen_string_literal: true
require 'json'

# Synthetic collector adapter. The production adapters must implement their own
# typed projections; never write unrestricted provider responses to artifacts.
module FixtureProjection
  module_function

  def project(raw, context)
    # Build a safe error envelope from trusted metadata. Never copy a mismatching
    # identifier, arbitrary string, exception, or credential out of the response.
    envelope = {
      'schema_version' => 1, 'collector' => context.fetch('collector'),
      'run_id' => context.fetch('run_id'), 'target_identity' => {},
      'collected_at' => context.fetch('evaluated_at'), 'ttl_seconds' => 1,
      'status' => 'error', 'scope' => {}, 'data' => {}
    }
    return envelope unless raw.is_a?(Hash)
    return envelope unless raw['target_identity'].is_a?(Hash) &&
      raw['target_identity'].slice(*context.fetch('target_identity').keys) == context.fetch('target_identity')
    return envelope unless raw['status'] == 'ok' && [true, false].include?(raw['listener_exposed'])
    return envelope unless raw['scope'].is_a?(Hash) &&
      raw['scope'].slice(*context.fetch('scope').keys) == context.fetch('scope') &&
      raw['scope']['complete'] == true
    # Collection time is an observation from the trusted collector runtime,
    # not a timestamp supplied by the provider response.
    envelope.merge('target_identity' => context.fetch('target_identity'),
      'ttl_seconds' => context.fetch('max_ttl_seconds'), 'status' => 'ok',
      'scope' => context.fetch('scope').merge('complete' => true),
      'data' => { 'listener_exposed' => raw['listener_exposed'] })
  end
end
