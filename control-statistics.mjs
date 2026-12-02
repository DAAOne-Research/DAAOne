export function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const lower = sorted[Math.floor((sorted.length - 1) / 2)];
  const upper = sorted[Math.floor(sorted.length / 2)];
  return { median: (lower + upper) / 2, min: sorted[0], max: sorted.at(-1), samples };
}

export function summarizeTransition(results, direction) {
  const samples = results.map((result) => result[direction]);
  return {
    update_ready_ms: summarize(samples.map(({ update }) => update.elapsed_ms)),
    issuer_verifiers_prepared_ms: summarize(samples.map((sample) => sample.issuer_verifiers_prepared_ms)),
    first_eligible_redemption_ms: summarize(samples.map(({ first_eligible_redemption: first }) => first.since_transition_start_ms)),
    first_retained_redemption_ms: summarize(samples.map(({ first_eligible_redemption: first }) => first.since_transition_start_ms)),
    first_redemption_after_update_return_ms: summarize(samples.map(({ first_eligible_redemption: first }) => first.since_update_returned_ms)),
    checked_effect_ms: summarize(samples.map(({ to_checked_effect_ms }) => to_checked_effect_ms)),
    probe_ms: summarize(samples.map(({ probe_ms }) => probe_ms)),
  };
}
