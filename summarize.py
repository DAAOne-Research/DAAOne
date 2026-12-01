"""Summarize the token, authorization, and opening measurements."""
import argparse
import json
from pathlib import Path
from statistics import mean, median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--data-dir', type=Path, default=Path(__file__).parent / 'data')
args = parser.parse_args()


def load(name):
    report = json.loads((args.data_dir / name).read_text(encoding='utf-8'))
    assert report.get('completed', True), f'{name} is incomplete'
    assert report.get('usable_for_performance', True), f'{name} is a test report'
    return report


def table(headers, rows):
    print('| ' + ' | '.join(headers) + ' |')
    print('| ' + ' | '.join(['---'] * len(headers)) + ' |')
    for row in rows:
        print('| ' + ' | '.join(str(x) for x in row) + ' |')
    print()


token_name = 'token-use.json' if (args.data_dir / 'token-use.json').exists() else 'generation.json'
tokens = load(token_name)
rows = []
for scheme in ('gvrf', 'da2one'):
    phases, payload = tokens['phases'][scheme], tokens['payload_bytes'][scheme]
    client = phases['expand']['mean_ms']
    if phases['redemption_client_proof'] is not None:
        client += phases['redemption_client_proof']['mean_ms']
    rows.append([scheme, f"{phases['issue_server']['mean_ms']:.2f}",
                 f"{phases['issue_client_accept']['mean_ms']:.2f}", f'{client:.2f}',
                 f"{phases['verify_crypto']['mean_ms']:.2f}",
                 payload['issue_request'], payload['issue_response'], payload['redemption_total']])
print('Token operations (milliseconds and bytes)\n')
table(['Scheme', 'Issuer', 'Client issuance check', 'Client generation + redemption',
       'Verifier', 'C to I', 'I to C', 'Redemption payload'], rows)

updates = load('updates.json')
rows = []
for case in updates['cases']:
    for scheme in ('da2one', 'epoch_signature', 'gvrf_key_rotation_reissue'):
        samples = [sample['suspend'] for sample in case['schemes'][scheme]['samples']]
        elapsed = mean(s['first_eligible_redemption']['since_transition_start_ms'] for s in samples) / 1000
        sizes = []
        for sample in samples:
            counts = sample['update']['bytes']
            sizes.append(counts['issuer_context'] + counts['reissue_requests'] + counts['reissue_replies']
                         if scheme == 'gvrf_key_rotation_reissue' else counts['pbbSnapshot'])
        assert len(set(sizes)) == 1
        rows.append([case['registered'], scheme, f'{elapsed:.3f}', sizes[0]])
print('Authorization updates\n')
table(['Registered clients', 'Scheme', 'Mean completion (s)', 'Payload (B)'], rows)

cold = load('client.json')
rows = []
for scheme in ('da2one', 'epoch_signature', 'gvrf'):
    first = mean(trial['schemes'][scheme]['observations'][0]['client_ms'] for trial in cold['trials'])
    last = cold['summary'][scheme][-1]
    amortized = mean(last['amortized_client_ms']['samples'])
    rows.append([scheme, f'{first:.2f}', last['count'], f'{amortized:.2f}'])
print('Client computation\n')
table(['Scheme', 'First use (ms)', 'Tokens', 'Mean per redemption (ms)'], rows)

opening = load('opening.json')['micro']['opening_wire_phases']
print('Opening (mean +/- population standard deviation)\n')
for name in ('open', 'verify_open'):
    s = opening[name]['total']
    print(f"{name}: {s['mean_ms']:.2f} +/- {s['stddev_ms']:.2f} ms ({s['samples']} runs)")

demand_path = args.data_dir / 'demand.json'
if demand_path.exists():
    demand = load('demand.json')
    rows = []
    for active in sorted({t['active_users'] for t in demand['trials']}):
        for scheme in ('da2one', 'epoch_signature', 'gvrf_on_demand'):
            trials = [t for t in demand['trials']
                      if t['active_users'] == active and t['scheme'] == scheme]
            assert trials
            assert all(o['accepted'] for t in trials for o in t['observations'])
            first = median(t['first_success_since_command_ms'] for t in trials) / 1000
            tail = median(t['arrival_latency_ms']['p95'] for t in trials) / 1000
            rows.append([active, scheme, f'{first:.3f}', f'{tail:.3f}'])
    print('\nOn-demand reissuance (medians across runs)\n')
    table(['Returning clients', 'Scheme', 'First acceptance (s)', 'Per-run p95 (s)'], rows)
