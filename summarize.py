"""Summarize recorded or newly collected DA²One measurements.

Without --data-dir, reproduce the archived paper statistics from measured samples.
--data-dir accepts freshly collected raw reports or the output of rebuild-paper.mjs.
"""

import argparse
import json
import math
import statistics
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCHEMES = ('da2one', 'epoch_signature', 'gvrf')
LABELS = {'da2one': 'DA2One', 'epoch_signature': 'Epoch signatures',
          'gvrf': 'GVRF with key rotation'}


@contextmanager
def measurement_directory(directory):
    if directory is not None:
        path = directory.resolve()
        if not path.is_dir():
            raise SystemExit(f'Measurement directory does not exist: {path}')
        yield path
        return

    with tempfile.TemporaryDirectory(prefix='da2one-') as work:
        path = Path(work)
        subprocess.run(['node', str(ROOT / 'measurements' / 'rebuild-paper.mjs'), str(path)],
                       check=True)
        yield path


def load(path):
    report = json.loads(path.read_text(encoding='utf-8-sig'))
    if not report.get('completed', True) or not report.get('usable_for_performance', True):
        raise ValueError(f'Incomplete or test-only report: {path}')
    return report


def figure_row(panel, name, x, metric, samples, units, source, field):
    if not samples or not all(math.isfinite(v) and v >= 0 for v in samples):
        raise ValueError(f'Invalid observations for {panel}, {name}, {x}')
    if panel == 'd' and len(set(samples)) != 1:
        raise ValueError(f'Update size varies for {name} at M={x}')
    return dict(panel=panel, scheme=name, x=x, metric=metric, value=statistics.mean(samples),
                lower=min(samples), upper=max(samples), population_sd=statistics.pstdev(samples),
                population_variance=statistics.pvariance(samples), median=statistics.median(samples),
                sample_count=len(samples), units=units, aggregation=('exact protocol byte count'
                if panel == 'd' else 'arithmetic mean of measured samples'),
                source=source, source_field=field)


def figure_data(directory):
    """Build the four panels from new or historical raw benchmark outputs."""
    ordinary = load(directory / 'generation.json')
    for batch in ordinary['batches']:
        for name in ('da2one', 'gvrf'):
            measured = batch['schemes'][name]
            totals = measured['client_total']['samples_ms']
            checks = measured['client_accept']['samples_ms']
            expansions = measured['client_expand']['samples_ms']
            if (len(totals) != ordinary['config']['batch_runs'] or
                    not all(math.isclose(v, a + b, abs_tol=1e-7) for v, a, b in
                            zip(totals, checks, expansions, strict=True))):
                raise ValueError('Generation samples disagree with measured components')
            yield figure_row('b', name, batch['tokens'], 'client_total',
                             [v / 1000 for v in totals], 's', 'generation.json',
                             f"batches[tokens={batch['tokens']}].schemes.{name}.client_total.samples_ms")

    for case in load(directory / 'updates.json')['cases']:
        if case['changed'] != 1:
            raise ValueError('Figure 4 requires one suspended client per update')
        m = case['registered']
        for name in SCHEMES:
            key = 'gvrf_key_rotation_reissue' if name == 'gvrf' else name
            elapsed, sizes = [], []
            for trial in case['schemes'][key]['samples']:
                sample = trial['suspend']
                elapsed.append(sample['first_eligible_redemption']['since_transition_start_ms'] / 1000)
                update = sample['update']
                if update['counts']['eligible'] != m - 1:
                    raise ValueError('Inconsistent eligible population')
                counts = update['bytes']
                size = (counts['issuer_context'] + counts['reissue_requests'] + counts['reissue_replies']
                        if name == 'gvrf' else counts['pbbSnapshot'])
                sizes.append(size / 1024)
            field = f'cases[registered={m}].schemes.{key}.samples[].suspend.'
            yield figure_row('c', name, m, 'first_eligible_redemption_ms', elapsed, 's', 'updates.json',
                             field + 'first_eligible_redemption.since_transition_start_ms')
            yield figure_row('d', name, m, 'update_payload', sizes, 'KiB', 'updates.json',
                             field + 'update.bytes')

    cold = load(directory / 'client.json')
    if len(cold['trials']) != cold['config']['runs_per_scheme']:
        raise ValueError('Incomplete client epochs')
    for name in SCHEMES:
        epochs = [trial['schemes'][name]['observations'] for trial in cold['trials']]
        if not all(len(obs) == cold['config']['requests_per_epoch'] and all(x['accepted'] for x in obs)
                   for obs in epochs):
            raise ValueError('Incomplete client trajectory')
        for entry in cold['summary'][name]:
            n = entry['count']
            samples = [sum(x['client_ms'] for x in obs[:n]) / n for obs in epochs]
            stored = entry['amortized_client_ms']['samples']
            if not all(math.isclose(a, b, abs_tol=1e-7) for a, b in zip(samples, stored, strict=True)):
                raise ValueError('Client prefix disagrees with its measured observations')
            yield figure_row('f', name, n, 'amortized_client_ms', samples, 'ms/redemption',
                             'client.json', f'summary.{name}[count={n}].amortized_client_ms.samples')


def token_costs(directory):
    table_file = directory / 'token-cost-table-data.json'
    if table_file.exists():
        for name, cell in load(table_file)['schemes'].items():
            operations = cell['operations']
            yield (name, operations, cell['issuance']['client_to_issuer_B'],
                   cell['issuance']['issuer_to_client_B'], cell['redemption']['total_B'])
        return

    path = directory / 'token-use.json'
    tokens = load(path if path.exists() else directory / 'generation.json')
    for name in ('gvrf', 'da2one'):
        b = tokens['payload_bytes'][name]
        yield name, tokens['phases'][name], b['issue_request'], b['issue_response'], b['redemption_total']


def raw_statistics(directory):
    values = {'control_seconds': {}, 'update_bytes': {}, 'client_ms': {}, 'on_demand': {}}
    for row in figure_data(directory):
        if row['panel'] == 'b':
            continue
        key = {'c': 'control_seconds', 'd': 'update_bytes', 'f': 'client_ms'}[row['panel']]
        value = round(row['value'] * 1024) if key == 'update_bytes' else row['value']
        values[key].setdefault(row['scheme'], {})[str(row['x'])] = value

    opening = load(directory / 'opening.json')['micro']['opening_wire_phases']
    values['opening'] = {}
    for name, phase in [('open_seconds', 'open'), ('verify_seconds', 'verify_open')]:
        total = opening[phase]['total']
        values['opening'][name] = {'count': total['samples'], 'mean': total['mean_ms'] / 1000,
                                   'sd_population': total['stddev_ms'] / 1000}
    if (directory / 'demand.json').exists():
        trials = load(directory / 'demand.json')['trials']
        for active in sorted({t['active_users'] for t in trials}):
            group = {'first_ms': {}, 'p95_ms': {}}
            for name in SCHEMES:
                key = 'gvrf_on_demand' if name == 'gvrf' else name
                runs = [t for t in trials if t['active_users'] == active and t['scheme'] == key]
                if not runs or not all(o['accepted'] for t in runs for o in t['observations']):
                    raise ValueError('Incomplete simultaneous-return measurements')
                group['first_ms'][name] = statistics.median(t['first_success_since_command_ms'] for t in runs)
                group['p95_ms'][name] = statistics.median(t['arrival_latency_ms']['p95'] for t in runs)
            values['on_demand'][str(active)] = group
    return values


def table(title, headers, rows):
    print(title + '\n')
    print('| ' + ' | '.join(headers) + ' |')
    print('| ' + ' | '.join(['---'] * len(headers)) + ' |')
    for row in rows:
        print('| ' + ' | '.join(map(str, row)) + ' |')
    print()


def summarize(directory):
    values_path = directory / 'paper-values.json'
    data = load(values_path) if values_path.is_file() else raw_statistics(directory)
    rows = []
    for name, op, request, response, redemption in token_costs(directory):
        proof = op['redemption_client_proof']
        client = op['expand']['mean_ms'] + (proof['mean_ms'] if proof else 0)
        label = 'Original GVRF' if name == 'gvrf' else LABELS[name]
        rows.append([label, f"{op['issue_server']['mean_ms']:.2f}",
                     f"{op['issue_client_accept']['mean_ms']:.2f}", f'{client:.2f}',
                     f"{op['verify_crypto']['mean_ms']:.2f}", request, response, redemption])
    table('Token operations', ['Scheme', 'Issuer (ms)', 'Client check (ms)', 'Client token use (ms)',
                               'Verifier (ms)', 'C to I (B)', 'I to C (B)', 'Redemption (B)'], rows)

    rows = []
    for m in sorted(data['control_seconds']['da2one'], key=int):
        for name in SCHEMES:
            rows.append([m, LABELS[name], f"{data['control_seconds'][name][m]:.3f}",
                         data['update_bytes'][name][m]])
    table('Authorization updates', ['Registered clients', 'Scheme', 'First eligible acceptance (s)',
                                    'Update (B)'], rows)
    rows = []
    for name in SCHEMES:
        costs = data['client_ms'][name]
        last = max(costs, key=int)
        rows.append([LABELS[name], f"{costs['1']:.2f}", last, f"{costs[last]:.2f}"])
    table('Client work', ['Scheme', 'First use (ms)', 'Tokens', 'Mean per redemption (ms)'], rows)

    rows = []
    for n, cell in sorted(data['on_demand'].items(), key=lambda kv: int(kv[0])):
        for name in SCHEMES:
            label = 'GVRF with on-demand reissuance' if name == 'gvrf' else LABELS[name]
            rows.append([n, label, f"{cell['first_ms'][name] / 1000:.3f}",
                         f"{cell['p95_ms'][name] / 1000:.3f}"])
    if rows:
        table('Simultaneous returns (medians across trials)',
              ['Returning clients', 'Scheme', 'First acceptance (s)', 'Within-trial p95 (s)'], rows)

    print('Opening (mean +/- population standard deviation)')
    for key, label in [('open_seconds', 'Open'), ('verify_seconds', 'VerOpen')]:
        v = data['opening'][key]
        print(f"{label}: {v['mean']:.3f} +/- {v['sd_population']:.3f} s ({v['count']} samples)")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, help='Rebuilt summaries or raw benchmark reports')
    with measurement_directory(parser.parse_args().data_dir) as dataset:
        summarize(dataset)
