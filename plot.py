"""Render the four manuscript evaluation panels as a single-column vector PDF.

Usage: python plot.py [--data-dir REPORTS] [--output-dir FIGURES]
Requires ReportLab and the regular, bold and italic faces of a Times-compatible font.
"""

import argparse
import csv
import math
import shutil
import os
from itertools import groupby
from pathlib import Path

from summarize import figure_data, measurement_directory

from reportlab.lib.colors import HexColor, white
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--data-dir', type=Path, help='Rebuilt summaries or raw benchmark reports')
parser.add_argument('--output-dir', type=Path, default=Path(__file__).resolve().parent / 'figures')
args = parser.parse_args()

font_locations = [
    (Path(os.environ.get('WINDIR', 'C:/Windows')) / 'Fonts', 'times.ttf', 'timesi.ttf', 'timesbd.ttf'),
    (Path('/usr/share/fonts/truetype/liberation2'), 'LiberationSerif-Regular.ttf', 'LiberationSerif-Italic.ttf', 'LiberationSerif-Bold.ttf'),
    (Path('/System/Library/Fonts/Supplemental'), 'Times New Roman.ttf', 'Times New Roman Italic.ttf', 'Times New Roman Bold.ttf'),
]
for directory, regular, italic, bold in font_locations:
    if all((directory / face).is_file() for face in (regular, italic, bold)):
        pdfmetrics.registerFont(TTFont('Text', str(directory / regular)))
        pdfmetrics.registerFont(TTFont('Math', str(directory / italic)))
        pdfmetrics.registerFont(TTFont('Title', str(directory / bold)))
        break
else:
    raise SystemExit('Install Times New Roman or Liberation Serif to render the embedded type.')

out = args.output_dir.resolve()
out.mkdir(parents=True, exist_ok=True)
csv_output = out / 'evaluation-performance-data.csv'
with measurement_directory(args.data_dir) as dataset:
    source = dataset / csv_output.name
    if source.is_file():
        if source.resolve() != csv_output:
            shutil.copyfile(source, csv_output)
    else:
        rows = list(figure_data(dataset))
        with csv_output.open('w', encoding='utf-8', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator='\n')
            writer.writeheader()
            writer.writerows(rows)

with csv_output.open(encoding='utf-8-sig', newline='') as stream:
    values = [(r['panel'], r['scheme'], int(r['x']), float(r['value']))
              for r in csv.DictReader(stream) if r['panel'] in ('b', 'c', 'd', 'f')]
assert len(values) == len(set((p, s, x) for p, s, x, _ in values)) == 66
series = {k: [(x, y) for _, _, x, y in rs] for k, rs in groupby(sorted(values), key=lambda r: r[:2])}

WIDTH, HEIGHT = 252, 169
plot = canvas.Canvas(str(out / 'evaluation-performance.pdf'), pagesize=(WIDTH, HEIGHT), invariant=1, initialFontName='Text', initialFontSize=7)
plot.setTitle('Performance evaluation')
plot.setSubject('Token generation, suspension, update payload, and client cost after an update')
colors = {'da2one': '#0072B2', 'epoch_signature': '#5B646B',
          'original_gvrf': '#147259', 'gvrf': '#B85F18'}
counts = [1, 20, 40, 60, 80, 100]
populations = [50, 100, 200, 400, 800, 1600]
# The CSV retains the original six-panel labels. Its b, c, d and f are
# respectively panels a, b, c and d in this figure.
panels = [
    ('b', '(a) Token generation', 'Tokens generated, N', 'Client time (s)',
     (0, 6), [0, 2, 4, 6]),
    ('c', '(b) First accepted redemption', 'Registered clients, M', 'Elapsed time (s)',
     (0.40, 50), [0.5, 1, 3, 10, 30]),
    ('d', '(c) Update payload', 'Registered clients, M', 'Payload size (KiB)',
     (0, 600), [0, 200, 400, 600]),
    ('f', '(d) Client cost after update', 'Redeemed tokens, N', 'Client time (ms/token)',
     (40, 1200), [50, 100, 300, 1000]),
]


def label(x, y, string, size=6.4, align='left', color='#15191C', font='Text'):
    plot.setFillColor(HexColor(color))
    plot.setFont(font, size)
    {'left': plot.drawString, 'center': plot.drawCentredString, 'right': plot.drawRightString}[align](x, y, string)


def xlabel(x, y, name):
    prefix, symbol = name[:-1], name[-1]
    w = pdfmetrics.stringWidth(prefix, 'Text', 6.9)
    left = x - (w + pdfmetrics.stringWidth(symbol, 'Math', 6.9)) / 2
    label(left, y, prefix, 6.9)
    plot.setFont('Math', 6.9)
    plot.drawString(left + w, y, symbol)


def draw_series(scheme, points, legend=False):
    color = HexColor(colors[scheme])
    plot.setStrokeColor(color)
    plot.setLineWidth(0.95 if scheme == 'da2one' else 0.75)
    plot.setDash({'da2one': [], 'epoch_signature': [3.4, 1.35],
                  'original_gvrf': [1.5, 1.2], 'gvrf': [3.35, 1.1, 0.8, 1.1]}[scheme])
    path = plot.beginPath()
    path.moveTo(*points[0])
    for point in points[1:]:
        path.lineTo(*point)
    plot.drawPath(path)
    plot.setDash([])
    plot.setLineWidth(0.55)
    plot.setFillColor(color if scheme == 'da2one' else white)
    markers = [((points[0][0] + points[-1][0]) / 2, points[0][1])] if legend else points
    for x, y in markers:
        if scheme == 'da2one':
            plot.circle(x, y, 1.06, stroke=1, fill=1)
        elif scheme == 'epoch_signature':
            plot.rect(x - 1.06, y - 1.06, 2.12, 2.12, stroke=1, fill=1)
        elif scheme == 'original_gvrf':
            path = plot.beginPath()
            path.moveTo(x, y + 1.33)
            path.lineTo(x + 1.33, y)
            path.lineTo(x, y - 1.33)
            path.lineTo(x - 1.33, y)
            path.close()
            plot.drawPath(path, stroke=1, fill=1)
        else:
            path = plot.beginPath()
            path.moveTo(x, y + 1.33)
            path.lineTo(x - 1.33, y - 1.00)
            path.lineTo(x + 1.33, y - 1.00)
            path.close()
            plot.drawPath(path, stroke=1, fill=1)


def draw_legend(y):
    entries = [
        ('da2one', 'DA²One'),
        ('original_gvrf', 'Original GVRF'),
        ('epoch_signature', 'Epoch signatures'),
        ('gvrf', 'GVRF with key rotation'),
    ]
    size = 6.9
    widths = [13 + pdfmetrics.stringWidth(name, 'Text', size) for _, name in entries]
    gap = 4.8
    x = (WIDTH - sum(widths) - gap * (len(entries) - 1)) / 2
    for (scheme, name), width in zip(entries, widths):
        draw_series(scheme, [(x, y + 2.0), (x + 10, y + 2.0)], legend=True)
        label(x + 13, y, name, size)
        x += width + gap


def scale(value, low, high, logarithmic):
    if logarithmic:
        return math.log(value / low) / math.log(high / low)
    return (value - low) / (high - low)


draw_legend(162)
for index, (source, title, xname, yname, yrange, yticks) in enumerate(panels):
    row, column = divmod(index, 2)
    left = (24, 151)[column]
    top = (142, 65)[row]
    width, height = 93, 46
    bottom, right = top - height, left + width
    population_axis = source in ('c', 'd')
    log_time = source in ('c', 'f')
    xticks = populations if population_axis else counts
    xlow, xhigh = (47, 1700) if population_axis else (-1, 102)
    low, high = yrange
    observed = [v for panel, _, _, v in values if panel == source]
    assert all(math.isfinite(v) and v >= 0 for v in observed)
    if log_time:
        assert min(observed) > 0
        while min(observed) < low:
            low /= 2
            yticks = [yticks[0] / 2] + yticks
        while max(observed) > high:
            high *= 2
            yticks = yticks + [yticks[-1] * 2]
    else:
        while max(observed) > high:
            high *= 2
            yticks = [2 * tick for tick in yticks]

    def sx(value):
        return left + width * scale(value, xlow, xhigh, population_axis)

    def sy(value):
        return bottom + height * scale(value, low, high, log_time)

    label(left - 2, top + 5, title, 7.4, font='Title')

    for tick in yticks:
        y = sy(tick)
        if y > bottom:
            plot.setStrokeColor(HexColor('#DBDFE1'))
            plot.setLineWidth(0.32)
            plot.line(left, y, right, y)
        plot.setStrokeColor(HexColor('#687176'))
        plot.setLineWidth(0.5)
        plot.line(left - 2, y, left, y)
        label(left - 3.2, y - 2.1, f'{tick:,}', align='right')

    plot.setStrokeColor(HexColor('#687176'))
    plot.setLineWidth(0.55)
    plot.line(left, top, left, bottom)
    plot.line(left, bottom, right, bottom)
    for tick in xticks:
        x = sx(tick)
        plot.line(x, bottom, x, bottom - 2.3)
        label(x, bottom - 7.5, f'{tick:,}', align='center')
    xlabel(left + width / 2, bottom - 15.8, xname)
    plot.saveState()
    plot.translate(left - 17.8, bottom + height / 2)
    plot.rotate(90)
    label(0, 0, yname, 6.7, align='center')
    plot.restoreState()

    schemes = ('da2one', 'gvrf') if source == 'b' else ('da2one', 'epoch_signature', 'gvrf')
    for scheme in reversed(schemes):
        data = series[source, scheme]
        assert [x for x, y in data] == xticks
        assert all(low <= y <= high for x, y in data)
        style = 'original_gvrf' if source == 'b' and scheme == 'gvrf' else scheme
        draw_series(style, [(sx(x), sy(y)) for x, y in data])

plot.showPage()
plot.save()
print(out / 'evaluation-performance.pdf')
