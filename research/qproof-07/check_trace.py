"""Generate closed Lean obligations directly from the accepted A/B manifests."""
import json
from pathlib import Path
import sys


def obligations(rows):
    if len(rows) != 4:
        raise ValueError('expected split, merge, A and B')
    yield 'import QproofVM\nopen QproofVM'
    for i, row in enumerate(rows):
        v, s, o, a = [row[k] for k in ('values', 'standing', 'outputs', 'allocated')]
        fee, burn = row['fee'], row['burn']
        if not all(type(n) is int and 0 <= n <= 21_000_000 * 10**8
                   for n in [*v, *s, *o, *a, fee, burn]):
            raise ValueError('trace amounts')
        if i:
            prev = rows[min(i-1, 1)]
            if (v, s) != (prev['outputs'], prev['allocated']):
                raise ValueError('disconnected trace')
        yield f'-- transition {i}'
        yield f'example : Fits {s} {v} := by repeat first | apply Fits.cons | apply Fits.nil | decide'
        yield f'example : allocate (total {s}) {o} = {a} := by decide'
        yield f'example : total {v} = total {o} + {fee} := by decide'
        yield f'example : total {s} = total {a} + {burn} := by decide'
        yield f'example : {burn} = {fee} - (total {v} - total {s}) := by decide'


if __name__ == '__main__':
    rows = json.loads(Path(sys.argv[1]).read_text())['accounting']
    print('\n'.join(obligations(rows)))
