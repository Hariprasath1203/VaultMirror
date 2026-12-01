import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { DATASETS, recordsFromCsv, prepareData, fitPipeline, buildTwin, buildStream } from '../app.js';

const sampleUrl = new URL('../data/DS01_NSL-KDD_Network_Intrusion.csv', import.meta.url);
const sampleText = await readFile(sampleUrl, 'utf8');

test('parses the bundled synthetic CSV and preserves recognized labels', () => {
  const parsed = recordsFromCsv(sampleText);
  assert.equal(parsed.records.length, 1836);
  assert.equal(parsed.records[0].x.length, 20);
  assert.equal(new Set(parsed.records.map(record => record.y)).size, 7);
});

test('rejects CSV files without the required label column', () => {
  assert.throws(() => recordsFromCsv('packet_rate\n12\n'), /attack_label/);
});

test('every bundled example can be loaded by the browser edition', async () => {
  for (const dataset of DATASETS) {
    const text = await readFile(new URL(`../data/${dataset}.csv`, import.meta.url), 'utf8');
    const parsed = recordsFromCsv(text);
    assert.ok(parsed.records.length > 0, `${dataset} should have labeled data`);
    assert.ok(parsed.records.some(record => record.y === 0), `${dataset} should include Normal records`);
  }
});

test('runs analysis, model comparison, scenario generation, and stream replay', () => {
  const parsed = recordsFromCsv(sampleText);
  const prepared = prepareData(parsed.records);
  const result = fitPipeline(prepared);
  assert.equal(result.classes.length, 7);
  assert.equal(result.reportMetrics.length, 6);
  assert.ok(result.ensembleMetrics.accuracy >= 0 && result.ensembleMetrics.accuracy <= 1);
  assert.equal(buildTwin(result).length, 6);
  assert.equal(buildStream(result).stream.length, 288);
});
