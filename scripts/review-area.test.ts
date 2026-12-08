import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { THREAT_MODEL_GROUP } from '../src/threat-model/review-area'
import type { ScraperRun } from '../src/threat-model/review-area'
import { localDate, reviewArea, writeFormatted, type ReviewIO } from './review-area'

const realCatalogue = readFileSync(
  new URL('../threat-model/tuf-threat-model.json', import.meta.url),
  'utf8',
)

let dir: string
let file: string
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'review-area-'))
  file = join(dir, 'tuf-threat-model.json')
  writeFileSync(file, realCatalogue)
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

function io(run: ScraperRun, offlineCalls: boolean[] = []): ReviewIO & { out: string[] } {
  const out: string[] = []
  return {
    out,
    read: () => readFileSync(file, 'utf8'),
    write: text => writeFileSync(file, text),
    runScraper: offline => {
      offlineCalls.push(offline)
      return run
    },
    log: m => out.push(m),
    error: m => out.push(m),
  }
}

const clean: ScraperRun = {
  status: 0,
  stdout: JSON.stringify({ [THREAT_MODEL_GROUP]: [] }),
  stderr: '',
}

describe('reviewArea', () => {
  it('leaves the catalogue byte-identical when the hash check fails', () => {
    const changed: ScraperRun = {
      status: 0,
      stdout: JSON.stringify({
        [THREAT_MODEL_GROUP]: ["INV-ROOT-01: spec 'x': cited text changed since it was hashed"],
      }),
      stderr: '',
    }
    expect(reviewArea(['ROOT', '--by', 'Tester'], io(changed))).toBe(1)
    expect(readFileSync(file, 'utf8')).toBe(realCatalogue)
  })

  it('leaves the catalogue byte-identical when the scraper cannot start', () => {
    const error = Object.assign(new Error('spawnSync python3 ENOENT'), { code: 'ENOENT' })
    const sink = io({ status: null, error, stdout: '', stderr: '' })
    expect(reviewArea(['--dispute', 'INV-ROOT-01', '--note', 'n'], sink)).toBe(1)
    expect(readFileSync(file, 'utf8')).toBe(realCatalogue)
    expect(sink.out.join('\n')).toContain('ENOENT')
  })

  it('leaves the catalogue byte-identical when the threat model group is missing', () => {
    const run: ScraperRun = { status: 0, stdout: '{}', stderr: '' }
    expect(reviewArea(['ROOT', '--by', 'Tester'], io(run))).toBe(1)
    expect(readFileSync(file, 'utf8')).toBe(realCatalogue)
  })

  it('writes the reviewed marks after a clean check against live upstream', () => {
    const calls: boolean[] = []
    const sink = io(clean, calls)
    expect(reviewArea(['ROOT', '--by', 'Tester'], sink)).toBe(0)
    expect(calls).toEqual([false])
    const written = JSON.parse(readFileSync(file, 'utf8'))
    const inv = written.invariants.find((i: { id: string }) => i.id === 'INV-ROOT-01')
    expect(inv.review).toMatchObject({ state: 'reviewed', by: 'Tester' })
  })

  it('uses cached text only with --offline and says so', () => {
    const calls: boolean[] = []
    const sink = io(clean, calls)
    expect(reviewArea(['ROOT', '--by', 'Tester', '--offline'], sink)).toBe(0)
    expect(calls).toEqual([true])
    expect(sink.out.join('\n')).toMatch(/cached/)
  })
})

describe('writeFormatted', () => {
  it('replaces the file with the formatted text', () => {
    writeFormatted(file, 'new', tmp => writeFileSync(tmp, 'formatted'))
    expect(readFileSync(file, 'utf8')).toBe('formatted')
    expect(readdirSync(dir)).toEqual(['tuf-threat-model.json'])
  })

  it('leaves the file unchanged when formatting fails', () => {
    expect(() =>
      writeFormatted(file, 'new', () => {
        throw new Error('prettier failed')
      }),
    ).toThrow('prettier failed')
    expect(readFileSync(file, 'utf8')).toBe(realCatalogue)
    expect(readdirSync(dir)).toEqual(['tuf-threat-model.json'])
  })
})

describe('writeFormatted temp file', () => {
  it('never touches an existing sibling file', () => {
    const sibling = join(dir, 'tuf-threat-model.tmp.json')
    writeFileSync(sibling, 'someone else')
    writeFormatted(file, 'new', () => {})
    expect(readFileSync(sibling, 'utf8')).toBe('someone else')
    expect(readFileSync(file, 'utf8')).toBe('new')
    expect(readdirSync(dir).sort()).toEqual(['tuf-threat-model.json', 'tuf-threat-model.tmp.json'])
  })
})

describe('writeFormatted file mode', () => {
  it('keeps the original permissions', () => {
    chmodSync(file, 0o664)
    writeFormatted(file, 'new', () => {})
    expect(statSync(file).mode & 0o777).toBe(0o664)
  })
})

describe('localDate', () => {
  it('uses the local calendar date', () => {
    const saved = process.env.TZ
    process.env.TZ = 'Pacific/Auckland'
    try {
      expect(localDate(new Date(Date.UTC(2026, 11, 7, 12, 0)))).toBe('2026-12-08')
    } finally {
      process.env.TZ = saved
    }
  })
})
