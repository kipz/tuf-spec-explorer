import { execFileSync, spawnSync } from 'child_process'
import { randomBytes } from 'crypto'
import { chmodSync, existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'fs'
import { fileURLToPath } from 'url'
import { dirname, resolve } from 'path'
import { validateThreatModel } from '../src/threat-model/validate'
import {
  applyAreaReview,
  disputeEntity,
  hashCheckResult,
  unassignedEntities,
  type ScraperRun,
} from '../src/threat-model/review-area'
import type { ThreatModel } from '../src/threat-model/types'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const catalogue = resolve(root, 'threat-model/tuf-threat-model.json')
const scraper = '.claude/skills/refresh-tuf-data/scripts/scrape_sources.py'

const usage = `Usage:
  npm run review-area -- <AREA> --by "<name>" [--offline]
  npm run review-area -- --dispute <ID> --note "<text>" [--offline]`

export interface ReviewIO {
  read(): string
  write(text: string): void
  runScraper(offline: boolean): ScraperRun
  log(message: string): void
  error(message: string): void
}

class UsageError extends Error {}

function option(args: string[], name: string): string | undefined {
  const i = args.indexOf(name)
  if (i === -1) return undefined
  const value = args[i + 1]
  if (value === undefined || value.startsWith('--'))
    throw new UsageError(`${name} needs a value.\n${usage}`)
  return value
}

function change(args: string[], model: ThreatModel): { model: ThreatModel; done: string[] } {
  const dispute = option(args, '--dispute')
  if (dispute !== undefined) {
    const note = option(args, '--note')
    if (!note) throw new UsageError(`--dispute needs --note.\n${usage}`)
    return { model: disputeEntity(model, dispute, note), done: [`Marked ${dispute} disputed.`] }
  }
  const area = args[0]
  const by = option(args, '--by')
  if (!area || area.startsWith('--') || !by) throw new UsageError(usage)
  if (!model.invariants.some(i => i.id.startsWith(`INV-${area}-`)))
    throw new UsageError(`No invariants in area ${area}.`)
  const date = localDate(new Date())
  const next = applyAreaReview(model, area, by, date)
  const done = [`Marked area ${area} reviewed by ${by} on ${date}.`]
  const unassigned = unassignedEntities(next)
  if (unassigned.length > 0)
    done.push(`No area covers these entities, review them by hand: ${unassigned.join(', ')}`)
  return { model: next, done }
}

// The hash check runs before anything is written, so a failed check leaves the catalogue as it was.
export function reviewArea(args: string[], io: ReviewIO): number {
  let next: { model: ThreatModel; done: string[] }
  let model: ThreatModel
  try {
    model = validateThreatModel(JSON.parse(io.read()))
  } catch (err) {
    io.error(`Catalogue is invalid: ${err instanceof Error ? err.message : err}`)
    return 1
  }
  try {
    next = change(args, model)
    validateThreatModel(next.model)
  } catch (err) {
    io.error(err instanceof Error ? err.message : String(err))
    return 1
  }
  const offline = args.includes('--offline')
  if (offline)
    io.error('Warning: --offline compares hashes against cached clones, not current upstream text.')
  const check = hashCheckResult(next.model, io.runScraper(offline))
  if (!check.ok) {
    for (const line of check.lines) io.error(line)
    io.error('Catalogue not changed.')
    return 1
  }
  io.write(JSON.stringify(next.model, null, 2) + '\n')
  for (const line of [...next.done, ...check.lines]) io.log(line)
  return 0
}

// The reviewer's own calendar date; toISOString would give the UTC date near midnight.
export function localDate(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

// Formatting a sibling temp file and renaming it means a failed format leaves the catalogue as it was.
export function writeFormatted(target: string, text: string, format: (tmp: string) => void): void {
  // A random name created with 'wx' cannot clobber a sibling or another run's temp file.
  const tmp = `${target.replace(/\.json$/, '')}.${randomBytes(6).toString('hex')}.tmp.json`
  try {
    writeFileSync(tmp, text, { flag: 'wx' })
    if (existsSync(target)) chmodSync(tmp, statSync(target).mode & 0o777)
    format(tmp)
    renameSync(tmp, target)
  } finally {
    rmSync(tmp, { force: true })
  }
}

const nodeIO: ReviewIO = {
  read: () => readFileSync(catalogue, 'utf8'),
  write: text =>
    writeFormatted(catalogue, text, tmp =>
      execFileSync('npx', ['prettier', '--write', tmp], { cwd: root, stdio: 'ignore' }),
    ),
  runScraper: offline =>
    spawnSync('python3', [scraper, ...(offline ? ['--offline'] : []), '--json'], {
      cwd: root,
      encoding: 'utf8',
    }),
  log: m => console.log(m),
  error: m => console.error(m),
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(reviewArea(process.argv.slice(2), nodeIO))
}
