import { execFileSync, spawnSync } from 'child_process'
import { readFileSync, writeFileSync } from 'fs'
import { fileURLToPath } from 'url'
import { dirname, resolve } from 'path'
import { validateThreatModel } from '../src/threat-model/validate'
import {
  applyAreaReview,
  disputeEntity,
  failingReviewedCitations,
  unassignedEntities,
} from '../src/threat-model/review-area'
import type { ThreatModel } from '../src/threat-model/types'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const catalogue = resolve(root, 'threat-model/tuf-threat-model.json')
const scraper = '.claude/skills/refresh-tuf-data/scripts/scrape_sources.py'
const threatModelGroup = 'Threat model (threat-model/)'

const usage = `Usage:
  npm run review-area -- <AREA> --by "<name>"
  npm run review-area -- --dispute <ID> --note "<text>"`

function fail(message: string): never {
  console.error(message)
  process.exit(1)
}

function option(args: string[], name: string): string | undefined {
  const i = args.indexOf(name)
  if (i === -1) return undefined
  const value = args[i + 1]
  if (value === undefined || value.startsWith('--')) fail(`${name} needs a value.\n${usage}`)
  return value
}

function write(model: ThreatModel): void {
  validateThreatModel(model)
  writeFileSync(catalogue, JSON.stringify(model, null, 2) + '\n')
  execFileSync('npx', ['prettier', '--write', catalogue], { cwd: root, stdio: 'ignore' })
}

function checkHashes(model: ThreatModel): void {
  const run = spawnSync('python3', [scraper, '--offline', '--json'], {
    cwd: root,
    encoding: 'utf8',
  })
  let groups: Record<string, string[]>
  try {
    if (run.status !== 0) throw new Error(run.stderr || `exit status ${run.status}`)
    groups = JSON.parse(run.stdout)
  } catch (err) {
    fail(
      `Hash re-check could not run, so the review is unchecked: ${err instanceof Error ? err.message.trim() : err}`,
    )
  }
  const failing = failingReviewedCitations(model, groups[threatModelGroup] ?? [])
  if (failing.length > 0) {
    console.error('Reviewed entries with a changed, missing or unhashed citation:')
    for (const m of failing) console.error(`  ${m}`)
    process.exit(1)
  }
  console.log('Hash re-check: no reviewed entry has a changed citation.')
}

function main(): void {
  const args = process.argv.slice(2)
  const raw = JSON.parse(readFileSync(catalogue, 'utf8'))
  let model: ThreatModel
  try {
    model = validateThreatModel(raw)
  } catch (err) {
    fail(`Catalogue is invalid: ${err instanceof Error ? err.message : err}`)
  }

  const dispute = option(args, '--dispute')
  if (dispute !== undefined) {
    const note = option(args, '--note')
    if (!note) fail(`--dispute needs --note.\n${usage}`)
    try {
      model = disputeEntity(model, dispute, note)
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err))
    }
    write(model)
    console.log(`Marked ${dispute} disputed.`)
  } else {
    const area = args[0]
    const by = option(args, '--by')
    if (!area || area.startsWith('--') || !by) fail(usage)
    if (!model.invariants.some(i => i.id.startsWith(`INV-${area}-`)))
      fail(`No invariants in area ${area}.`)
    const date = new Date().toISOString().slice(0, 10)
    model = applyAreaReview(model, area, by, date)
    write(model)
    console.log(`Marked area ${area} reviewed by ${by} on ${date}.`)
    const unassigned = unassignedEntities(model)
    if (unassigned.length > 0) {
      console.log(`No area covers these entities, review them by hand: ${unassigned.join(', ')}`)
    }
  }
  checkHashes(model)
}

main()
